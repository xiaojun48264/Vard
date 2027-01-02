//! Virtualized SFTP file browser & concurrent transfer queue view built with `rune-kit`
//! `Table` / `TableState` (virtualized rows + frozen Name column), 6 semantic SVG file/folder
//! icons, clickable breadcrumbs, right-click context menu hook, and pre-upload `DiffView` modal
//! matching `vard_design_final.html`.

use std::borrow::Cow;
use std::path::PathBuf;
use std::rc::Rc;

use app_kernel::{
    AppCommand, Environment, SftpConnectionStatus, SftpEditStatus, SftpEntry, SftpEntryKind,
    SftpSyncAction, SftpTransferDirection, SftpTransferItem, SftpTransferStatus,
    parent_remote_path,
};
use app_kit::{EnvironmentTokens, icons};
use rune::{
    Align, Color, DragItem, El, Key, KeyEvent, PointerPress, ScrollSpec, TextStyle, Transition, Tx,
    col, el, icon, row, spacer, text,
};
use rune_kit::diff::{DiffMode, DiffView};
use rune_kit::{
    Button, ButtonVariant, Cell, Dialog, Loader, Table, TableColumn, TableStyle, TextInput,
};

use crate::{
    SftpBrowserState, SftpEditSessionUi, SftpNamePromptKind, SftpPeerTarget, format_entry_type,
    format_modified_epoch, format_symbolic_mode,
};

type CommandCallback<S> = Rc<dyn Fn(&mut S, AppCommand, &mut Tx)>;

/// Callback invoked when the user right-clicks an SFTP entry or empty viewport.
pub type SftpContextHandler<S> = Rc<dyn Fn(&mut S, SftpContextTarget, [f32; 2], &mut Tx)>;

pub const SFTP_PANEL_KEY: &str = "vard-sftp-panel";
pub const SFTP_PATH_BAR_KEY: &str = "vard-sftp-path-bar";
pub const SFTP_PATH_INPUT_KEY: &str = "vard-sftp-path-input";
pub const SFTP_PATH_CANCEL_BTN_KEY: &str = "vard-sftp-path-cancel-btn";
pub const SFTP_FILTER_BAR_KEY: &str = "vard-sftp-filter-bar";
pub const SFTP_FILTER_INPUT_KEY: &str = "vard-sftp-filter-input";
pub const SFTP_FILTER_CLEAR_BTN_KEY: &str = "vard-sftp-filter-clear-btn";
pub const SFTP_CHMOD_MODAL_KEY: &str = "vard-sftp-chmod-modal";
pub const SFTP_CHMOD_OCTAL_INPUT_KEY: &str = "vard-sftp-chmod-octal-input";
pub const SFTP_CHMOD_RECURSIVE_SWITCH_KEY: &str = "vard-sftp-chmod-recursive-switch";
pub const SFTP_CHMOD_CONFIRM_BTN_KEY: &str = "vard-sftp-chmod-confirm-btn";
pub const SFTP_CHMOD_CANCEL_BTN_KEY: &str = "vard-sftp-chmod-cancel-btn";
pub const SFTP_CHMOD_ERROR_KEY: &str = "vard-sftp-chmod-error";
pub const SFTP_UP_BTN_KEY: &str = "vard-sftp-up-btn";

/// Returns the deterministic element key for one of the 9 `r/w/x` checkboxes in the `chmod` modal.
pub fn sftp_chmod_bit_key(bit: u32) -> &'static str {
    match bit {
        0o400 => "vard-sftp-chmod-bit-owner-r",
        0o200 => "vard-sftp-chmod-bit-owner-w",
        0o100 => "vard-sftp-chmod-bit-owner-x",
        0o040 => "vard-sftp-chmod-bit-group-r",
        0o020 => "vard-sftp-chmod-bit-group-w",
        0o010 => "vard-sftp-chmod-bit-group-x",
        0o004 => "vard-sftp-chmod-bit-other-r",
        0o002 => "vard-sftp-chmod-bit-other-w",
        0o001 => "vard-sftp-chmod-bit-other-x",
        _ => "vard-sftp-chmod-bit-unknown",
    }
}
pub const SFTP_REFRESH_BTN_KEY: &str = "vard-sftp-refresh-btn";
pub const SFTP_COPY_PATH_BTN_KEY: &str = "vard-sftp-copy-path-btn";
pub const SFTP_CD_TERMINAL_BTN_KEY: &str = "vard-sftp-cd-terminal-btn";
pub const SFTP_SHOW_HIDDEN_BTN_KEY: &str = "vard-sftp-show-hidden-btn";
pub const SFTP_FOLLOW_CWD_BTN_KEY: &str = "vard-sftp-follow-cwd-btn";
pub const SFTP_DUAL_PANE_BTN_KEY: &str = "vard-sftp-dual-pane-btn";
pub const SFTP_PEER_PANE_KEY: &str = "vard-sftp-peer-pane";
pub const SFTP_PEER_LOCAL_BTN_KEY: &str = "vard-sftp-peer-local-btn";
pub const SFTP_PEER_UP_BTN_KEY: &str = "vard-sftp-peer-up-btn";
pub const SFTP_PEER_TRANSFER_OUT_KEY: &str = "vard-sftp-peer-transfer-out";
pub const SFTP_PEER_TRANSFER_IN_KEY: &str = "vard-sftp-peer-transfer-in";

pub fn sftp_peer_host_btn_key(host_id: app_kernel::HostId) -> String {
    format!("vard-sftp-peer-host-{}", host_id.0)
}
pub const SFTP_MKDIR_BTN_KEY: &str = "vard-sftp-mkdir-btn";
pub const SFTP_RENAME_BTN_KEY: &str = "vard-sftp-rename-btn";
pub const SFTP_NAME_PROMPT_KEY: &str = "vard-sftp-name-prompt";
pub const SFTP_NAME_PROMPT_INPUT_KEY: &str = "vard-sftp-name-prompt-input";
pub const SFTP_NAME_PROMPT_CONFIRM_BTN_KEY: &str = "vard-sftp-name-prompt-confirm-btn";
pub const SFTP_NAME_PROMPT_CANCEL_BTN_KEY: &str = "vard-sftp-name-prompt-cancel-btn";
pub const SFTP_EDIT_BTN_KEY: &str = "vard-sftp-edit-btn";
pub const SFTP_EDIT_BANNER_KEY: &str = "vard-sftp-edit-banner";
pub const SFTP_DOWNLOAD_BTN_KEY: &str = "vard-sftp-download-btn";
pub const SFTP_DELETE_BTN_KEY: &str = "vard-sftp-delete-btn";
pub const SFTP_FILE_TABLE_KEY: &str = "vard-sftp-file-table";
pub const SFTP_TRANSFER_QUEUE_KEY: &str = "vard-sftp-transfer-queue";
pub const SFTP_TRANSFER_CLEAR_BTN_KEY: &str = "vard-sftp-transfer-clear-btn";
pub const SFTP_TRANSFER_FOOTER_BTN_KEY: &str = "vard-sftp-transfer-footer-btn";
pub const SFTP_TRANSFER_POPOVER_KEY: &str = "vard-sftp-transfer-popover";
pub const SFTP_DIFF_DIALOG_KEY: &str = "vard-sftp-diff";
pub const SFTP_DIFF_DIALOG_PANEL_KEY: &str = "vard-sftp-diff-dialog";
pub const SFTP_DIFF_VIEW_KEY: &str = "vard-sftp-diff-view";
pub const SFTP_DIFF_CONFLICT_BANNER_KEY: &str = "vard-sftp-diff-conflict-banner";
pub const SFTP_DIFF_MODE_BTN_KEY: &str = "vard-sftp-diff-mode-btn";
pub const SFTP_DIFF_CONFIRM_BTN_KEY: &str = "vard-sftp-diff-confirm-btn";
pub const SFTP_DIFF_CANCEL_BTN_KEY: &str = "vard-sftp-diff-cancel-btn";
pub const SFTP_DIFF_CLOSE_SESSION_BTN_KEY: &str = "vard-sftp-diff-close-session-btn";
pub const SFTP_DIFF_RELOAD_BTN_KEY: &str = "vard-sftp-diff-reload-btn";
pub const SFTP_DIFF_FORCE_BTN_KEY: &str = "vard-sftp-diff-force-btn";

pub const SFTP_PREVIEW_DIALOG_KEY: &str = "vard-sftp-preview";
pub const SFTP_PREVIEW_DIALOG_PANEL_KEY: &str = "vard-sftp-preview-dialog";
pub const SFTP_PREVIEW_BODY_KEY: &str = "vard-sftp-preview-body";
pub const SFTP_PREVIEW_CLOSE_BTN_KEY: &str = "vard-sftp-preview-close-btn";
pub const SFTP_PREVIEW_ERROR_KEY: &str = "vard-sftp-preview-error";

pub const SFTP_SYNC_DIALOG_KEY: &str = "vard-sftp-sync";
pub const SFTP_SYNC_DIALOG_PANEL_KEY: &str = "vard-sftp-sync-dialog";
pub const SFTP_SYNC_SUMMARY_KEY: &str = "vard-sftp-sync-summary";
pub const SFTP_SYNC_DELETE_SWITCH_KEY: &str = "vard-sftp-sync-delete-switch";
pub const SFTP_SYNC_EXECUTE_BTN_KEY: &str = "vard-sftp-sync-execute-btn";
pub const SFTP_SYNC_DRY_RUN_BTN_KEY: &str = "vard-sftp-sync-dry-run-btn";
pub const SFTP_SYNC_CANCEL_BTN_KEY: &str = "vard-sftp-sync-cancel-btn";
pub const SFTP_SYNC_DIFF_VIEW_KEY: &str = "vard-sftp-sync-diff-view";
pub const SFTP_SYNC_ERROR_KEY: &str = "vard-sftp-sync-error";
pub const SFTP_SYNC_REPORT_KEY: &str = "vard-sftp-sync-report";

pub const SFTP_SYNC_DELETE_CONFIRM_KEY: &str = "vard-sftp-sync-delete-confirm";
pub const SFTP_SYNC_DELETE_CONFIRM_PANEL_KEY: &str = "vard-sftp-sync-delete-confirm-dialog";
pub const SFTP_SYNC_DELETE_CONFIRM_CANCEL_BTN_KEY: &str = "vard-sftp-sync-delete-confirm-cancel";
pub const SFTP_SYNC_DELETE_CONFIRM_OK_BTN_KEY: &str = "vard-sftp-sync-delete-confirm-ok";

pub const SFTP_ARCHIVE_BANNER_KEY: &str = "vard-sftp-archive-banner";
pub const SFTP_ARCHIVE_CANCEL_BTN_KEY: &str = "vard-sftp-archive-cancel-btn";

/// Deterministic element key for one row in the sync preview entry list.
pub fn sftp_sync_entry_key(idx: usize) -> String {
    format!("vard-sftp-sync-entry-{idx}")
}

/// Deterministic element key for one exact remote delete path in the prod strong confirmation.
pub fn sftp_sync_delete_path_key(idx: usize) -> String {
    format!("vard-sftp-sync-delete-path-{idx}")
}

/// Target metadata passed to Tier 4 when a user right-clicks an SFTP entry or empty viewport.
#[derive(Clone, Debug)]
pub enum SftpContextTarget {
    Entry(SftpEntry),
    EmptyViewport { current_path: String },
}

fn has_ext_ignore_ascii_case(name: &str, exts: &[&str]) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    exts.iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

fn sftp_entry_icon(entry: &SftpEntry, tokens: &EnvironmentTokens) -> (&'static rune::Icon, Color) {
    if entry.kind == SftpEntryKind::Symlink {
        let dev = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
        return (&icons::FILE_SYMLINK, dev.fg);
    }
    if entry.kind == SftpEntryKind::Directory {
        let dev = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
        return (&icons::FOLDER, dev.dot);
    }
    if has_ext_ignore_ascii_case(&entry.name, &["pem", "key", "crt", "pub"]) {
        let stg = EnvironmentTokens::badge_for(Environment::Staging, tokens.dark);
        return (&icons::FILE_KEY, stg.dot);
    }
    if entry.name.starts_with('.') {
        return (&icons::FILE_HIDDEN, tokens.fg_muted);
    }
    if has_ext_ignore_ascii_case(&entry.name, &["conf", "yaml", "yml", "json", "toml"]) {
        return (&icons::FILE_CONFIG, tokens.ok_fg);
    }
    if has_ext_ignore_ascii_case(&entry.name, &["gz", "tar", "zip", "bak"]) {
        return (&icons::FILE_ARCHIVE, tokens.fg_secondary);
    }
    (&icons::FILE_TEXT, tokens.fg_secondary)
}

/// Builds the virtualized SFTP browser panel with semantic SVG file/folder icons, clickable
/// breadcrumbs, OSC 7 follow-CWD toggle, drag-and-drop upload, and transfer queue.
pub fn build_sftp_panel<S: 'static>(
    state: &S,
    tokens: &EnvironmentTokens,
    get: impl Fn(&S) -> &SftpBrowserState + 'static,
    get_mut: impl Fn(&mut S) -> &mut SftpBrowserState + 'static,
    on_command: impl Fn(&mut S, AppCommand, &mut Tx) + 'static,
) -> El {
    build_sftp_panel_with_context(state, tokens, get, get_mut, on_command, None)
}

/// Builds the SFTP browser panel with an optional Tier-4 right-click context menu handler.
pub fn build_sftp_panel_with_context<S: 'static>(
    state: &S,
    tokens: &EnvironmentTokens,
    get: impl Fn(&S) -> &SftpBrowserState + 'static,
    get_mut: impl Fn(&mut S) -> &mut SftpBrowserState + 'static,
    on_command: impl Fn(&mut S, AppCommand, &mut Tx) + 'static,
    on_context: Option<SftpContextHandler<S>>,
) -> El {
    let get = Rc::new(get);
    let get_mut = Rc::new(get_mut);
    let on_command = Rc::new(on_command);

    let sftp = get(state);
    let host_id = sftp.active_host_id();
    let current_path = sftp.current_path().to_owned();
    let follow_cwd = sftp.follow_cwd();

    let status_dot_color = match sftp.status() {
        SftpConnectionStatus::Ready => tokens.ok_fg,
        SftpConnectionStatus::Connecting => {
            EnvironmentTokens::badge_for(Environment::Staging, tokens.dark).dot
        }
        SftpConnectionStatus::Disconnected => tokens.fg_muted,
        SftpConnectionStatus::Error(_) => {
            EnvironmentTokens::badge_for(Environment::Prod, tokens.dark).dot
        }
    };

    // ---- Row 1: Editable Breadcrumb Path Bar + OSC 7 Follow Toggle ----
    let breadcrumb_row = if sftp.is_path_editing() {
        let get_mut_edit = Rc::clone(&get_mut);
        let get_mut_change = Rc::clone(&get_mut);
        let get_mut_focus = Rc::clone(&get_mut);
        let get_mut_submit = Rc::clone(&get_mut);
        let on_cmd_submit = Rc::clone(&on_command);
        let get_mut_esc = Rc::clone(&get_mut);
        let path_input = TextInput::new(sftp.path_edit())
            .label("远端路径")
            .placeholder("/path/to/directory")
            .plain()
            .width(None)
            .height(22.0)
            .text_style(TextStyle::new(11.0, 400.0).mono().lh(16.0))
            .on_edit(move |s: &mut S| get_mut_edit(s).path_edit_mut())
            .on_change(move |s: &mut S, _tx: &mut Tx| {
                get_mut_change(s).sync_path_edit();
            })
            .on_focus_change(move |s: &mut S, focused: bool, _tx: &mut Tx| {
                get_mut_focus(s).set_path_edit_focused(focused);
            })
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                let st = get_mut_submit(s);
                if let Some(cmd) = st.take_path_edit_command() {
                    on_cmd_submit(s, cmd, tx);
                }
            })
            .on_key_preview(move |s: &mut S, ev: &KeyEvent, _tx: &mut Tx| {
                if ev.key == Key::Escape {
                    get_mut_esc(s).cancel_path_edit();
                    return true;
                }
                false
            })
            .build(&tokens.kit);

        let get_mut_cancel = Rc::clone(&get_mut);
        let cancel_btn = el()
            .key(SFTP_PATH_CANCEL_BTN_KEY)
            .role("button")
            .label("取消路径编辑")
            .size(18.0, 18.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .hover_fill(tokens.hover_bg)
            .on_press(move |s: &mut S, _tx: &mut Tx| {
                get_mut_cancel(s).cancel_path_edit();
            })
            .child(icon(&icons::CLOSE, 10.0).color(tokens.fg_muted));

        row()
            .key(SFTP_PATH_BAR_KEY)
            .w(0.0)
            .grow(1.0)
            .min_w(0.0)
            .h(26.0)
            .px(8.0)
            .gap(5.0)
            .items_center()
            .radius(6.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_strong)
            .clip_soft(6.0)
            .child(el().size(6.0, 6.0).radius(3.0).fill(status_dot_color))
            .child(
                el().key(SFTP_PATH_INPUT_KEY)
                    .w(0.0)
                    .grow(1.0)
                    .min_w(0.0)
                    .child(path_input),
            )
            .child(cancel_btn)
    } else {
        let get_mut_bar_edit = Rc::clone(&get_mut);
        let mut bar = row()
            .key(SFTP_PATH_BAR_KEY)
            .role("button")
            .label("编辑远端路径")
            .w(0.0)
            .grow(1.0)
            .min_w(0.0)
            .h(26.0)
            .px(8.0)
            .gap(3.0)
            .items_center()
            .radius(6.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_hairline)
            .hover_fill(tokens.hover_bg)
            .clip_soft(6.0)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                if get_mut_bar_edit(s).begin_path_edit() {
                    tx.focus_when_shown_in(SFTP_PATH_INPUT_KEY, "input", false);
                }
            })
            .child(el().size(6.0, 6.0).radius(3.0).fill(status_dot_color));

        let segs: Vec<&str> = current_path.split('/').filter(|s| !s.is_empty()).collect();
        if current_path == "." || current_path == "~" {
            bar = bar.child(
                text("~")
                    .font(TextStyle::new(11.0, 600.0).mono())
                    .color(tokens.terminal_fg),
            );
        } else if segs.is_empty() {
            bar = bar.child(
                text("/")
                    .font(TextStyle::new(11.0, 500.0).mono())
                    .color(tokens.terminal_fg),
            );
        } else {
            for (idx, seg) in segs.iter().enumerate() {
                let full_target = format!("/{}", segs[..=idx].join("/"));
                let is_last = idx + 1 == segs.len();
                let seg_el = if is_last {
                    // Clicking the current (last) segment enters direct path edit mode.
                    let get_mut_last = Rc::clone(&get_mut);
                    el().role("button")
                        .label("编辑当前路径")
                        .px(2.0)
                        .py(1.0)
                        .radius(3.0)
                        .hover_fill(tokens.active_bg)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            tx.instant();
                            if get_mut_last(s).begin_path_edit() {
                                tx.focus_when_shown_in(SFTP_PATH_INPUT_KEY, "input", false);
                            }
                        })
                        .child(
                            text((*seg).to_owned())
                                .font(TextStyle::new(11.0, 600.0).mono())
                                .color(tokens.terminal_fg)
                                .truncate(),
                        )
                } else {
                    let on_cmd_crumb = Rc::clone(&on_command);
                    el().role("button")
                        .label(format!("跳转到 {full_target}"))
                        .px(2.0)
                        .py(1.0)
                        .radius(3.0)
                        .hover_fill(tokens.active_bg)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            tx.instant();
                            if let Some(hid) = host_id {
                                on_cmd_crumb(
                                    s,
                                    AppCommand::SftpNavigate {
                                        host_id: hid,
                                        path: full_target.clone(),
                                    },
                                    tx,
                                );
                            }
                        })
                        .child(
                            text((*seg).to_owned())
                                .font(TextStyle::new(11.0, 400.0).mono())
                                .color(tokens.fg_secondary)
                                .truncate(),
                        )
                };
                bar = bar
                    .child(
                        text("/")
                            .font(TextStyle::new(10.5, 400.0).mono())
                            .color(tokens.fg_muted),
                    )
                    .child(seg_el);
            }
        }
        bar.child(spacer())
    };

    let path_for_copy = if current_path == "." {
        "~".to_owned()
    } else {
        current_path.clone()
    };
    let on_cmd_copy_path = Rc::clone(&on_command);
    let copy_path_btn = el()
        .key(SFTP_COPY_PATH_BTN_KEY)
        .role("button")
        .label("复制当前路径")
        .size(26.0, 26.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_cmd_copy_path(
                s,
                AppCommand::SftpCopyPath {
                    path: path_for_copy.clone(),
                },
                tx,
            );
        })
        .child(icon(&icons::COPY, 12.0).color(tokens.fg_secondary));

    let path_for_cd = current_path.clone();
    let on_cmd_cd_term = Rc::clone(&on_command);
    let cd_terminal_btn = el()
        .key(SFTP_CD_TERMINAL_BTN_KEY)
        .role("button")
        .label("将终端切换到当前目录")
        .size(26.0, 26.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            if let Some(hid) = host_id {
                on_cmd_cd_term(
                    s,
                    AppCommand::SftpCdInTerminal {
                        host_id: hid,
                        remote_path: path_for_cd.clone(),
                    },
                    tx,
                );
            }
        })
        .child(icon(&icons::TERMINAL, 12.0).color(tokens.fg_secondary));

    let on_cmd_follow = Rc::clone(&on_command);
    let follow_switch = app_kit::square_switch(follow_cwd, tokens)
        .key(SFTP_FOLLOW_CWD_BTN_KEY)
        .label(if follow_cwd {
            "关闭同步终端路径"
        } else {
            "开启同步终端路径"
        })
        .hide_label()
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            on_cmd_follow(s, AppCommand::SftpSetFollowCwd(!follow_cwd), tx);
        })
        .build(&tokens.kit);
    let follow_btn = row()
        .h(26.0)
        .px(6.0)
        .gap(4.0)
        .radius(6.0)
        .items_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            text("同步")
                .font(TextStyle::new(10.0, 500.0))
                .color(if follow_cwd {
                    tokens.terminal_fg
                } else {
                    tokens.fg_muted
                })
                .single_line(),
        )
        .child(follow_switch);

    let dual_pane = sftp.dual_pane();
    let get_mut_dual = Rc::clone(&get_mut);
    let on_cmd_dual = Rc::clone(&on_command);
    let dual_pane_btn = el()
        .key(SFTP_DUAL_PANE_BTN_KEY)
        .role("button")
        .label(if dual_pane {
            "关闭双栏传输"
        } else {
            "开启双栏传输"
        })
        .h(26.0)
        .px(6.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(if dual_pane {
            tokens.active_bg
        } else {
            tokens.surface_bg
        })
        .border(
            1.0,
            if dual_pane {
                tokens.border_strong
            } else {
                tokens.border_hairline
            },
        )
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            if let Some(cmd) = get_mut_dual(s).toggle_dual_pane() {
                on_cmd_dual(s, cmd, tx);
            }
        })
        .child(
            text("双栏")
                .font(TextStyle::new(10.0, if dual_pane { 600.0 } else { 500.0 }))
                .color(if dual_pane {
                    tokens.terminal_fg
                } else {
                    tokens.fg_muted
                })
                .single_line(),
        );

    let path_header = row()
        .w_full()
        .items_center()
        .gap(4.0)
        .child(breadcrumb_row)
        .child(copy_path_btn)
        .child(cd_terminal_btn)
        .child(dual_pane_btn)
        .child(follow_btn);

    // ---- Row 2: Compact Carbon Icon Toolbar ----
    let parent_path = parent_remote_path(&current_path);
    let on_cmd_up = Rc::clone(&on_command);
    let up_btn = toolbar_icon_btn(SFTP_UP_BTN_KEY, "上级目录", &icons::FOLDER_UP, "..", tokens)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            if let Some(hid) = host_id {
                on_cmd_up(
                    s,
                    AppCommand::SftpNavigate {
                        host_id: hid,
                        path: parent_path.clone(),
                    },
                    tx,
                );
            }
        });

    let path_for_refresh = current_path.clone();
    let on_cmd_refresh = Rc::clone(&on_command);
    let refresh_btn =
        toolbar_icon_only_btn(SFTP_REFRESH_BTN_KEY, "刷新目录", &icons::REFRESH, tokens).on_press(
            move |s: &mut S, tx: &mut Tx| {
                if let Some(hid) = host_id {
                    on_cmd_refresh(
                        s,
                        AppCommand::SftpRefresh {
                            host_id: hid,
                            path: path_for_refresh.clone(),
                        },
                        tx,
                    );
                }
            },
        );

    let get_mut_mkdir = Rc::clone(&get_mut);
    let mkdir_btn = toolbar_icon_btn(
        SFTP_MKDIR_BTN_KEY,
        "新建目录",
        &icons::FOLDER_PLUS,
        "目录",
        tokens,
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        if get_mut_mkdir(s).open_create_dir_prompt() {
            tx.focus_when_shown_in(SFTP_NAME_PROMPT_INPUT_KEY, "input", false);
        }
    });

    let show_hidden = sftp.show_hidden();
    let get_mut_hidden = Rc::clone(&get_mut);
    let hidden_btn = el()
        .key(SFTP_SHOW_HIDDEN_BTN_KEY)
        .role("button")
        .label(if show_hidden {
            "隐藏点文件"
        } else {
            "显示隐藏文件"
        })
        .h(24.0)
        .px(7.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(if show_hidden {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .border(
            1.0,
            if show_hidden {
                tokens.border_strong
            } else {
                tokens.border_hairline
            },
        )
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, _tx: &mut Tx| {
            let _ = get_mut_hidden(s).toggle_show_hidden();
        })
        .child(
            text(".*")
                .font(TextStyle::new(10.5, if show_hidden { 600.0 } else { 400.0 }).mono())
                .color(if show_hidden {
                    tokens.terminal_fg
                } else {
                    tokens.fg_muted
                }),
        );

    let get_mut_rename = Rc::clone(&get_mut);
    let rename_btn = toolbar_text_btn(SFTP_RENAME_BTN_KEY, "重命名所选项", "重命名", tokens)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            if get_mut_rename(s).open_rename_selected_prompt() {
                tx.focus_when_shown_in(SFTP_NAME_PROMPT_INPUT_KEY, "input", false);
            }
        });

    let get_edit = Rc::clone(&get);
    let on_cmd_edit = Rc::clone(&on_command);
    let edit_btn = toolbar_text_btn(SFTP_EDIT_BTN_KEY, "安全编辑所选文件", "编辑", tokens)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            let st = get_edit(s);
            if let (Some(hid), Some(entry)) = (st.active_host_id(), st.selected_entry())
                && !entry.is_dir()
            {
                let remote_path = entry.path.clone();
                let pane_id = st.active_pane_id();
                on_cmd_edit(
                    s,
                    AppCommand::SftpOpenRemoteEdit {
                        host_id: hid,
                        remote_path,
                        tab_id: None,
                        pane_id,
                    },
                    tx,
                );
            }
        });

    let get_dl = Rc::clone(&get);
    let on_cmd_dl = Rc::clone(&on_command);
    let download_btn = toolbar_text_btn(SFTP_DOWNLOAD_BTN_KEY, "下载所选文件或目录", "↓", tokens)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            let st = get_dl(s);
            if let (Some(hid), Some(entry)) = (st.active_host_id(), st.selected_entry()) {
                let local_path = st.download_path_for_entry(entry);
                let cmd = if entry.is_dir() {
                    AppCommand::SftpDownloadDir {
                        host_id: hid,
                        remote_path: entry.path.clone(),
                        local_dir: local_path,
                    }
                } else {
                    AppCommand::SftpDownloadFile {
                        host_id: hid,
                        remote_path: entry.path.clone(),
                        local_path,
                    }
                };
                on_cmd_dl(s, cmd, tx);
            }
        });

    let get_del = Rc::clone(&get);
    let on_cmd_del = Rc::clone(&on_command);
    let delete_btn = toolbar_text_btn(SFTP_DELETE_BTN_KEY, "删除所选项", "删除", tokens).on_press(
        move |s: &mut S, tx: &mut Tx| {
            let st = get_del(s);
            if let (Some(hid), Some(entry)) = (st.active_host_id(), st.selected_entry()) {
                let path = entry.path.clone();
                let is_dir = entry.is_dir();
                on_cmd_del(
                    s,
                    AppCommand::SftpRequestDelete {
                        host_id: hid,
                        path,
                        is_dir,
                    },
                    tx,
                );
            }
        },
    );

    let toolbar = row()
        .w_full()
        .gap(4.0)
        .items_center()
        .child(up_btn)
        .child(mkdir_btn)
        .child(refresh_btn)
        .child(hidden_btn)
        .child(spacer())
        .child(rename_btn)
        .child(edit_btn)
        .child(download_btn)
        .child(delete_btn);

    // ---- Row 3: Compact Inline Directory Filter (`TextInput`, zero remote RPCs) ----
    let filter_has_text = !sftp.filter_query().is_empty();
    let get_mut_fedit = Rc::clone(&get_mut);
    let get_mut_fchange = Rc::clone(&get_mut);
    let get_mut_ffocus = Rc::clone(&get_mut);
    let get_mut_fesc = Rc::clone(&get_mut);
    let filter_input = TextInput::new(sftp.filter_edit())
        .label("筛选当前目录")
        .placeholder("筛选当前目录...")
        .plain()
        .width(None)
        .height(20.0)
        .text_style(TextStyle::new(11.0, 400.0).lh(15.0))
        .on_edit(move |s: &mut S| get_mut_fedit(s).filter_edit_mut())
        .on_change(move |s: &mut S, _tx: &mut Tx| {
            get_mut_fchange(s).sync_filter_from_edit();
        })
        .on_focus_change(move |s: &mut S, focused: bool, _tx: &mut Tx| {
            get_mut_ffocus(s).set_filter_focused(focused);
        })
        .on_key_preview(move |s: &mut S, ev: &KeyEvent, _tx: &mut Tx| {
            if ev.key == Key::Escape {
                let st = get_mut_fesc(s);
                st.clear_filter();
                st.set_filter_focused(false);
                return true;
            }
            false
        })
        .build(&tokens.kit);

    let mut filter_bar = row()
        .key(SFTP_FILTER_BAR_KEY)
        .w_full()
        .h(26.0)
        .px(8.0)
        .gap(6.0)
        .items_center()
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(
            1.0,
            if sftp.is_filter_focused() {
                tokens.border_strong
            } else {
                tokens.border_hairline
            },
        )
        .child(icon(&icons::SEARCH, 12.0).color(tokens.fg_muted))
        .child(
            el().key(SFTP_FILTER_INPUT_KEY)
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .child(filter_input),
        );

    if filter_has_text {
        let get_mut_clear = Rc::clone(&get_mut);
        filter_bar = filter_bar.child(
            el().key(SFTP_FILTER_CLEAR_BTN_KEY)
                .role("button")
                .label("清空筛选")
                .size(18.0, 18.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .hover_fill(tokens.hover_bg)
                .on_press(move |s: &mut S, _tx: &mut Tx| {
                    get_mut_clear(s).clear_filter();
                })
                .child(icon(&icons::CLOSE, 10.0).color(tokens.fg_muted)),
        );
    }

    let top_section = col()
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(6.0)
        .child(path_header)
        .child(toolbar)
        .child(filter_bar);

    // ---- Virtualized File Table (`rune-kit` `Table` + semantic SVG icons) ----
    let get_table = Rc::clone(&get);
    let get_table_mut = Rc::clone(&get_mut);
    let get_len = Rc::clone(&get);
    let get_row_id = Rc::clone(&get);
    let get_cell = Rc::clone(&get);
    let get_mut_sort = Rc::clone(&get_mut);
    let get_open = Rc::clone(&get);
    let on_cmd_open = Rc::clone(&on_command);
    let get_row = Rc::clone(&get);
    let get_row_ctx = Rc::clone(&get);
    let tokens_for_cell = tokens.clone();
    let on_ctx_row = on_context.clone();

    let total_count = sftp.visible_len();
    let name_col_title = format!("名称 ({total_count})");

    // Match Table's internal `bg_base` (used by sticky header) to `tokens.chrome_bg` so light/dark
    // modes never show a mismatched white/black header or column strip, and unify every column's
    // typography at 11.5px.
    let mut table_kit = tokens.kit.clone();
    table_kit.c.bg_base = tokens.chrome_bg;
    let mut table_style = TableStyle::from_kit(&table_kit);
    table_style.row_height = 28.0;
    table_style.header_height = 28.0;
    table_style.cell_pad = 8.0;
    table_style.font = TextStyle::new(11.5, 400.0);
    table_style.mono = TextStyle::new(11.5, 400.0).mono().features("'tnum' 1");
    table_style.header_font = TextStyle::new(11.5, 500.0);
    let row_hover_bg = tokens.hover_bg;

    let file_table = Table::new(
        move |s: &S| &get_table(s).file_table,
        move |s: &mut S| &mut get_table_mut(s).file_table,
        move |s: &S| get_len(s).visible_len(),
        move |s: &S, i| Cow::Borrowed(get_row_id(s).visible_entry(i).path.as_str()),
    )
    .key(SFTP_FILE_TABLE_KEY)
    .name("远端 SFTP 文件")
    .style(table_style)
    .scroll_wide(true)
    .frozen_columns(0)
    .zebra(false)
    .column(
        TableColumn::new("name", name_col_title)
            .width(156.0)
            .min(130.0)
            .sortable(),
    )
    .column(
        TableColumn::new("kind", "类型")
            .width(76.0)
            .min(60.0)
            .sortable(),
    )
    .column(
        TableColumn::new("size", "大小")
            .width(68.0)
            .min(54.0)
            .align(Align::End)
            .sortable(),
    )
    .column(
        TableColumn::new("modified", "修改日期")
            .width(134.0)
            .min(126.0)
            .sortable(),
    )
    .column(TableColumn::new("mode", "权限").width(54.0).min(48.0))
    .cell(move |s: &S, i, col_id| {
        let entry = get_cell(s).visible_entry(i);
        match col_id {
            "name" => {
                let (ic, ic_color) = sftp_entry_icon(entry, &tokens_for_cell);
                let is_hidden = entry.name.starts_with('.');
                let name_color = if is_hidden {
                    tokens_for_cell.fg_muted
                } else {
                    tokens_for_cell.terminal_fg
                };
                let mut name_row = row()
                    .w_full()
                    .gap(6.0)
                    .items_center()
                    .min_w(0.0)
                    .child(icon(ic, 14.0).color(ic_color))
                    .child(
                        text(entry.name.clone())
                            .font(
                                TextStyle::new(11.5, if entry.is_dir() { 500.0 } else { 400.0 })
                                    .mono(),
                            )
                            .color(name_color)
                            .truncate()
                            .shrink(),
                    );
                if entry.kind == SftpEntryKind::Symlink
                    && let Some(target) = entry.symlink_target.as_deref()
                {
                    name_row = name_row.child(
                        text(format!("-> {target}"))
                            .font(TextStyle::new(11.5, 400.0).mono())
                            .color(tokens_for_cell.fg_muted)
                            .truncate()
                            .shrink(),
                    );
                }
                Cell::el(name_row)
            }
            "kind" => Cell::text(format_entry_type(entry).to_owned()).muted(),
            "modified" => Cell::text(format_modified_epoch(entry.modified_epoch_secs))
                .muted()
                .mono(),
            "mode" => Cell::text(format_permissions(entry.permissions))
                .muted()
                .mono(),
            _ => {
                if entry.is_dir() {
                    Cell::text("— ›").muted().mono()
                } else {
                    Cell::text(format_bytes(entry.size)).muted().mono()
                }
            }
        }
    })
    .on_sort(move |s: &mut S, col_id, dir, _| {
        get_mut_sort(s).react_sort(col_id, dir);
    })
    .on_open(move |s: &mut S, row_path, tx| {
        tx.instant();
        let sftp_ref = get_open(s);
        let Some(hid) = sftp_ref.active_host_id() else {
            return;
        };
        if let Some(entry) = sftp_ref.entry_by_path(row_path) {
            if entry.is_dir() {
                let path = entry.path.clone();
                on_cmd_open(s, AppCommand::SftpNavigate { host_id: hid, path }, tx);
            } else if entry.kind == SftpEntryKind::Symlink
                && let Some(dest) = SftpBrowserState::symlink_jump_destination(entry)
            {
                on_cmd_open(
                    s,
                    AppCommand::SftpNavigate {
                        host_id: hid,
                        path: dest,
                    },
                    tx,
                );
            } else {
                let remote_path = entry.path.clone();
                let local_path = sftp_ref.download_path_for_entry(entry);
                on_cmd_open(
                    s,
                    AppCommand::SftpDownloadFile {
                        host_id: hid,
                        remote_path,
                        local_path,
                    },
                    tx,
                );
            }
        }
    })
    .row(move |s: &S, i, mut row_el| {
        let sftp_ref = get_row(s);
        let entry = sftp_ref.visible_entry(i);
        let is_dir = entry.is_dir();
        let entry_path = entry.path.as_str();
        if !sftp_ref.file_table.is_selected(entry_path) {
            row_el = row_el.hover(Color::TRANSPARENT).hover_fill(row_hover_bg);
        }
        if let Some(ctx_cb) = &on_ctx_row {
            let cb = Rc::clone(ctx_cb);
            let get_ctx = Rc::clone(&get_row_ctx);
            let path_for_ctx = entry_path.to_owned();
            row_el = row_el.on_secondary_press(move |s: &mut S, p: PointerPress, tx: &mut Tx| {
                if let Some(target_entry) = get_ctx(s).entry_by_path(&path_for_ctx).cloned() {
                    cb(s, SftpContextTarget::Entry(target_entry), [p.x, p.y], tx);
                }
            });
        }
        if is_dir {
            return row_el;
        }
        let drag_path = entry_path.to_owned();
        row_el.drag_out(move |_: &S| Some(DragItem::new().text(drag_path.clone())))
    })
    .build(state, &table_kit)
    .grow(1.0)
    .min_h(0.0);

    // ---- Drop Zone Container (Drag-and-drop local files to upload into current_path) ----
    let get_mut_hover = Rc::clone(&get_mut);
    let get_mut_drop = Rc::clone(&get_mut);
    let on_cmd_drop = Rc::clone(&on_command);
    let drop_target_path = current_path.clone();

    let mut table_frame = col()
        .key("vard-sftp-dropzone")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(tokens.chrome_bg)
        .clip_soft(0.0)
        .on_drop_hover(move |s: &mut S, over, _| {
            get_mut_hover(s).drop_hovered = over;
        })
        .on_drop_files(move |s: &mut S, files: &[PathBuf], tx: &mut Tx| {
            let st = get_mut_drop(s);
            st.drop_hovered = false;
            if let Some(hid) = st.active_host_id()
                && !files.is_empty()
            {
                on_cmd_drop(
                    s,
                    AppCommand::SftpUploadFiles {
                        host_id: hid,
                        local_paths: files.to_vec(),
                        remote_dir: drop_target_path.clone(),
                    },
                    tx,
                );
            }
        })
        .child(file_table);

    if sftp.drop_hovered {
        table_frame = table_frame.border(1.5, tokens.ok_fg);
    }
    if let Some(ctx_cb) = on_context {
        let vp_path = current_path;
        table_frame =
            table_frame.on_secondary_press(move |s: &mut S, p: PointerPress, tx: &mut Tx| {
                ctx_cb(
                    s,
                    SftpContextTarget::EmptyViewport {
                        current_path: vp_path.clone(),
                    },
                    [p.x, p.y],
                    tx,
                );
            });
    }

    // ---- Inline Name Prompt Bar (+Dir / Rename) ----
    let name_prompt_bar = sftp.name_prompt().map(|prompt| {
        let prompt_label = match &prompt.kind {
            SftpNamePromptKind::CreateDir { .. } => "新建目录",
            SftpNamePromptKind::Rename { .. } => "重命名",
        };
        let get_mut_edit = Rc::clone(&get_mut);
        let get_mut_change = Rc::clone(&get_mut);
        let get_mut_focus = Rc::clone(&get_mut);
        let get_mut_submit = Rc::clone(&get_mut);
        let on_cmd_submit = Rc::clone(&on_command);
        let get_mut_esc = Rc::clone(&get_mut);
        let prompt_input = TextInput::new(sftp.name_prompt_edit())
            .label(prompt_label)
            .placeholder("输入名称，按回车确认...")
            .plain()
            .width(None)
            .height(22.0)
            .text_style(TextStyle::new(11.0, 400.0).mono().lh(16.0))
            .on_edit(move |s: &mut S| get_mut_edit(s).name_prompt_edit_mut())
            .on_change(move |s: &mut S, _tx: &mut Tx| {
                get_mut_change(s).sync_name_prompt_from_edit();
            })
            .on_focus_change(move |s: &mut S, focused: bool, _tx: &mut Tx| {
                get_mut_focus(s).set_name_prompt_focused(focused);
            })
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                let st = get_mut_submit(s);
                st.sync_name_prompt_from_edit();
                if let Some(cmd) = st.take_name_prompt_command() {
                    on_cmd_submit(s, cmd, tx);
                }
            })
            .on_key_preview(move |s: &mut S, ev: &KeyEvent, _tx: &mut Tx| {
                if ev.key == Key::Escape {
                    get_mut_esc(s).cancel_name_prompt();
                    return true;
                }
                false
            })
            .build(&tokens.kit);

        let get_mut_confirm = Rc::clone(&get_mut);
        let on_cmd_confirm = Rc::clone(&on_command);
        let ok_btn = el()
            .key(SFTP_NAME_PROMPT_CONFIRM_BTN_KEY)
            .role("button")
            .label("确认名称")
            .h(24.0)
            .px(8.0)
            .radius(5.0)
            .items_center()
            .justify_center()
            .fill(tokens.btn_primary_bg)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                let st = get_mut_confirm(s);
                st.sync_name_prompt_from_edit();
                if let Some(cmd) = st.take_name_prompt_command() {
                    on_cmd_confirm(s, cmd, tx);
                }
            })
            .child(
                text("确认")
                    .font(TextStyle::new(10.5, 600.0))
                    .color(tokens.btn_primary_fg),
            );
        let get_mut_cancel = Rc::clone(&get_mut);
        let cancel_btn = el()
            .key(SFTP_NAME_PROMPT_CANCEL_BTN_KEY)
            .role("button")
            .label("取消名称输入")
            .size(22.0, 22.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .hover_fill(tokens.hover_bg)
            .on_press(move |s: &mut S, _tx: &mut Tx| {
                get_mut_cancel(s).cancel_name_prompt();
            })
            .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted));

        el().w_full().px(10.0).pb(6.0).child(
            row()
                .key(SFTP_NAME_PROMPT_KEY)
                .w_full()
                .items_center()
                .gap(6.0)
                .px(8.0)
                .py(5.0)
                .radius(6.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_strong)
                .child(
                    text(prompt_label)
                        .font(TextStyle::new(10.0, 600.0).mono())
                        .color(tokens.fg_secondary),
                )
                .child(
                    el().key(SFTP_NAME_PROMPT_INPUT_KEY)
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .child(prompt_input),
                )
                .child(ok_btn)
                .child(cancel_btn),
        )
    });

    // ---- Active Safe-Edit Sessions Banner ----
    let get_mut_banner = Rc::clone(&get_mut) as Rc<dyn Fn(&mut S) -> &mut SftpBrowserState>;
    let on_cmd_banner = Rc::clone(&on_command) as CommandCallback<S>;
    let edit_banner = build_active_edits_banner(
        sftp.active_edit_sessions(),
        tokens,
        get_mut_banner,
        on_cmd_banner,
    );

    let peer_pane_section = if sftp.dual_pane() {
        Some(build_peer_pane(
            state,
            sftp,
            tokens,
            Rc::clone(&get) as Rc<dyn Fn(&S) -> &SftpBrowserState>,
            Rc::clone(&get_mut) as Rc<dyn Fn(&mut S) -> &mut SftpBrowserState>,
            Rc::clone(&on_command) as CommandCallback<S>,
        ))
    } else {
        None
    };

    let mut panel = col()
        .key(SFTP_PANEL_KEY)
        .w_full()
        .h_full()
        .fill(tokens.chrome_bg)
        .clip_soft(0.0)
        .child(top_section);

    if let Some(prompt_bar) = name_prompt_bar {
        panel = panel.child(prompt_bar);
    }

    if let Some(banner) = edit_banner {
        panel = panel.child(banner);
    }

    if let Some(err) = sftp.last_error() {
        panel = panel.child(
            el().w_full().px(10.0).pb(6.0).child(
                el().w_full()
                    .px(8.0)
                    .py(5.0)
                    .radius(6.0)
                    .fill(tokens.err_bg)
                    .border(1.0, Color::srgb(0xEF4444).alpha(0.35))
                    .child(
                        text(err.to_owned())
                            .font(TextStyle::new(10.5, 500.0).mono())
                            .color(tokens.err_fg),
                    ),
            ),
        );
    }

    if sftp.is_loading() && sftp.visible_len() == 0 && sftp.last_error().is_none() {
        panel = panel.child(
            row()
                .key("vard-sftp-loading-bar")
                .w_full()
                .px(10.0)
                .pb(6.0)
                .gap(6.0)
                .items_center()
                .child(icon(&icons::SPINNER, 11.0).color(tokens.fg_muted))
                .child(
                    text("正在加载目录…")
                        .font(TextStyle::new(10.5, 400.0))
                        .color(tokens.fg_muted),
                ),
        );
    }

    let mut panel = panel
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(table_frame);
    if let Some(peer_pane) = peer_pane_section {
        panel = panel
            .child(el().w_full().h(1.0).fill(tokens.border_strong))
            .child(peer_pane);
    }
    if let Some(archive) = sftp.archive().cloned() {
        let status_text = if let Some(err) = archive.error.as_deref() {
            format!("压缩包下载失败：{err}")
        } else if archive.completed {
            if archive.used_fallback {
                format!(
                    "远端无 tar，已回退递归下载：{}",
                    archive.local_path.display()
                )
            } else {
                format!("压缩包已保存：{}", archive.local_path.display())
            }
        } else if archive.used_fallback {
            format!("正在递归下载目录… {} 字节", archive.bytes_transferred)
        } else {
            format!("正在流式下载 tar.gz… {} 字节", archive.bytes_transferred)
        };
        let mut banner = row()
            .key(SFTP_ARCHIVE_BANNER_KEY)
            .w_full()
            .px(10.0)
            .py(6.0)
            .gap(6.0)
            .items_center()
            .fill(tokens.chrome_bg)
            .child(
                text(status_text)
                    .font(TextStyle::new(10.5, 500.0).mono())
                    .color(if archive.error.is_some() {
                        tokens.err_fg
                    } else {
                        tokens.fg_secondary
                    })
                    .w(0.0)
                    .grow(1.0)
                    .min_w(0.0)
                    .truncate(),
            );
        if !archive.completed {
            let get_mut_cancel = Rc::clone(&get_mut);
            let on_cmd_cancel = Rc::clone(&on_command);
            banner = banner.child(
                el().key(SFTP_ARCHIVE_CANCEL_BTN_KEY)
                    .role("button")
                    .label("取消压缩包下载")
                    .px(8.0)
                    .py(3.0)
                    .radius(5.0)
                    .fill(tokens.surface_bg)
                    .border(1.0, tokens.border_strong)
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        tx.instant();
                        if let Some(cmd) = get_mut_cancel(s).react_cancel_archive_download() {
                            on_cmd_cancel(s, cmd, tx);
                        }
                    })
                    .child(
                        text("取消")
                            .font(TextStyle::new(10.5, 500.0))
                            .color(tokens.terminal_fg)
                            .single_line(),
                    ),
            );
        }
        panel = panel.child(banner);
    }
    panel
}

fn build_peer_pane<S: 'static>(
    state: &S,
    sftp: &SftpBrowserState,
    tokens: &EnvironmentTokens,
    get: Rc<dyn Fn(&S) -> &SftpBrowserState>,
    get_mut: Rc<dyn Fn(&mut S) -> &mut SftpBrowserState>,
    on_command: CommandCallback<S>,
) -> El {
    let is_local = matches!(sftp.peer_target(), SftpPeerTarget::Local { .. });
    let peer_host_id = match sftp.peer_target() {
        SftpPeerTarget::Remote { host_id, .. } => Some(*host_id),
        SftpPeerTarget::Local { .. } => None,
    };
    let peer_path_label = match sftp.peer_target() {
        SftpPeerTarget::Local { path } => format!("本机 · {}", path.display()),
        SftpPeerTarget::Remote {
            host_label, path, ..
        } => format!("{host_label} · {path}"),
    };

    let get_mut_local = Rc::clone(&get_mut);
    let on_cmd_local = Rc::clone(&on_command);
    let mut target_bar = row().w_full().gap(4.0).items_center().scroll_x().child(
        el().key(SFTP_PEER_LOCAL_BTN_KEY)
            .role("button")
            .label("切换对端为本机")
            .h(22.0)
            .px(7.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .fill(if is_local {
                tokens.active_bg
            } else {
                tokens.surface_bg
            })
            .border(
                1.0,
                if is_local {
                    tokens.border_strong
                } else {
                    tokens.border_hairline
                },
            )
            .hover_fill(tokens.hover_bg)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                let cmd = get_mut_local(s).select_peer_local(None);
                on_cmd_local(s, cmd, tx);
            })
            .child(
                text("本机")
                    .font(TextStyle::new(10.0, if is_local { 600.0 } else { 400.0 }))
                    .color(tokens.terminal_fg)
                    .single_line(),
            ),
    );

    let active_primary = sftp.active_host_id();
    for (hid, hlabel) in sftp
        .available_hosts()
        .iter()
        .filter(|(hid, _)| Some(*hid) != active_primary)
    {
        let hid = *hid;
        let hlabel = hlabel.clone();
        let active = peer_host_id == Some(hid);
        let get_mut_h = Rc::clone(&get_mut);
        let on_cmd_h = Rc::clone(&on_command);
        let label_for_cb = hlabel.clone();
        target_bar = target_bar.child(
            el().key(sftp_peer_host_btn_key(hid))
                .role("button")
                .label(format!("切换对端主机 {hlabel}"))
                .h(22.0)
                .px(7.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(if active {
                    tokens.active_bg
                } else {
                    tokens.surface_bg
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let cmd = get_mut_h(s).select_peer_remote(hid, label_for_cb.clone());
                    on_cmd_h(s, cmd, tx);
                })
                .child(
                    text(hlabel)
                        .font(TextStyle::new(10.0, if active { 600.0 } else { 400.0 }))
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        );
    }

    let get_mut_up = Rc::clone(&get_mut);
    let on_cmd_up = Rc::clone(&on_command);
    let peer_up_btn = el()
        .key(SFTP_PEER_UP_BTN_KEY)
        .role("button")
        .label("对端上级目录")
        .h(22.0)
        .px(6.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            if let Some(cmd) = get_mut_up(s).peer_navigate_up() {
                on_cmd_up(s, cmd, tx);
            }
        })
        .child(
            text("..")
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(tokens.fg_secondary)
                .single_line(),
        );

    let get_out = Rc::clone(&get);
    let on_cmd_out = Rc::clone(&on_command);
    let out_btn = el()
        .key(SFTP_PEER_TRANSFER_OUT_KEY)
        .role("button")
        .label("主栏传输至对端")
        .h(22.0)
        .px(7.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .fill(tokens.btn_primary_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            if let Some(cmd) = get_out(s).transfer_primary_to_peer() {
                on_cmd_out(s, cmd, tx);
            }
        })
        .child(
            text("↓ 传至对端")
                .font(TextStyle::new(10.0, 600.0))
                .color(tokens.btn_primary_fg)
                .single_line(),
        );

    let get_in = Rc::clone(&get);
    let on_cmd_in = Rc::clone(&on_command);
    let in_btn = el()
        .key(SFTP_PEER_TRANSFER_IN_KEY)
        .role("button")
        .label("对端传输至主栏")
        .h(22.0)
        .px(7.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_strong)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            if let Some(cmd) = get_in(s).transfer_peer_to_primary() {
                on_cmd_in(s, cmd, tx);
            }
        })
        .child(
            text("↑ 传至主栏")
                .font(TextStyle::new(10.0, 600.0))
                .color(tokens.terminal_fg)
                .single_line(),
        );

    let action_row = row()
        .w_full()
        .gap(5.0)
        .items_center()
        .child(peer_up_btn)
        .child(
            text(peer_path_label)
                .font(TextStyle::new(10.0, 400.0).mono())
                .color(tokens.fg_muted)
                .truncate()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0),
        )
        .child(out_btn)
        .child(in_btn);

    let list_col: El = if let Some(err) = sftp.peer_error() {
        col().w_full().h(0.0).grow(1.0).min_h(0.0).child(
            text(err.to_owned())
                .font(TextStyle::new(10.0, 400.0))
                .color(tokens.err_fg)
                .w_full()
                .wrap(),
        )
    } else if sftp.peer_loading() && sftp.peer_entries().is_empty() {
        col().w_full().h(0.0).grow(1.0).min_h(0.0).child(
            text("正在读取对端目录…")
                .font(TextStyle::new(10.5, 400.0))
                .color(tokens.fg_muted),
        )
    } else if sftp.peer_entries().is_empty() {
        col().w_full().h(0.0).grow(1.0).min_h(0.0).child(
            text("目录为空")
                .font(TextStyle::new(10.5, 400.0))
                .color(tokens.fg_muted),
        )
    } else {
        let mut peer_kit = tokens.kit.clone();
        peer_kit.c.bg_base = tokens.chrome_bg;
        let mut peer_style = TableStyle::from_kit(&peer_kit);
        peer_style.row_height = 24.0;
        peer_style.header_height = 24.0;
        peer_style.cell_pad = 6.0;
        peer_style.font = TextStyle::new(10.5, 400.0);
        peer_style.mono = TextStyle::new(10.5, 400.0).mono().features("'tnum' 1");
        peer_style.header_font = TextStyle::new(10.5, 500.0);
        let peer_hover_bg = tokens.hover_bg;

        let get_pt = Rc::clone(&get);
        let get_pt_mut = Rc::clone(&get_mut);
        let get_plen = Rc::clone(&get);
        let get_pid = Rc::clone(&get);
        let get_pcell = Rc::clone(&get);
        let get_prow = Rc::clone(&get);
        let get_pmut_sel = Rc::clone(&get_mut);
        let get_pmut_open = Rc::clone(&get_mut);
        let on_cmd_popen = Rc::clone(&on_command);
        let tokens_pcell = tokens.clone();

        let peer_count = sftp.peer_entries().len();
        Table::new(
            move |s: &S| &get_pt(s).peer_table,
            move |s: &mut S| &mut get_pt_mut(s).peer_table,
            move |s: &S| get_plen(s).peer_entries().len(),
            move |s: &S, i| Cow::Borrowed(get_pid(s).peer_entries()[i].path.as_str()),
        )
        .key("vard-sftp-peer-table")
        .name("对端目录文件")
        .style(peer_style)
        .scroll_wide(true)
        .frozen_columns(0)
        .zebra(false)
        .column(
            TableColumn::new("name", format!("对端名称 ({peer_count})"))
                .width(156.0)
                .min(110.0),
        )
        .column(TableColumn::new("kind", "类型").width(68.0).min(54.0))
        .column(
            TableColumn::new("size", "大小")
                .width(64.0)
                .min(48.0)
                .align(Align::End),
        )
        .cell(move |s: &S, i, col_id| {
            let entry = &get_pcell(s).peer_entries()[i];
            match col_id {
                "name" => {
                    let (glyph, glyph_color) = sftp_entry_icon(entry, &tokens_pcell);
                    Cell::el(
                        row()
                            .w_full()
                            .gap(5.0)
                            .items_center()
                            .min_w(0.0)
                            .child(icon(glyph, 11.0).color(glyph_color))
                            .child(
                                text(entry.name.clone())
                                    .font(TextStyle::new(10.5, 400.0).mono())
                                    .color(tokens_pcell.terminal_fg)
                                    .truncate()
                                    .shrink(),
                            ),
                    )
                }
                "kind" => Cell::text(format_entry_type(entry).to_owned()).muted(),
                _ => {
                    if entry.is_dir() {
                        Cell::text("— ›").muted().mono()
                    } else {
                        Cell::text(format_bytes(entry.size)).muted().mono()
                    }
                }
            }
        })
        .on_select(move |s: &mut S, row_path, _| {
            get_pmut_sel(s).select_peer_entry(row_path.to_owned());
        })
        .on_open(move |s: &mut S, row_path, tx| {
            tx.instant();
            let st = get_pmut_open(s);
            if let Some(entry) = st.peer_entry_by_path(row_path).cloned()
                && let Some(cmd) = st.peer_open_entry(&entry)
            {
                on_cmd_popen(s, cmd, tx);
            }
        })
        .row(move |s: &S, i, mut row_el| {
            let sftp_ref = get_prow(s);
            let entry = &sftp_ref.peer_entries()[i];
            if sftp_ref.peer_selected_path() != Some(entry.path.as_str()) {
                row_el = row_el.hover(Color::TRANSPARENT).hover_fill(peer_hover_bg);
            }
            row_el
        })
        .build(state, &peer_kit)
        .w_full()
        .h(0.0)
        .grow(1.0)
        .min_h(0.0)
    };

    col()
        .key(SFTP_PEER_PANE_KEY)
        .w_full()
        .h(0.0)
        .grow(0.85)
        .min_h(120.0)
        .px(10.0)
        .py(6.0)
        .gap(5.0)
        .fill(tokens.chrome_bg)
        .child(target_bar)
        .child(action_row)
        .child(list_col)
}

/// Mounts the pre-upload `rune_kit::diff::DiffView` modal overlay styled in Carbon minimalism.
pub fn build_sftp_diff_overlay<S: 'static>(
    state: &S,
    tokens: &EnvironmentTokens,
    get: impl Fn(&S) -> &SftpBrowserState + 'static,
    get_mut: impl Fn(&mut S) -> &mut SftpBrowserState + 'static,
    on_command: impl Fn(&mut S, AppCommand, &mut Tx) + 'static,
    overlays: &mut Vec<El>,
) {
    let get = Rc::new(get);
    let get_mut = Rc::new(get_mut);
    let on_command = Rc::new(on_command);

    let sftp = get(state);
    let Some(session) = sftp.active_diff_session().cloned() else {
        return;
    };

    let kit = &tokens.kit;
    let edit_id = session.edit_id;
    let is_conflict = session.status == SftpEditStatus::Conflict;
    let is_uploading = session.status == SftpEditStatus::Uploading;
    let diff_mode = sftp.diff_mode();
    let (adds, dels) = sftp
        .diff_state()
        .files()
        .iter()
        .fold((0usize, 0usize), |(a, d), f| {
            (a + f.additions(), d + f.deletions())
        });

    let next_mode = match diff_mode {
        DiffMode::Unified => DiffMode::Split,
        DiffMode::Split => DiffMode::Unified,
    };
    let get_mut_mode = Rc::clone(&get_mut);
    let mode_btn = el()
        .key(SFTP_DIFF_MODE_BTN_KEY)
        .role("button")
        .label("切换差异视图模式")
        .px(8.0)
        .py(3.5)
        .radius(5.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_mode(s).set_diff_mode(next_mode);
        })
        .child(
            text(match diff_mode {
                DiffMode::Unified => "视图：单栏",
                DiffMode::Split => "视图：并排",
            })
            .font(TextStyle::new(10.5, 500.0))
            .color(tokens.terminal_fg),
        );

    let dev_badge = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
    let stg_badge = EnvironmentTokens::badge_for(Environment::Staging, tokens.dark);

    let summary_row = row()
        .w_full()
        .items_center()
        .gap(8.0)
        .child(
            el().px(6.0).py(2.0).radius(4.0).fill(dev_badge.bg).child(
                text("DIFF")
                    .font(TextStyle::new(10.0, 600.0).mono())
                    .color(dev_badge.fg),
            ),
        )
        .child(
            text(if is_conflict {
                format!("⚠ 远端文件已被修改 · +{adds} -{dels}")
            } else {
                format!("✓ 远端 SHA-256 一致 · +{adds} -{dels}")
            })
            .font(TextStyle::new(11.0, 500.0).mono())
            .color(if is_conflict {
                stg_badge.fg
            } else {
                tokens.ok_fg
            })
            .truncate()
            .grow(1.0)
            .shrink(),
        )
        .child(mode_btn);

    let get_diff = Rc::clone(&get);
    let get_diff_mut = Rc::clone(&get_mut);
    let diff_el = DiffView::new(
        move |s: &S| get_diff(s).diff_state(),
        move |s: &mut S| get_diff_mut(s).diff_state_mut(),
    )
    .key(SFTP_DIFF_VIEW_KEY)
    .build(state, kit);

    let diff_frame = el()
        .w_full()
        .h(260.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(
            1.0,
            if is_conflict {
                stg_badge.border
            } else {
                tokens.border_hairline
            },
        )
        .clip_rounded(6.0)
        .child(diff_el);

    let mut body = col().w_full().gap(8.0).child(summary_row);

    if is_conflict && let Some(conflict) = &session.conflict {
        let base_short = short_hash(&conflict.baseline_hash);
        let remote_short = short_hash(&conflict.remote_hash);
        let conflict_banner = col()
            .key(SFTP_DIFF_CONFLICT_BANNER_KEY)
            .w_full()
            .px(10.0)
            .py(8.0)
            .gap(3.0)
            .radius(6.0)
            .fill(tokens.warn_bg)
            .border(1.0, stg_badge.border)
            .child(
                text("检测到远端文件冲突 — 已阻断上传（禁止静默覆盖）")
                    .font(TextStyle::new(11.0, 600.0))
                    .color(stg_badge.fg),
            )
            .child(
                text(format!(
                    "远端文件自基线拉取后已发生变更 (sha256 {base_short} -> {remote_short}, {} -> {} B)。请重新拉取远端或显式强制覆盖。",
                    conflict.baseline_size, conflict.remote_size
                ))
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(tokens.fg_secondary)
                .wrap(),
            );
        body = body.child(conflict_banner);
    }

    if let Some(err) = session.last_error.as_deref() {
        body = body.child(
            el().w_full()
                .px(8.0)
                .py(5.0)
                .radius(5.0)
                .fill(tokens.err_bg)
                .border(1.0, Color::srgb(0xEF4444).alpha(0.4))
                .child(
                    text(err.to_owned())
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.err_fg),
                ),
        );
    }

    body = body.child(diff_frame);

    // ---- Footer Actions ----
    let on_cmd_close_sess = Rc::clone(&on_command);
    let get_mut_close_sess = Rc::clone(&get_mut);
    let close_session_btn = Button::new("关闭编辑会话")
        .variant(ButtonVariant::Ghost)
        .build(kit)
        .key(SFTP_DIFF_CLOSE_SESSION_BTN_KEY)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_close_sess(s).react_cancel_diff_preview();
            on_cmd_close_sess(s, AppCommand::SftpCloseEditSession { edit_id }, tx);
        });

    let get_mut_cancel = Rc::clone(&get_mut);
    let cancel_btn = Button::new("取消")
        .variant(ButtonVariant::Neutral)
        .build(kit)
        .key(SFTP_DIFF_CANCEL_BTN_KEY)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_cancel(s).react_cancel_diff_preview();
        });

    let mut footer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(close_session_btn)
        .child(spacer())
        .child(cancel_btn);

    if is_conflict {
        let on_cmd_reload = Rc::clone(&on_command);
        let reload_btn = Button::new("重新拉取远端")
            .variant(ButtonVariant::Contrast)
            .build(kit)
            .key(SFTP_DIFF_RELOAD_BTN_KEY)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                on_cmd_reload(s, AppCommand::SftpReloadEditFromRemote { edit_id }, tx);
            });

        let on_cmd_force = Rc::clone(&on_command);
        let get_mut_force = Rc::clone(&get_mut);
        let force_btn = Button::new("强制覆盖上传")
            .variant(ButtonVariant::Danger)
            .build(kit)
            .key(SFTP_DIFF_FORCE_BTN_KEY)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                get_mut_force(s).note_edit_uploading(edit_id);
                on_cmd_force(s, AppCommand::SftpForceEditUpload { edit_id }, tx);
            });

        footer = footer.child(reload_btn).child(force_btn);
    } else {
        let confirm_label = if is_uploading {
            "正在上传..."
        } else {
            "确认上传"
        };
        let mut confirm_btn = Button::new(confirm_label)
            .variant(ButtonVariant::Contrast)
            .disabled(is_uploading)
            .build(kit)
            .key(SFTP_DIFF_CONFIRM_BTN_KEY);
        if !is_uploading {
            let on_cmd_confirm = Rc::clone(&on_command);
            let get_mut_confirm = Rc::clone(&get_mut);
            confirm_btn = confirm_btn.on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                get_mut_confirm(s).note_edit_uploading(edit_id);
                on_cmd_confirm(s, AppCommand::SftpConfirmEditUpload { edit_id }, tx);
            });
        }

        footer = footer.child(confirm_btn);
    }

    let title = if is_conflict {
        format!("远端冲突：{}", session.remote_path)
    } else {
        format!("预览远端编辑：{}", session.remote_path)
    };
    let description = format!(
        "隔离安全临时目录 (0700)：{}",
        session.local_path.to_string_lossy()
    );
    let get_mut_on_close = Rc::clone(&get_mut);

    let dialog = if is_conflict {
        Dialog::alert(SFTP_DIFF_DIALOG_KEY, title)
    } else {
        Dialog::new(SFTP_DIFF_DIALOG_KEY, title)
    };
    dialog
        .open(true)
        .click_outside(false)
        .fit()
        .width(740.0)
        .body_padded(true)
        .body_scrollable(true)
        .description(description)
        .child(body)
        .footer(footer)
        .on_close(move |s: &mut S| {
            get_mut_on_close(s).react_cancel_diff_preview();
        })
        .build(kit, overlays);
}

/// Mounts the centered SFTP POSIX permissions (`chmod`) modal overlay (`click_outside = false`,
/// `12px` radius, `.clip_soft(12.0)`, scrollable body for short viewports).
pub fn build_sftp_chmod_overlay<S: 'static>(
    state: &S,
    tokens: &EnvironmentTokens,
    get: impl Fn(&S) -> &SftpBrowserState + 'static,
    get_mut: impl Fn(&mut S) -> &mut SftpBrowserState + 'static,
    on_command: impl Fn(&mut S, AppCommand, &mut Tx) + 'static,
    overlays: &mut Vec<El>,
) {
    let get = Rc::new(get);
    let get_mut = Rc::new(get_mut);
    let on_command = Rc::new(on_command);

    let sftp = get(state);
    let Some(modal) = sftp.chmod_modal().cloned() else {
        return;
    };

    let kit = &tokens.kit;
    let symbolic = format_symbolic_mode(modal.mode);
    let octal_preview = format!("{:04o}", modal.mode & 0o7777);
    let has_error = modal.validation_error.is_some();

    // ---- 3×3 Owner / Group / Other r/w/x Matrix ----
    let matrix_header = row()
        .w_full()
        .items_center()
        .pb(4.0)
        .child(
            text("权限主体")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_muted)
                .w(116.0),
        )
        .child(
            el().w(0.0).grow(1.0).items_center().justify_center().child(
                text("读取 (r)")
                    .font(TextStyle::new(11.0, 500.0))
                    .color(tokens.fg_secondary),
            ),
        )
        .child(
            el().w(0.0).grow(1.0).items_center().justify_center().child(
                text("写入 (w)")
                    .font(TextStyle::new(11.0, 500.0))
                    .color(tokens.fg_secondary),
            ),
        )
        .child(
            el().w(0.0).grow(1.0).items_center().justify_center().child(
                text("执行 (x)")
                    .font(TextStyle::new(11.0, 500.0))
                    .color(tokens.fg_secondary),
            ),
        );

    let rows_spec: [(&str, [u32; 3]); 3] = [
        ("所有者", [0o400, 0o200, 0o100]),
        ("所属组", [0o040, 0o020, 0o010]),
        ("其他用户", [0o004, 0o002, 0o001]),
    ];

    let mut matrix_col = col()
        .w_full()
        .px(12.0)
        .py(12.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(matrix_header)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline));

    for (row_label, bits) in rows_spec {
        let mut r = row().w_full().items_center().py(2.0).child(
            text(row_label)
                .font(TextStyle::new(11.5, 500.0))
                .color(tokens.terminal_fg)
                .w(116.0),
        );
        for bit in bits {
            let checked = (modal.mode & bit) != 0;
            let get_mut_bit = Rc::clone(&get_mut);
            let mut box_el = el()
                .key(sftp_chmod_bit_key(bit))
                .role("checkbox")
                .label(format!("{row_label} {:04o}", bit))
                .size(18.0, 18.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(if checked {
                    tokens.switch_on_bg
                } else {
                    tokens.chrome_bg
                })
                .border(
                    1.0,
                    if checked {
                        tokens.switch_on_bg
                    } else {
                        tokens.border_strong
                    },
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    tx.instant();
                    get_mut_bit(s).toggle_chmod_bit(bit);
                });
            if checked {
                box_el = box_el.child(icon(&icons::CHECK, 12.0).color(Color::srgb(0xFFFFFF)));
            }
            r = r.child(
                el().w(0.0)
                    .grow(1.0)
                    .items_center()
                    .justify_center()
                    .child(box_el),
            );
        }
        matrix_col = matrix_col.child(r);
    }

    // ---- Synchronized Octal Input Row ----
    let get_mut_oct_edit = Rc::clone(&get_mut);
    let get_mut_oct_change = Rc::clone(&get_mut);
    let get_mut_oct_focus = Rc::clone(&get_mut);
    let get_mut_oct_submit = Rc::clone(&get_mut);
    let on_cmd_oct_submit = Rc::clone(&on_command);
    let get_mut_oct_esc = Rc::clone(&get_mut);
    let octal_input = TextInput::new(sftp.chmod_octal_edit())
        .label("八进制权限值")
        .placeholder("0755")
        .plain()
        .width(Some(96.0))
        .height(26.0)
        .text_style(TextStyle::new(12.5, 600.0).mono().lh(18.0))
        .on_edit(move |s: &mut S| get_mut_oct_edit(s).chmod_octal_edit_mut())
        .on_change(move |s: &mut S, _tx: &mut Tx| {
            get_mut_oct_change(s).sync_chmod_octal_from_edit();
        })
        .on_focus_change(move |s: &mut S, focused: bool, _tx: &mut Tx| {
            get_mut_oct_focus(s).set_chmod_octal_focused(focused);
        })
        .on_submit(move |s: &mut S, tx: &mut Tx| {
            let st = get_mut_oct_submit(s);
            st.sync_chmod_octal_from_edit();
            if let Some(cmd) = st.confirm_chmod_modal() {
                tx.instant();
                on_cmd_oct_submit(s, cmd, tx);
            }
        })
        .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| {
            if ev.key == Key::Escape {
                tx.instant();
                get_mut_oct_esc(s).close_chmod_modal();
                return true;
            }
            false
        })
        .build(kit);

    let octal_row = row()
        .w_full()
        .items_center()
        .gap(10.0)
        .px(12.0)
        .py(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(
            1.0,
            if has_error {
                Color::srgb(0xEF4444).alpha(0.55)
            } else {
                tokens.border_hairline
            },
        )
        .child(
            text("八进制权限")
                .font(TextStyle::new(11.5, 500.0))
                .color(tokens.fg_secondary),
        )
        .child(
            el().key(SFTP_CHMOD_OCTAL_INPUT_KEY)
                .px(8.0)
                .py(2.0)
                .radius(5.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .child(octal_input),
        )
        .child(spacer())
        .child(
            text(format!("{symbolic} · {octal_preview}"))
                .font(TextStyle::new(11.5, 500.0).mono())
                .color(tokens.fg_muted),
        );

    let mut body_content = col()
        .w_full()
        .px(20.0)
        .pt(18.0)
        .pb(14.0)
        .gap(12.0)
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(
                    text("修改权限")
                        .font(TextStyle::new(14.0, 600.0))
                        .color(tokens.terminal_fg),
                )
                .child(
                    col().w(0.0).grow(1.0).min_w(0.0).w_full().child(
                        text(modal.path.clone())
                            .font(TextStyle::new(11.0, 500.0).mono())
                            .color(tokens.fg_secondary)
                            .w_full()
                            .wrap(),
                    ),
                ),
        )
        .child(matrix_col)
        .child(octal_row);

    if let Some(err) = modal.validation_error.as_deref() {
        body_content = body_content.child(
            el().key(SFTP_CHMOD_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .border(1.0, Color::srgb(0xEF4444).alpha(0.35))
                .child(
                    text(err.to_owned())
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.err_fg),
                ),
        );
    }

    if modal.is_dir {
        let recursive = modal.recursive;
        let get_mut_rec = Rc::clone(&get_mut);
        let rec_switch = app_kit::square_switch(recursive, tokens)
            .key(SFTP_CHMOD_RECURSIVE_SWITCH_KEY)
            .label("递归应用到子目录和文件")
            .hide_label()
            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                get_mut_rec(s).set_chmod_recursive(!recursive);
            })
            .build(kit);

        let rec_row = row()
            .w_full()
            .items_center()
            .gap(10.0)
            .px(12.0)
            .py(9.0)
            .radius(8.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_hairline)
            .child(
                col()
                    .w(0.0)
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text("递归应用到所有子目录和文件")
                            .font(TextStyle::new(11.5, 500.0))
                            .color(tokens.terminal_fg)
                            .w_full()
                            .wrap(),
                    )
                    .child(
                        text("符号链接将被自动跳过，不会修改链接指向目标。")
                            .font(TextStyle::new(10.5, 400.0))
                            .color(tokens.fg_muted)
                            .w_full()
                            .wrap(),
                    ),
            )
            .child(rec_switch);
        body_content = body_content.child(rec_row);
    }

    let scroll_body = col()
        .key("vard-sftp-chmod-body-scroll")
        .w_full()
        .shrink()
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body_content);

    let get_mut_cancel = Rc::clone(&get_mut);
    let cancel_btn = Button::new("取消")
        .variant(ButtonVariant::Neutral)
        .build(kit)
        .key(SFTP_CHMOD_CANCEL_BTN_KEY)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_cancel(s).close_chmod_modal();
        });

    let mut confirm_btn = Button::new("应用权限")
        .variant(ButtonVariant::Contrast)
        .disabled(has_error)
        .build(kit)
        .key(SFTP_CHMOD_CONFIRM_BTN_KEY);
    if !has_error {
        let get_mut_confirm = Rc::clone(&get_mut);
        let on_cmd_confirm = Rc::clone(&on_command);
        confirm_btn = confirm_btn.on_press(move |s: &mut S, tx: &mut Tx| {
            let st = get_mut_confirm(s);
            st.sync_chmod_octal_from_edit();
            if let Some(cmd) = st.confirm_chmod_modal() {
                tx.instant();
                on_cmd_confirm(s, cmd, tx);
            }
        });
    }

    let footer = row()
        .w_full()
        .px(20.0)
        .py(12.0)
        .gap(8.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .child(spacer())
        .child(cancel_btn)
        .child(confirm_btn);

    let overlay_motion = kit.motion.overlay;
    let get_mut_dismiss = Rc::clone(&get_mut);
    let card = col()
        .key(SFTP_CHMOD_MODAL_KEY)
        .w_full()
        .max_w(440.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(scroll_body)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(footer)
        .transition(Transition::scale(0.96))
        .motion(overlay_motion)
        .modal_tx(false, move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_dismiss(s).close_chmod_modal();
        });

    let scrim = el()
        .key("vard-sftp-chmod-scrim")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(Color::srgb(0x000000).alpha(if tokens.dark { 0.62 } else { 0.38 }))
        .transition(Transition::opacity())
        .motion(overlay_motion)
        .a11y_hidden();

    let layer = col()
        .key("vard-sftp-chmod-layer")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .items_center()
        .justify_center()
        .py(16.0)
        .px(16.0)
        .child(card);

    overlays.push(scrim);
    overlays.push(layer);
}

fn build_active_edits_banner<S: 'static>(
    edits: &[SftpEditSessionUi],
    tokens: &EnvironmentTokens,
    get_mut: Rc<dyn Fn(&mut S) -> &mut SftpBrowserState>,
    on_command: CommandCallback<S>,
) -> Option<El> {
    if edits.is_empty() {
        return None;
    }

    let mut container = col()
        .key(SFTP_EDIT_BANNER_KEY)
        .w_full()
        .px(8.0)
        .py(5.0)
        .gap(4.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline);

    for sess in edits.iter().take(3) {
        let edit_id = sess.edit_id;
        let name = sess
            .remote_path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or(&sess.remote_path);
        let (status_label, status_fg) = match sess.status {
            SftpEditStatus::Opening => ("正在打开...", tokens.fg_muted),
            SftpEditStatus::Editing => ("编辑中", tokens.fg_secondary),
            SftpEditStatus::Modified => ("待审 Diff", tokens.warn_fg),
            SftpEditStatus::Uploading => ("上传中...", tokens.ok_fg),
            SftpEditStatus::Conflict => ("远端冲突", tokens.err_fg),
            SftpEditStatus::Closed => ("已关闭", tokens.fg_muted),
        };

        let get_mut_review = Rc::clone(&get_mut);
        let review_btn = el()
            .key(format!("vard-sftp-edit-review-{}", edit_id.0))
            .role("button")
            .label("查看文件差异")
            .px(7.0)
            .py(2.5)
            .radius(4.0)
            .fill(tokens.active_bg)
            .border(1.0, tokens.border_strong)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                get_mut_review(s).react_reopen_diff_preview(edit_id);
            })
            .child(
                text("Diff")
                    .font(TextStyle::new(10.0, 600.0).mono())
                    .color(tokens.terminal_fg),
            );

        let on_cmd_close = Rc::clone(&on_command);
        let close_btn = el()
            .key(format!("vard-sftp-edit-close-{}", edit_id.0))
            .role("button")
            .label("关闭远程编辑会话")
            .size(20.0, 20.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .hover_fill(tokens.hover_bg)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                on_cmd_close(s, AppCommand::SftpCloseEditSession { edit_id }, tx);
            })
            .child(icon(&icons::CLOSE, 10.0).color(tokens.fg_muted));

        let edit_row = row()
            .w_full()
            .items_center()
            .gap(5.0)
            .child(el().size(6.0, 6.0).radius(3.0).fill(status_fg))
            .child(
                el().w(0.0).grow(1.0).min_w(0.0).clip_soft(0.0).child(
                    text(format!("{name} · {status_label}"))
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(status_fg)
                        .truncate(),
                ),
            )
            .child(review_btn)
            .child(close_btn);

        container = container.child(edit_row);
    }

    Some(el().w_full().px(10.0).pb(6.0).child(container))
}

fn short_hash(hex: &str) -> &str {
    if hex.is_empty() {
        "<deleted>"
    } else if hex.len() > 8 {
        &hex[..8]
    } else {
        hex
    }
}

fn toolbar_icon_btn(
    key: &str,
    label: &str,
    ic: &'static rune::Icon,
    text_lbl: &str,
    tokens: &EnvironmentTokens,
) -> El {
    el().key(key)
        .role("button")
        .label(label)
        .h(24.0)
        .px(7.0)
        .radius(5.0)
        .items_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .child(
            row()
                .gap(4.0)
                .items_center()
                .child(icon(ic, 12.0).color(tokens.fg_secondary))
                .child(
                    text(text_lbl)
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_secondary),
                ),
        )
}

fn toolbar_icon_only_btn(
    key: &str,
    label: &str,
    ic: &'static rune::Icon,
    tokens: &EnvironmentTokens,
) -> El {
    el().key(key)
        .role("button")
        .label(label)
        .size(24.0, 24.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .child(icon(ic, 12.0).color(tokens.fg_secondary))
}

fn toolbar_text_btn(key: &str, label: &str, glyph: &str, tokens: &EnvironmentTokens) -> El {
    el().key(key)
        .role("button")
        .label(label)
        .h(24.0)
        .px(6.5)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .child(
            text(glyph)
                .font(TextStyle::new(10.5, 500.0).mono())
                .color(tokens.fg_secondary),
        )
}

/// Compact bottom status-bar trigger for the floating SFTP transfer list popover.
///
/// Stays live even when the SFTP right drawer is collapsed so closing SFTP never hides or
/// interrupts in-flight file/folder transfers.
pub fn build_transfer_footer_trigger<S: 'static>(
    sftp: &SftpBrowserState,
    popover_open: bool,
    tokens: &EnvironmentTokens,
    on_toggle: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let transfers = sftp.active_transfers();
    let active_items: Vec<&&SftpTransferItem> = transfers
        .iter()
        .filter(|item| item.status.is_active())
        .collect();
    let active_count = active_items.len();
    let failed_count = transfers
        .iter()
        .filter(|item| matches!(item.status, SftpTransferStatus::Failed(_)))
        .count();

    let (label, fg) = if active_count > 0 {
        let avg_pct = if active_count == 1 {
            (active_items[0].progress_fraction().clamp(0.0, 1.0) * 100.0).round() as u32
        } else {
            let sum: f32 = active_items
                .iter()
                .map(|i| i.progress_fraction().clamp(0.0, 1.0))
                .sum();
            ((sum / active_count as f32) * 100.0).round() as u32
        };
        (
            if active_count == 1 {
                format!("传输中 {avg_pct}%")
            } else {
                format!("传输中 ({active_count}) {avg_pct}%")
            },
            tokens.ok_fg,
        )
    } else if failed_count > 0 {
        (format!("传输 ({} 失败)", failed_count), tokens.err_fg)
    } else if !transfers.is_empty() {
        (
            format!("传输 ({})", transfers.len()),
            if popover_open {
                tokens.terminal_fg
            } else {
                tokens.fg_secondary
            },
        )
    } else {
        (
            "传输".to_owned(),
            if popover_open {
                tokens.terminal_fg
            } else {
                tokens.fg_muted
            },
        )
    };

    let lead_icon = if active_count > 0 {
        Loader::new()
            .size(12.0)
            .color(fg)
            .essential(true)
            .build(&tokens.kit)
    } else {
        icon(&icons::TRANSFER, 11.5).color(fg)
    };

    row()
        .key(SFTP_TRANSFER_FOOTER_BTN_KEY)
        .role("button")
        .label(format!("切换文件传输列表：{label}"))
        .px(6.0)
        .py(2.0)
        .gap(5.0)
        .radius(4.0)
        .items_center()
        .fill(if popover_open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(on_toggle)
        .child(lead_icon)
        .child(
            text(label)
                .font(TextStyle::new(10.5, if active_count > 0 { 500.0 } else { 400.0 }).mono())
                .color(fg)
                .single_line(),
        )
}

/// Elevated floating popover listing all SFTP transfers for the active SSH connection.
///
/// Anchored above the bottom status bar and completely independent of SFTP drawer visibility.
pub fn build_transfer_popover<S: 'static>(
    sftp: &SftpBrowserState,
    tokens: &EnvironmentTokens,
    on_command: impl Fn(&mut S, AppCommand, &mut Tx) + 'static,
    on_close: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let on_command: CommandCallback<S> = Rc::new(on_command);
    let transfers = sftp.active_transfers();
    let host_id = sftp.active_host_id();
    let active_count = transfers
        .iter()
        .filter(|item| item.status.is_active())
        .count();
    let has_clearable = transfers.iter().any(|item| !item.status.is_active());

    let host_subtitle = if sftp.active_host_label().is_empty() {
        "未连接主机".to_owned()
    } else if active_count > 0 {
        format!("{} · {} 个进行中", sftp.active_host_label(), active_count)
    } else {
        format!(
            "{} · 共 {} 条记录",
            sftp.active_host_label(),
            transfers.len()
        )
    };

    let mut header = row()
        .w_full()
        .px(12.0)
        .py(9.0)
        .gap(8.0)
        .items_center()
        .child(icon(&icons::TRANSFER, 13.0).color(tokens.fg_secondary))
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(1.0)
                .child(
                    text("文件传输列表")
                        .font(TextStyle::new(12.0, 600.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                )
                .child(
                    text(host_subtitle)
                        .font(TextStyle::new(10.0, 400.0).mono())
                        .color(tokens.fg_muted)
                        .truncate(),
                ),
        );

    if has_clearable && let Some(hid) = host_id {
        let on_cmd_clear = Rc::clone(&on_command);
        header = header.child(
            el().key(SFTP_TRANSFER_CLEAR_BTN_KEY)
                .role("button")
                .label("清空当前连接的传输记录")
                .h(22.0)
                .px(8.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .hover_fill(tokens.hover_bg)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    tx.instant();
                    on_cmd_clear(s, AppCommand::SftpClearTransfers { host_id: hid }, tx);
                })
                .child(
                    text("清空")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
        );
    }

    header = header.child(
        el().key("vard-sftp-transfer-popover-close")
            .role("button")
            .label("关闭传输列表")
            .size(22.0, 22.0)
            .radius(5.0)
            .items_center()
            .justify_center()
            .hover_fill(tokens.hover_bg)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                on_close(s, tx);
            })
            .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
    );

    let mut list_col = col()
        .key(SFTP_TRANSFER_QUEUE_KEY)
        .w_full()
        .px(12.0)
        .py(10.0)
        .gap(8.0);

    if transfers.is_empty() {
        list_col = list_col.child(
            col()
                .w_full()
                .py(14.0)
                .gap(4.0)
                .items_center()
                .justify_center()
                .child(
                    text("当前连接暂无传输任务")
                        .font(TextStyle::new(11.5, 500.0))
                        .color(tokens.fg_secondary),
                )
                .child(
                    text("拖拽文件到 SFTP 面板即可上传，关闭面板不会中断传输")
                        .font(TextStyle::new(10.5, 400.0))
                        .color(tokens.fg_muted),
                ),
        );
    } else {
        for item in transfers.iter().rev() {
            let dir_glyph = match item.direction {
                SftpTransferDirection::Upload => "↑",
                SftpTransferDirection::Download => "↓",
                SftpTransferDirection::HostToHost => "⇄",
            };
            let frac = item.progress_fraction().clamp(0.0, 1.0);
            let pct = (frac * 100.0).round() as u32;
            let name = item
                .remote_path
                .rsplit('/')
                .find(|s| !s.is_empty())
                .unwrap_or(&item.remote_path);
            let (status_label, status_color) = match &item.status {
                SftpTransferStatus::Queued => ("排队中".to_owned(), tokens.fg_muted),
                SftpTransferStatus::Running => {
                    if item.is_recursive && item.total_files.is_none() {
                        ("扫描目录...".to_owned(), tokens.ok_fg)
                    } else {
                        (format!("{pct}%"), tokens.ok_fg)
                    }
                }
                SftpTransferStatus::Paused => (format!("已暂停 {pct}%"), tokens.warn_fg),
                SftpTransferStatus::Completed => ("已完成".to_owned(), tokens.ok_fg),
                SftpTransferStatus::Failed(_) => ("失败".to_owned(), tokens.err_fg),
                SftpTransferStatus::Cancelled => ("已取消".to_owned(), tokens.fg_muted),
            };

            let mut name_row = row().w(0.0).grow(1.0).min_w(0.0).items_center().gap(5.0);
            if item.is_recursive {
                let dev = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
                name_row = name_row.child(icon(&icons::FOLDER, 11.5).color(dev.dot));
            }
            name_row = name_row.child(
                text(format!("{dir_glyph} {name}"))
                    .font(TextStyle::new(11.0, 500.0).mono())
                    .color(tokens.terminal_fg)
                    .truncate()
                    .shrink(),
            );

            let mut top_row = row()
                .w_full()
                .items_center()
                .gap(6.0)
                .child(name_row)
                .child(
                    text(status_label)
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(status_color)
                        .single_line(),
                );

            let tid = item.id;
            if item.status.is_resumable() {
                let on_cmd = Rc::clone(&on_command);
                top_row = top_row.child(
                    toolbar_text_btn(
                        &format!("vard-sftp-resume-{}", tid.0),
                        "继续传输",
                        "▶",
                        tokens,
                    )
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        on_cmd(s, AppCommand::SftpResumeTransfer { transfer_id: tid }, tx);
                    }),
                );
            } else if item.status.is_active() {
                let on_cmd = Rc::clone(&on_command);
                top_row = top_row.child(
                    el().key(format!("vard-sftp-cancel-{}", tid.0))
                        .role("button")
                        .label("取消传输")
                        .size(18.0, 18.0)
                        .radius(4.0)
                        .items_center()
                        .justify_center()
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            on_cmd(s, AppCommand::SftpCancelTransfer { transfer_id: tid }, tx);
                        })
                        .child(icon(&icons::CLOSE, 10.0).color(tokens.fg_muted)),
                );
            }

            let bar_track = row()
                .w_full()
                .h(4.0)
                .radius(2.0)
                .fill(tokens.hover_bg)
                .clip_soft(2.0)
                .child(el().w(0.0).grow(frac.max(0.02)).h_full().fill(status_color))
                .child(el().w(0.0).grow((1.0 - frac).max(0.0)).h_full());

            let mut item_col = col()
                .key(format!("vard-sftp-transfer-item-{}", tid.0))
                .w_full()
                .px(8.0)
                .py(7.0)
                .gap(4.0)
                .radius(7.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(top_row);

            if item.is_recursive {
                let detail = format_recursive_transfer_detail(item);
                if !detail.is_empty() {
                    item_col = item_col.child(
                        text(detail)
                            .font(TextStyle::new(9.5, 400.0).mono())
                            .color(tokens.fg_muted)
                            .truncate(),
                    );
                }
            } else if let SftpTransferStatus::Failed(err) = &item.status
                && !err.is_empty()
            {
                item_col = item_col.child(
                    text(err.clone())
                        .font(TextStyle::new(9.5, 400.0))
                        .color(tokens.err_fg)
                        .truncate(),
                );
            } else if let Some(total) = item.total_bytes {
                item_col = item_col.child(
                    text(format!(
                        "{} / {}",
                        format_bytes(item.bytes_transferred),
                        format_bytes(total)
                    ))
                    .font(TextStyle::new(9.5, 400.0).mono())
                    .color(tokens.fg_muted)
                    .truncate(),
                );
            }

            list_col = list_col.child(item_col.child(bar_track));
        }
    }

    col()
        .key(SFTP_TRANSFER_POPOVER_KEY)
        .w(360.0)
        .max_h(360.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(header)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            col()
                .w_full()
                .max_h(296.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(list_col),
        )
}

fn format_recursive_transfer_detail(item: &SftpTransferItem) -> String {
    let mut parts = Vec::new();
    if let Some(total_files) = item.total_files {
        parts.push(format!("{}/{total_files} 文件", item.files_completed));
    }
    match item.total_bytes {
        Some(total_bytes) => parts.push(format!(
            "{} / {}",
            format_bytes(item.bytes_transferred),
            format_bytes(total_bytes)
        )),
        None if item.bytes_transferred > 0 => parts.push(format_bytes(item.bytes_transferred)),
        None => {}
    }
    if item.status == SftpTransferStatus::Running
        && let Some(cur) = item.current_file.as_deref()
        && !cur.is_empty()
    {
        parts.push(cur.to_owned());
    }
    parts.join(" · ")
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn format_permissions(perms: Option<u32>) -> String {
    match perms {
        Some(mode) => format!("{:04o}", mode & 0o7777),
        None => "—".to_owned(),
    }
}

/// Mounts the read-only quick file preview modal overlay (`click_outside = true`, `Esc` closes).
pub fn build_sftp_preview_overlay<S: 'static>(
    state: &S,
    tokens: &EnvironmentTokens,
    get: impl Fn(&S) -> &SftpBrowserState + 'static,
    get_mut: impl Fn(&mut S) -> &mut SftpBrowserState + 'static,
    overlays: &mut Vec<El>,
) {
    let get = Rc::new(get);
    let get_mut = Rc::new(get_mut);

    let sftp = get(state);
    let Some(preview) = sftp.preview().cloned() else {
        return;
    };
    let kit = &tokens.kit;

    let mut body = col().w_full().gap(8.0);
    if preview.loading {
        body = body.child(
            text("正在读取远端文件…")
                .font(TextStyle::new(11.5, 400.0))
                .color(tokens.fg_secondary),
        );
    }
    if let Some(err) = preview.error.as_deref() {
        body = body.child(
            el().key(SFTP_PREVIEW_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(8.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .border(1.0, Color::srgb(0xEF4444).alpha(0.4))
                .child(
                    text(err.to_owned())
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.err_fg)
                        .wrap(),
                ),
        );
    }
    if !preview.loading && preview.error.is_none() {
        body = body.child(
            el().key(SFTP_PREVIEW_BODY_KEY)
                .w_full()
                .h(320.0)
                .px(10.0)
                .py(8.0)
                .radius(6.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .clip_rounded(6.0)
                .scroll(ScrollSpec::default())
                .child(
                    text(preview.content.clone())
                        .font(TextStyle::new(11.0, 400.0).mono().lh(17.0))
                        .color(tokens.terminal_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    let get_mut_close = Rc::clone(&get_mut);
    let close_btn = Button::new("关闭")
        .variant(ButtonVariant::Neutral)
        .build(kit)
        .key(SFTP_PREVIEW_CLOSE_BTN_KEY)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_close(s).close_preview();
        });
    let footer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(spacer())
        .child(close_btn);

    let description = if preview.loading {
        "只读预览 · 仅支持较小的文本 / JSON / 日志 / 配置文件".to_owned()
    } else if preview.error.is_some() {
        "只读预览 · 未加载任何远端写入".to_owned()
    } else {
        format!(
            "只读预览 · {} 字节 · 超过大小上限的文件不会加载",
            preview.byte_len
        )
    };
    let get_mut_on_close = Rc::clone(&get_mut);
    Dialog::new(
        SFTP_PREVIEW_DIALOG_KEY,
        format!("快速预览：{}", preview.remote_path),
    )
    .open(true)
    .click_outside(true)
    .fit()
    .width(760.0)
    .body_padded(true)
    .body_scrollable(true)
    .description(description)
    .child(body)
    .footer(footer)
    .on_close(move |s: &mut S| {
        get_mut_on_close(s).close_preview();
    })
    .build(kit, overlays);
}

/// Mounts the pre-flight incremental sync preview dialog with `DiffView` and prod delete guard.
pub fn build_sftp_sync_overlay<S: 'static>(
    state: &S,
    tokens: &EnvironmentTokens,
    get: impl Fn(&S) -> &SftpBrowserState + 'static,
    get_mut: impl Fn(&mut S) -> &mut SftpBrowserState + 'static,
    on_command: impl Fn(&mut S, AppCommand, &mut Tx) + 'static,
    overlays: &mut Vec<El>,
) {
    let get = Rc::new(get);
    let get_mut = Rc::new(get_mut);
    let on_command = Rc::new(on_command);

    let sftp = get(state);
    let Some(sync) = sftp.sync_ui().cloned() else {
        return;
    };
    let kit = &tokens.kit;
    let prod_b = EnvironmentTokens::badge_for(Environment::Prod, tokens.dark);
    let dev_b = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
    let stg_b = EnvironmentTokens::badge_for(Environment::Staging, tokens.dark);

    let (adds, overwrites, deletes, unchanged) = match sync.plan.as_ref() {
        Some(plan) => (
            plan.add_count(),
            plan.overwrite_count(),
            plan.delete_extraneous_count(),
            plan.unchanged_count(),
        ),
        None => (0, 0, 0, 0),
    };
    let effective_delete = sync.include_delete && (!sync.is_prod || sync.delete_confirmed);

    let mut summary = row()
        .key(SFTP_SYNC_SUMMARY_KEY)
        .w_full()
        .gap(8.0)
        .items_center()
        .child(
            el().px(6.0).py(2.0).radius(4.0).fill(dev_b.bg).child(
                text("同步")
                    .font(TextStyle::new(10.0, 600.0))
                    .color(dev_b.fg),
            ),
        )
        .child(
            text(format!(
                "新增 {adds} · 覆盖 {overwrites} · 删除 {deletes} · 未变 {unchanged}"
            ))
            .font(TextStyle::new(11.0, 500.0).mono())
            .color(tokens.terminal_fg)
            .truncate()
            .w(0.0)
            .grow(1.0)
            .min_w(0.0),
        );
    if sync.is_prod {
        summary = summary.child(
            el().px(6.0).py(2.0).radius(4.0).fill(prod_b.bg).child(
                text(format!("{} · {}", prod_b.label, sync.host_label))
                    .font(TextStyle::new(9.5, 600.0).mono())
                    .color(prod_b.fg),
            ),
        );
    }

    // Delete toggle row (`app_kit::square_switch`; prod requires second-step confirmation).
    let delete_target_label = match sync.direction {
        app_kernel::SftpSyncDirection::LocalToRemote => "远端",
        app_kernel::SftpSyncDirection::RemoteToLocal => "本地",
    };
    let get_mut_toggle = Rc::clone(&get_mut);
    let delete_switch = app_kit::square_switch(effective_delete, tokens)
        .key(SFTP_SYNC_DELETE_SWITCH_KEY)
        .label(format!("删除{delete_target_label}多余文件"))
        .hide_label()
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_toggle(s).react_sync_toggle_delete();
        })
        .build(kit);
    let delete_note = if sync.is_prod {
        format!(
            "生产环境默认禁止删除{delete_target_label}文件（仅新增与覆盖）；开启需二次确认并列出全部待删除路径。"
        )
    } else {
        format!("仅删除目标端（{delete_target_label}）存在但源端不存在的文件（默认关闭）。")
    };
    let delete_row = row()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .items_center()
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(format!("删除{delete_target_label}多余文件（--delete）"))
                        .font(TextStyle::new(11.5, 500.0))
                        .color(tokens.terminal_fg),
                )
                .child(
                    text(delete_note)
                        .font(TextStyle::new(10.5, 400.0).lh(15.0))
                        .color(tokens.fg_muted)
                        .w_full()
                        .wrap(),
                ),
        )
        .child(delete_switch);

    // Entry list (left) + DiffView (right).
    let mut entry_list = col()
        .w(320.0)
        .shrink()
        .h(220.0)
        .gap(1.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .clip_rounded(6.0)
        .scroll(ScrollSpec::default());
    if sync.scanning {
        entry_list = entry_list.child(
            el().px(10.0).py(10.0).child(
                text("正在扫描本地与远端目录…")
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_secondary),
            ),
        );
    } else if let Some(plan) = sync.plan.as_ref() {
        if plan.entries.is_empty() {
            entry_list = entry_list.child(
                el().px(10.0).py(10.0).child(
                    text("本地与远端目录完全一致")
                        .font(TextStyle::new(11.0, 400.0))
                        .color(tokens.fg_secondary),
                ),
            );
        }
        for (idx, entry) in plan.entries.iter().enumerate().take(200) {
            let (label, color) = match entry.action {
                SftpSyncAction::Add => ("新增", tokens.ok_fg),
                SftpSyncAction::Overwrite => ("覆盖", stg_b.fg),
                SftpSyncAction::DeleteExtraneous => {
                    if effective_delete {
                        ("删除", tokens.err_fg)
                    } else {
                        ("删除(未启用)", tokens.fg_muted)
                    }
                }
                SftpSyncAction::Unchanged => ("未变", tokens.fg_muted),
            };
            let selected =
                sync.selected_relative_path.as_deref() == Some(entry.relative_path.as_str());
            let get_mut_select = Rc::clone(&get_mut);
            let on_cmd_select = Rc::clone(&on_command);
            let rel_for_cb = entry.relative_path.clone();
            entry_list = entry_list.child(
                row()
                    .key(sftp_sync_entry_key(idx))
                    .role("button")
                    .label(format!("{label} {}", entry.relative_path))
                    .w_full()
                    .px(8.0)
                    .py(5.0)
                    .gap(6.0)
                    .items_center()
                    .fill(if selected {
                        tokens.active_bg
                    } else {
                        Color::TRANSPARENT
                    })
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        tx.instant();
                        if let Some(cmd) = get_mut_select(s).select_sync_entry(&rel_for_cb) {
                            on_cmd_select(s, cmd, tx);
                        }
                    })
                    .child(
                        text(label)
                            .font(TextStyle::new(9.5, 600.0).mono())
                            .color(color)
                            .single_line(),
                    )
                    .child(
                        text(entry.relative_path.clone())
                            .font(TextStyle::new(10.5, 400.0).mono())
                            .color(tokens.terminal_fg)
                            .truncate()
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        text(format_bytes(
                            entry.local_size.or(entry.remote_size).unwrap_or(0),
                        ))
                        .font(TextStyle::new(9.5, 400.0).mono())
                        .color(tokens.fg_muted)
                        .single_line(),
                    ),
            );
        }
        if plan.entries.len() > 200 {
            entry_list = entry_list.child(
                el().key("vard-sftp-sync-preview-truncated")
                    .w_full()
                    .px(8.0)
                    .py(6.0)
                    .child(
                        text(format!(
                            "仅展示前 200 条差异（共 {} 条），执行同步时将处理全部条目。",
                            plan.entries.len()
                        ))
                        .font(TextStyle::new(10.0, 400.0))
                        .color(tokens.fg_muted)
                        .wrap(),
                    ),
            );
        }
    }

    let get_diff = Rc::clone(&get);
    let get_diff_mut = Rc::clone(&get_mut);
    let mut diff_panel = col()
        .w(0.0)
        .grow(1.0)
        .min_w(0.0)
        .h(220.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .clip_rounded(6.0);
    if sync.diff_loading {
        diff_panel = diff_panel.child(
            el().px(10.0).py(10.0).child(
                text("正在加载差异…")
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_secondary),
            ),
        );
    } else if let Some(err) = sync.diff_error.as_deref() {
        diff_panel = diff_panel.child(
            el().px(10.0).py(10.0).child(
                text(err.to_owned())
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.err_fg),
            ),
        );
    } else if sync.diff_relative_path.is_some() {
        let diff_el = DiffView::new(
            move |s: &S| get_diff(s).sync_diff_state(),
            move |s: &mut S| {
                // DiffView requires &mut DiffState; sync diff is read-only so expose a scratch
                // mutable accessor on state to satisfy the view contract.
                get_diff_mut(s).sync_diff_state_mut()
            },
        )
        .key(SFTP_SYNC_DIFF_VIEW_KEY)
        .build(state, kit);
        diff_panel = diff_panel.child(diff_el);
    } else {
        diff_panel = diff_panel.child(
            el().px(10.0).py(10.0).child(
                text("选择文件以预览差异")
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_muted),
            ),
        );
    }

    let compare_row = row()
        .w_full()
        .gap(8.0)
        .items_start()
        .child(entry_list)
        .child(diff_panel);

    let is_upload = sync.direction == app_kernel::SftpSyncDirection::LocalToRemote;
    let get_mut_up = Rc::clone(&get_mut);
    let on_cmd_up = Rc::clone(&on_command);
    let dir_upload_btn = Button::new("本地 → 远端")
        .variant(if is_upload {
            ButtonVariant::Contrast
        } else {
            ButtonVariant::Neutral
        })
        .disabled(sync.executing)
        .build(kit)
        .key("vard-sftp-sync-dir-upload")
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            if let Some(cmd) =
                get_mut_up(s).react_sync_set_direction(app_kernel::SftpSyncDirection::LocalToRemote)
            {
                on_cmd_up(s, cmd, tx);
            }
        });
    let get_mut_down = Rc::clone(&get_mut);
    let on_cmd_down = Rc::clone(&on_command);
    let dir_download_btn = Button::new("远端 → 本地")
        .variant(if !is_upload {
            ButtonVariant::Contrast
        } else {
            ButtonVariant::Neutral
        })
        .disabled(sync.executing)
        .build(kit)
        .key("vard-sftp-sync-dir-download")
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            if let Some(cmd) = get_mut_down(s)
                .react_sync_set_direction(app_kernel::SftpSyncDirection::RemoteToLocal)
            {
                on_cmd_down(s, cmd, tx);
            }
        });
    let get_mut_pick = Rc::clone(&get_mut);
    let on_cmd_pick = Rc::clone(&on_command);
    let current_local = sync.local_root.clone();
    let pick_local_btn = Button::new("选择本地目录…")
        .variant(ButtonVariant::Neutral)
        .disabled(sync.executing)
        .build(kit)
        .key("vard-sftp-sync-pick-local")
        .on_press(move |_s: &mut S, tx: &mut Tx| {
            let options = rune::FileDialogOptions {
                title: "选择增量同步本地目录".to_owned(),
                directory: Some(current_local.clone()),
                ..Default::default()
            }
            .add_to_recent(false);
            let get_mut_cb = Rc::clone(&get_mut_pick);
            let on_cmd_cb = Rc::clone(&on_cmd_pick);
            tx.open_folder::<S>(options, move |s: &mut S, result, tx| {
                if let Ok(Some(path)) = result {
                    tx.instant();
                    if let Some(cmd) = get_mut_cb(s).react_sync_set_local_root(path) {
                        on_cmd_cb(s, cmd, tx);
                    }
                }
            });
        });

    let direction_arrow = if is_upload { "→" } else { "←" };
    let path_and_controls = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(dir_upload_btn)
        .child(dir_download_btn)
        .child(pick_local_btn)
        .child(
            text(format!(
                "本地 {} {} 远端 {}（{}）",
                sync.local_root.display(),
                direction_arrow,
                sync.remote_root,
                sync.host_label
            ))
            .font(TextStyle::new(10.5, 400.0).mono())
            .color(tokens.fg_secondary)
            .w(0.0)
            .grow(1.0)
            .min_w(0.0)
            .wrap(),
        );

    let mut body = col()
        .w_full()
        .gap(8.0)
        .child(summary)
        .child(path_and_controls)
        .child(delete_row);
    if let Some(err) = sync.error.as_deref() {
        body = body.child(
            el().key(SFTP_SYNC_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .border(1.0, Color::srgb(0xEF4444).alpha(0.4))
                .child(
                    text(err.to_owned())
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.err_fg)
                        .wrap(),
                ),
        );
    }
    if sync.executing {
        let progress_text = if let Some(progress) = sync.progress.as_ref() {
            let current = progress
                .current_file
                .as_deref()
                .map(|path| format!(" · {path}"))
                .unwrap_or_default();
            format!(
                "正在同步：{}/{} 文件 · 已传输 {}/{} 字节 · 已删除 {}{}",
                progress.files_completed,
                progress.total_files,
                progress.bytes_transferred,
                progress.total_bytes,
                progress.deleted,
                current
            )
        } else {
            "正在准备同步任务…".to_owned()
        };
        body = body.child(
            el().key("vard-sftp-sync-progress")
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.elevated_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text(progress_text)
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.terminal_fg)
                        .wrap(),
                ),
        );
    }
    if let Some(report) = sync.report.as_ref() {
        let report_text = if report.dry_run {
            format!(
                "预演结果（未写入任何文件）：新增 {} · 覆盖 {} · 删除 {} · 未变 {}",
                report.added, report.overwritten, report.deleted, report.unchanged
            )
        } else {
            format!(
                "同步完成：新增 {} · 覆盖 {} · 删除 {} · 未变 {} · 传输 {} 字节",
                report.added,
                report.overwritten,
                report.deleted,
                report.unchanged,
                report.bytes_transferred
            )
        };
        body = body.child(
            el().key(SFTP_SYNC_REPORT_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.ok_bg)
                .child(
                    text(report_text)
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.ok_fg)
                        .wrap(),
                ),
        );
    }
    body = body.child(compare_row);

    let get_mut_cancel = Rc::clone(&get_mut);
    let on_cmd_cancel = Rc::clone(&on_command);
    let executing_now = sync.executing;
    let cancel_btn = Button::new(if executing_now {
        "取消同步"
    } else {
        "取消"
    })
    .variant(ButtonVariant::Neutral)
    .build(kit)
    .key(SFTP_SYNC_CANCEL_BTN_KEY)
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        if executing_now {
            if let Some(cmd) = get_mut_cancel(s).react_sync_cancel() {
                on_cmd_cancel(s, cmd, tx);
            }
        } else {
            get_mut_cancel(s).close_sync_preview();
        }
    });

    let can_run = !sync.scanning && !sync.executing && sync.plan.is_some();
    let get_mut_dry = Rc::clone(&get_mut);
    let on_cmd_dry = Rc::clone(&on_command);
    let dry_btn = Button::new(if sync.executing && sync.last_dry_run {
        "正在预演…"
    } else {
        "预演（不写入）"
    })
    .variant(ButtonVariant::Neutral)
    .disabled(!can_run)
    .build(kit)
    .key(SFTP_SYNC_DRY_RUN_BTN_KEY)
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        if let Some(cmd) = get_mut_dry(s).react_sync_execute(true) {
            on_cmd_dry(s, cmd, tx);
        }
    });

    let is_remote_to_local = sync.direction == app_kernel::SftpSyncDirection::RemoteToLocal;
    let execute_label = if sync.executing && !sync.last_dry_run {
        "正在同步…"
    } else if effective_delete {
        if is_remote_to_local {
            "开始同步并删除本地文件"
        } else {
            "开始同步并删除远端文件"
        }
    } else {
        "开始同步"
    };
    let get_mut_exec = Rc::clone(&get_mut);
    let on_cmd_exec = Rc::clone(&on_command);
    let execute_btn = Button::new(execute_label)
        .variant(if effective_delete {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Contrast
        })
        .disabled(!can_run)
        .build(kit)
        .key(SFTP_SYNC_EXECUTE_BTN_KEY)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            if let Some(cmd) = get_mut_exec(s).react_sync_execute(false) {
                on_cmd_exec(s, cmd, tx);
            }
        });

    let footer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(cancel_btn)
        .child(spacer())
        .child(dry_btn)
        .child(execute_btn);

    let get_mut_on_close = Rc::clone(&get_mut);
    let dialog_desc = if is_remote_to_local {
        "传输前预演；不会在确认前写入或删除任何本地文件。"
    } else {
        "传输前预演；不会在确认前写入或删除任何远端文件。"
    };
    Dialog::new(SFTP_SYNC_DIALOG_KEY, "增量同步预览")
        .open(true)
        .click_outside(false)
        .fit()
        .width(860.0)
        .body_padded(true)
        .body_scrollable(true)
        .description(dialog_desc)
        .child(body)
        .footer(footer)
        .on_close(move |s: &mut S| {
            get_mut_on_close(s).close_sync_preview();
        })
        .build(kit, overlays);
}

/// Mounts the second-step strong confirmation dialog for `prod` remote deletion.
pub fn build_sftp_sync_delete_confirm_overlay<S: 'static>(
    state: &S,
    tokens: &EnvironmentTokens,
    get: impl Fn(&S) -> &SftpBrowserState + 'static,
    get_mut: impl Fn(&mut S) -> &mut SftpBrowserState + 'static,
    overlays: &mut Vec<El>,
) {
    let get = Rc::new(get);
    let get_mut = Rc::new(get_mut);

    let sftp = get(state);
    let Some(sync) = sftp.sync_ui().cloned() else {
        return;
    };
    if !sync.show_delete_confirm {
        return;
    }
    let kit = &tokens.kit;
    let prod_b = EnvironmentTokens::badge_for(Environment::Prod, tokens.dark);
    let delete_paths = sync
        .plan
        .as_ref()
        .map(|plan| plan.delete_paths())
        .unwrap_or_default();

    let is_remote_to_local = sync.direction == app_kernel::SftpSyncDirection::RemoteToLocal;
    let empty_delete_msg = if is_remote_to_local {
        "当前同步计划中没有需要删除的本地文件。"
    } else {
        "当前同步计划中没有需要删除的远端文件。"
    };
    let target_heading = if is_remote_to_local {
        format!("本地目录：{}", sync.local_root.display())
    } else {
        format!("远端主机：{}（{}）", sync.host_label, sync.remote_root)
    };
    let warning_msg = if is_remote_to_local {
        format!(
            "开启后将永久删除以下 {} 个本地路径，此操作无法撤销。",
            delete_paths.len()
        )
    } else {
        format!(
            "开启后将永久删除以下 {} 个远端路径，此操作无法撤销。",
            delete_paths.len()
        )
    };
    let ok_label = if is_remote_to_local {
        "确认允许删除本地文件"
    } else {
        "确认允许删除远端文件"
    };
    let dialog_title = if is_remote_to_local {
        "确认允许删除本地文件？"
    } else {
        "确认允许删除远端文件？"
    };

    let mut path_list = col()
        .w_full()
        .max_h(180.0)
        .gap(4.0)
        .px(10.0)
        .py(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, prod_b.dot.alpha(0.32))
        .scroll(ScrollSpec::default());
    if delete_paths.is_empty() {
        path_list = path_list.child(
            text(empty_delete_msg)
                .font(TextStyle::new(11.0, 400.0))
                .color(tokens.fg_secondary),
        );
    }
    for (idx, path) in delete_paths.iter().enumerate() {
        path_list = path_list.child(
            el().key(sftp_sync_delete_path_key(idx)).child(
                text(path.clone())
                    .font(TextStyle::new(11.0, 500.0).mono())
                    .color(tokens.err_fg)
                    .wrap(),
            ),
        );
    }

    let body = col()
        .w_full()
        .gap(10.0)
        .child(
            row().gap(6.0).items_center().child(
                el().px(6.0).py(2.0).radius(4.0).fill(prod_b.bg).child(
                    text(format!("{} · 二次确认", prod_b.label))
                        .font(TextStyle::new(9.5, 600.0).mono())
                        .color(prod_b.fg),
                ),
            ),
        )
        .child(
            text(target_heading)
                .font(TextStyle::new(11.5, 500.0))
                .color(tokens.terminal_fg)
                .wrap(),
        )
        .child(
            text(warning_msg)
                .font(TextStyle::new(11.5, 400.0).lh(17.0))
                .color(tokens.fg_secondary)
                .wrap(),
        )
        .child(path_list);

    let get_mut_cancel = Rc::clone(&get_mut);
    let cancel_btn = Button::new("取消")
        .variant(ButtonVariant::Contrast)
        .build(kit)
        .key(SFTP_SYNC_DELETE_CONFIRM_CANCEL_BTN_KEY)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_cancel(s).cancel_sync_delete();
        });

    let get_mut_ok = Rc::clone(&get_mut);
    let ok_btn = Button::new(ok_label)
        .variant(ButtonVariant::Danger)
        .build(kit)
        .key(SFTP_SYNC_DELETE_CONFIRM_OK_BTN_KEY)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_ok(s).confirm_sync_delete();
        });

    let footer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(spacer())
        .child(cancel_btn)
        .child(ok_btn);

    let get_mut_on_close = Rc::clone(&get_mut);
    Dialog::alert(SFTP_SYNC_DELETE_CONFIRM_KEY, dialog_title)
        .open(true)
        .click_outside(false)
        .fit()
        .width(560.0)
        .body_padded(true)
        .body_scrollable(true)
        .description("此操作无法撤销")
        .child(body)
        .footer(footer)
        .on_close(move |s: &mut S| {
            get_mut_on_close(s).cancel_sync_delete();
        })
        .build(kit, overlays);
}
