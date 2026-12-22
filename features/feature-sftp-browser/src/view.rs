//! Virtualized SFTP file browser & concurrent transfer queue view built with `rune-kit`
//! `Table` / `TableState` (virtualized rows + frozen Name column) and native Rune drag/drop.

use std::borrow::Cow;
use std::path::PathBuf;
use std::rc::Rc;

use app_kernel::{
    AppCommand, SftpConnectionStatus, SftpEditStatus, SftpEntryKind, SftpTransferDirection,
    SftpTransferItem, SftpTransferStatus, parent_remote_path,
};
use app_kit::EnvironmentTokens;
use rune::{Align, Color, DragItem, El, TextStyle, Tx, col, el, row, spacer, text};
use rune_kit::diff::{DiffMode, DiffView};
use rune_kit::{Button, ButtonVariant, Cell, Dialog, Table, TableColumn};

use crate::{SftpBrowserState, SftpEditSessionUi, SftpNamePromptKind};

type CommandCallback<S> = Rc<dyn Fn(&mut S, AppCommand, &mut Tx)>;

pub const SFTP_PANEL_KEY: &str = "vard-sftp-panel";
pub const SFTP_UP_BTN_KEY: &str = "vard-sftp-up-btn";
pub const SFTP_REFRESH_BTN_KEY: &str = "vard-sftp-refresh-btn";
pub const SFTP_FOLLOW_CWD_BTN_KEY: &str = "vard-sftp-follow-cwd-btn";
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

/// Builds the virtualized SFTP browser panel with frozen Name column, OSC 7 follow-CWD toggle,
/// drag-and-drop local upload target, drag-out remote download, and live transfer queue.
pub fn build_sftp_panel<S: 'static>(
    state: &S,
    tokens: &EnvironmentTokens,
    get: impl Fn(&S) -> &SftpBrowserState + 'static,
    get_mut: impl Fn(&mut S) -> &mut SftpBrowserState + 'static,
    on_command: impl Fn(&mut S, AppCommand, &mut Tx) + 'static,
) -> El {
    let get = Rc::new(get);
    let get_mut = Rc::new(get_mut);
    let on_command = Rc::new(on_command);

    let sftp = get(state);
    let host_id = sftp.active_host_id();
    let current_path = sftp.current_path().to_owned();
    let follow_cwd = sftp.follow_cwd();
    let selected = sftp.selected_entry().cloned();

    let status_dot_color = match sftp.status() {
        SftpConnectionStatus::Ready => Color::srgb(0x3FB950),
        SftpConnectionStatus::Connecting => Color::srgb(0xD29922),
        SftpConnectionStatus::Disconnected => tokens.kit.c.text_muted,
        SftpConnectionStatus::Error(_) => Color::srgb(0xEF4444),
    };

    let host_title = if sftp.active_host_label().is_empty() {
        "SFTP".to_owned()
    } else {
        format!("SFTP · {}", sftp.active_host_label())
    };

    // ---- Top Header Row ----
    let follow_bg = if follow_cwd {
        tokens.badge_bg
    } else {
        tokens.header_bg
    };
    let follow_fg = if follow_cwd {
        tokens.badge_fg
    } else {
        tokens.kit.c.text_muted
    };
    let on_cmd_follow = Rc::clone(&on_command);
    let follow_btn = el()
        .key(SFTP_FOLLOW_CWD_BTN_KEY)
        .role("button")
        .label(if follow_cwd {
            "Follow CWD: ON"
        } else {
            "Follow CWD: OFF"
        })
        .px(7.0)
        .py(3.0)
        .radius(4.0)
        .fill(follow_bg)
        .border(1.0, tokens.accent_border.alpha(0.45))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_cmd_follow(s, AppCommand::SftpSetFollowCwd(!follow_cwd), tx);
        })
        .child(
            text(if follow_cwd {
                "Follow ON"
            } else {
                "Follow OFF"
            })
            .font(TextStyle::new(10.5, 600.0).mono())
            .color(follow_fg),
        );

    let header = row()
        .w_full()
        .items_center()
        .gap(6.0)
        .child(el().size(7.0, 7.0).radius(3.5).fill(status_dot_color))
        .child(
            el().w(0.0).grow(1.0).min_w(0.0).clip_soft(0.0).child(
                text(host_title)
                    .font(TextStyle::new(11.5, 700.0).mono())
                    .color(tokens.terminal_fg),
            ),
        )
        .child(follow_btn);

    // ---- Toolbar Row (Up / Refresh / +Dir / Download / Delete) ----
    let parent_path = parent_remote_path(&current_path);
    let on_cmd_up = Rc::clone(&on_command);
    let up_btn = toolbar_button(SFTP_UP_BTN_KEY, "Up", "..", tokens).on_press(
        move |s: &mut S, tx: &mut Tx| {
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
        },
    );

    let path_for_refresh = current_path.clone();
    let on_cmd_refresh = Rc::clone(&on_command);
    let refresh_btn = toolbar_button(SFTP_REFRESH_BTN_KEY, "Refresh", "↻", tokens).on_press(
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
    let mkdir_btn = toolbar_button(SFTP_MKDIR_BTN_KEY, "New Folder", "+Dir", tokens).on_press(
        move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            let _ = get_mut_mkdir(s).open_create_dir_prompt();
        },
    );

    let get_mut_rename = Rc::clone(&get_mut);
    let rename_btn = toolbar_button(SFTP_RENAME_BTN_KEY, "Rename Selected", "Ren", tokens)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            let _ = get_mut_rename(s).open_rename_selected_prompt();
        });

    let selected_for_edit = selected.clone();
    let active_pane_id = sftp.active_pane_id();
    let on_cmd_edit = Rc::clone(&on_command);
    let edit_btn = toolbar_button(
        SFTP_EDIT_BTN_KEY,
        "Edit Selected File Safely",
        "Edit",
        tokens,
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        if let (Some(hid), Some(entry)) = (host_id, selected_for_edit.as_ref())
            && !entry.is_dir()
        {
            on_cmd_edit(
                s,
                AppCommand::SftpOpenRemoteEdit {
                    host_id: hid,
                    remote_path: entry.path.clone(),
                    tab_id: None,
                    pane_id: active_pane_id,
                },
                tx,
            );
        }
    });

    let selected_for_dl = selected.clone();
    let dl_local_path = selected_for_dl
        .as_ref()
        .map(|entry| sftp.download_path_for_entry(entry));
    let on_cmd_dl = Rc::clone(&on_command);
    let download_btn = toolbar_button(SFTP_DOWNLOAD_BTN_KEY, "Download Selected", "↓", tokens)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            if let (Some(hid), Some(entry), Some(local_path)) =
                (host_id, selected_for_dl.as_ref(), dl_local_path.as_ref())
                && !entry.is_dir()
            {
                on_cmd_dl(
                    s,
                    AppCommand::SftpDownloadFile {
                        host_id: hid,
                        remote_path: entry.path.clone(),
                        local_path: local_path.clone(),
                    },
                    tx,
                );
            }
        });

    let selected_for_del = selected;
    let on_cmd_del = Rc::clone(&on_command);
    let delete_btn = toolbar_button(SFTP_DELETE_BTN_KEY, "Delete Selected", "Del", tokens)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            if let (Some(hid), Some(entry)) = (host_id, selected_for_del.as_ref()) {
                on_cmd_del(
                    s,
                    AppCommand::SftpDelete {
                        host_id: hid,
                        path: entry.path.clone(),
                        is_dir: entry.is_dir(),
                    },
                    tx,
                );
            }
        });

    let toolbar = row()
        .w_full()
        .gap(4.0)
        .items_center()
        .child(up_btn)
        .child(refresh_btn)
        .child(mkdir_btn)
        .child(rename_btn)
        .child(edit_btn)
        .child(download_btn)
        .child(delete_btn)
        .child(
            el().w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .px(6.0)
                .py(3.0)
                .radius(4.0)
                .fill(tokens.surface_bg)
                .clip_soft(4.0)
                .child(
                    text(current_path.clone())
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.kit.c.text_muted),
                ),
        );

    // ---- Virtualized File Table (`rune-kit` `Table` + `TableState` + frozen Name column) ----
    let get_table = Rc::clone(&get);
    let get_table_mut = Rc::clone(&get_mut);
    let get_len = Rc::clone(&get);
    let get_row_id = Rc::clone(&get);
    let get_cell = Rc::clone(&get);
    let get_mut_sort = Rc::clone(&get_mut);
    let get_open = Rc::clone(&get);
    let on_cmd_open = Rc::clone(&on_command);
    let get_row = Rc::clone(&get);

    let file_table = Table::new(
        move |s: &S| &get_table(s).file_table,
        move |s: &mut S| &mut get_table_mut(s).file_table,
        move |s: &S| get_len(s).entries().len(),
        move |s: &S, i| Cow::Borrowed(get_row_id(s).entries()[i].path.as_str()),
    )
    .key(SFTP_FILE_TABLE_KEY)
    .name("Remote SFTP Files")
    .scroll_wide(true)
    .frozen_columns(1)
    .zebra(true)
    .column(
        TableColumn::new("name", "Name")
            .flex(2.0)
            .min(120.0)
            .sortable(),
    )
    .column(
        TableColumn::new("size", "Size")
            .width(72.0)
            .min(56.0)
            .align(Align::End)
            .sortable(),
    )
    .column(TableColumn::new("mode", "Mode").width(64.0).min(52.0))
    .column(
        TableColumn::new("modified", "Modified")
            .width(86.0)
            .min(68.0)
            .align(Align::End)
            .sortable(),
    )
    .cell(move |s: &S, i, col_id| {
        let entry = &get_cell(s).entries()[i];
        match col_id {
            "name" => {
                let prefix = match entry.kind {
                    SftpEntryKind::Directory => "📁 ",
                    SftpEntryKind::Symlink => "↗ ",
                    SftpEntryKind::File | SftpEntryKind::Other => "",
                };
                Cell::text(format!("{prefix}{}", entry.name))
            }
            "size" => {
                if entry.is_dir() {
                    Cell::text("—").muted().mono()
                } else {
                    Cell::text(format_bytes(entry.size)).mono()
                }
            }
            "mode" => Cell::text(format_permissions(entry.permissions))
                .muted()
                .mono(),
            _ => Cell::text(
                entry
                    .modified_epoch_secs
                    .map(|ts| format!("{ts}"))
                    .unwrap_or_else(|| "—".to_owned()),
            )
            .muted()
            .mono(),
        }
    })
    .on_sort(move |s: &mut S, col_id, dir, _| {
        get_mut_sort(s).react_sort(col_id, dir);
    })
    .on_open(move |s: &mut S, row_path, tx| {
        let sftp_ref = get_open(s);
        let Some(hid) = sftp_ref.active_host_id() else {
            return;
        };
        if let Some(entry) = sftp_ref.entries().iter().find(|e| e.path == row_path) {
            if entry.is_dir() {
                let path = entry.path.clone();
                on_cmd_open(s, AppCommand::SftpNavigate { host_id: hid, path }, tx);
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
    .row(move |s: &S, i, row_el| {
        let sftp_ref = get_row(s);
        let entry = &sftp_ref.entries()[i];
        if entry.is_dir() {
            return row_el;
        }
        let drag_path = entry.path.clone();
        row_el.drag_out(move |_: &S| Some(DragItem::new().text(drag_path.clone())))
    })
    .build(state, &tokens.kit)
    .grow(1.0)
    .min_h(0.0);

    // ---- Drop Zone Container (Drag-and-drop local files to upload into current_path) ----
    let drop_border = if sftp.drop_hovered {
        tokens.accent_border
    } else {
        tokens.accent_border.alpha(0.25)
    };
    let get_mut_hover = Rc::clone(&get_mut);
    let get_mut_drop = Rc::clone(&get_mut);
    let on_cmd_drop = Rc::clone(&on_command);
    let drop_target_path = current_path;

    let table_frame = col()
        .key("vard-sftp-dropzone")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(1.0, drop_border)
        .clip_rounded(6.0)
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

    // ---- Inline Name Prompt Bar (+Dir / Rename) ----
    let name_prompt_bar = sftp.name_prompt().map(|prompt| {
        let prompt_label = match &prompt.kind {
            SftpNamePromptKind::CreateDir { .. } => "New Dir:",
            SftpNamePromptKind::Rename { .. } => "Rename:",
        };
        let display_value = if prompt.input.is_empty() {
            "Type name, Enter to confirm…".to_owned()
        } else {
            format!("{}▏", prompt.input)
        };
        let value_color = if prompt.input.is_empty() {
            tokens.kit.c.text_muted
        } else {
            tokens.terminal_fg
        };
        let get_mut_confirm = Rc::clone(&get_mut);
        let on_cmd_confirm = Rc::clone(&on_command);
        let ok_btn = toolbar_button(
            SFTP_NAME_PROMPT_CONFIRM_BTN_KEY,
            "Confirm Name",
            "OK",
            tokens,
        )
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            if let Some(cmd) = get_mut_confirm(s).take_name_prompt_command() {
                on_cmd_confirm(s, cmd, tx);
            }
        });
        let get_mut_cancel = Rc::clone(&get_mut);
        let cancel_btn =
            toolbar_button(SFTP_NAME_PROMPT_CANCEL_BTN_KEY, "Cancel Name", "×", tokens).on_press(
                move |s: &mut S, tx: &mut Tx| {
                    tx.instant();
                    get_mut_cancel(s).cancel_name_prompt();
                },
            );
        row()
            .key(SFTP_NAME_PROMPT_KEY)
            .w_full()
            .items_center()
            .gap(4.0)
            .px(6.0)
            .py(4.0)
            .radius(5.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.accent_border.alpha(0.6))
            .child(
                text(prompt_label)
                    .font(TextStyle::new(10.0, 700.0).mono())
                    .color(tokens.badge_fg),
            )
            .child(
                el().key(SFTP_NAME_PROMPT_INPUT_KEY)
                    .w(0.0)
                    .grow(1.0)
                    .min_w(0.0)
                    .px(5.0)
                    .py(2.0)
                    .radius(3.0)
                    .fill(tokens.header_bg)
                    .clip_soft(3.0)
                    .child(
                        text(display_value)
                            .font(TextStyle::new(10.5, 500.0).mono())
                            .color(value_color),
                    ),
            )
            .child(ok_btn)
            .child(cancel_btn)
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

    // ---- Transfer Queue Footer ----
    let transfer_section = build_transfer_queue(sftp.transfers(), tokens, on_command);

    let mut panel = col()
        .key(SFTP_PANEL_KEY)
        .w_full()
        .h_full()
        .px(8.0)
        .py(6.0)
        .gap(6.0)
        .fill(tokens.header_bg)
        .clip_soft(0.0)
        .child(header)
        .child(toolbar);

    if let Some(prompt_bar) = name_prompt_bar {
        panel = panel.child(prompt_bar);
    }

    if let Some(banner) = edit_banner {
        panel = panel.child(banner);
    }

    if let Some(err) = sftp.last_error() {
        panel = panel.child(
            el().w_full()
                .px(6.0)
                .py(4.0)
                .radius(4.0)
                .fill(Color::srgb(0x450A0A))
                .border(1.0, Color::srgb(0xEF4444))
                .child(
                    text(err.to_owned())
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(Color::srgb(0xFECACA)),
                ),
        );
    }

    panel.child(table_frame).child(transfer_section)
}

/// Mounts the pre-upload `rune_kit::diff::DiffView` modal overlay when an active SFTP safe-edit
/// session has pending local changes or a remote concurrent modification conflict.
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
        .label("Toggle Diff Mode")
        .px(8.0)
        .py(3.0)
        .radius(4.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.accent_border.alpha(0.4))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_mode(s).set_diff_mode(next_mode);
        })
        .child(
            text(match diff_mode {
                DiffMode::Unified => "View: Unified",
                DiffMode::Split => "View: Split",
            })
            .font(TextStyle::new(10.5, 600.0).mono())
            .color(tokens.terminal_fg),
        );

    let comparison_label = if is_conflict {
        "Comparing: Remote (current) -> Local (your edits)"
    } else {
        "Comparing: Baseline -> Local (your edits)"
    };
    let summary_row = row()
        .w_full()
        .items_center()
        .gap(8.0)
        .child(
            el().w(0.0).grow(1.0).min_w(0.0).clip_soft(0.0).child(
                text(format!("{comparison_label}  +{adds} -{dels}"))
                    .font(TextStyle::new(11.0, 500.0).mono())
                    .color(tokens.kit.c.text_muted),
            ),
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
        .h(250.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(
            1.0,
            if is_conflict {
                Color::srgb(0xEF4444)
            } else {
                tokens.accent_border.alpha(0.35)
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
            .py(7.0)
            .gap(3.0)
            .radius(6.0)
            .fill(Color::srgb(0x450A0A))
            .border(1.0, Color::srgb(0xEF4444))
            .child(
                text("Remote Conflict Detected — Upload Blocked (No Silent Overwrite)")
                    .font(TextStyle::new(11.5, 700.0).mono())
                    .color(Color::srgb(0xFEE2E2)),
            )
            .child(
                text(format!(
                    "Remote file changed since baseline (sha256 {base_short} -> {remote_short}, size {} -> {} B). Reload remote or explicitly force overwrite.",
                    conflict.baseline_size, conflict.remote_size
                ))
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(Color::srgb(0xFECACA))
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
                .fill(Color::srgb(0x450A0A))
                .border(1.0, Color::srgb(0xEF4444))
                .child(
                    text(err.to_owned())
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(Color::srgb(0xFECACA)),
                ),
        );
    }

    body = body.child(diff_frame);

    // ---- Footer Actions ----
    let on_cmd_close_sess = Rc::clone(&on_command);
    let get_mut_close_sess = Rc::clone(&get_mut);
    let close_session_btn = Button::new("Close Session")
        .variant(ButtonVariant::Ghost)
        .build(kit)
        .key(SFTP_DIFF_CLOSE_SESSION_BTN_KEY)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_close_sess(s).react_cancel_diff_preview();
            on_cmd_close_sess(s, AppCommand::SftpCloseEditSession { edit_id }, tx);
        });

    let get_mut_cancel = Rc::clone(&get_mut);
    let cancel_btn = Button::new("Cancel")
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
        let reload_btn = Button::new("Reload Remote")
            .variant(ButtonVariant::Contrast)
            .build(kit)
            .key(SFTP_DIFF_RELOAD_BTN_KEY)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                on_cmd_reload(s, AppCommand::SftpReloadEditFromRemote { edit_id }, tx);
            });

        let on_cmd_force = Rc::clone(&on_command);
        let get_mut_force = Rc::clone(&get_mut);
        let force_btn = Button::new("Force Overwrite")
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
            "Uploading..."
        } else {
            "Confirm Upload"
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
        format!("Conflict: {}", session.remote_path)
    } else {
        format!("Review Remote Edit: {}", session.remote_path)
    };
    let description = format!(
        "Isolated temp file: {}",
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
        .fit()
        .width(720.0)
        .body_padded(true)
        .description(description)
        .child(body)
        .footer(footer)
        .on_close(move |s: &mut S| {
            get_mut_on_close(s).react_cancel_diff_preview();
        })
        .build(kit, overlays);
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
        .px(6.0)
        .py(5.0)
        .gap(4.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.accent_border.alpha(0.45));

    for sess in edits.iter().take(3) {
        let edit_id = sess.edit_id;
        let name = sess
            .remote_path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or(&sess.remote_path);
        let (status_label, status_fg) = match sess.status {
            SftpEditStatus::Opening => ("opening...", tokens.kit.c.text_muted),
            SftpEditStatus::Editing => ("editing locally", tokens.kit.c.text_muted),
            SftpEditStatus::Modified => ("unsaved diff", Color::srgb(0xD29922)),
            SftpEditStatus::Uploading => ("uploading...", tokens.badge_fg),
            SftpEditStatus::Conflict => ("CONFLICT", Color::srgb(0xEF4444)),
            SftpEditStatus::Closed => ("closed", tokens.kit.c.text_muted),
        };

        let get_mut_review = Rc::clone(&get_mut);
        let review_btn = toolbar_button(
            &format!("vard-sftp-edit-review-{}", edit_id.0),
            "Review Diff",
            "Diff",
            tokens,
        )
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            get_mut_review(s).react_reopen_diff_preview(edit_id);
        });

        let on_cmd_close = Rc::clone(&on_command);
        let close_btn = toolbar_button(
            &format!("vard-sftp-edit-close-{}", edit_id.0),
            "Close Edit Session",
            "×",
            tokens,
        )
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            on_cmd_close(s, AppCommand::SftpCloseEditSession { edit_id }, tx);
        });

        let edit_row = row()
            .w_full()
            .items_center()
            .gap(4.0)
            .child(
                el().w(0.0).grow(1.0).min_w(0.0).clip_soft(0.0).child(
                    text(format!("✎ {name} · {status_label}"))
                        .font(TextStyle::new(10.0, 600.0).mono())
                        .color(status_fg),
                ),
            )
            .child(review_btn)
            .child(close_btn);

        container = container.child(edit_row);
    }

    Some(container)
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

fn toolbar_button(key: &str, label: &str, glyph: &str, tokens: &EnvironmentTokens) -> El {
    el().key(key)
        .role("button")
        .label(label)
        .px(6.0)
        .py(3.0)
        .radius(4.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.accent_border.alpha(0.3))
        .child(
            text(glyph)
                .font(TextStyle::new(10.5, 600.0).mono())
                .color(tokens.terminal_fg),
        )
}

fn build_transfer_queue<S: 'static>(
    transfers: &[SftpTransferItem],
    tokens: &EnvironmentTokens,
    on_command: CommandCallback<S>,
) -> El {
    let mut box_col = col()
        .key(SFTP_TRANSFER_QUEUE_KEY)
        .w_full()
        .px(6.0)
        .py(5.0)
        .gap(4.0)
        .radius(6.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.accent_border.alpha(0.25))
        .child(
            text(format!("Transfers ({})", transfers.len()))
                .font(TextStyle::new(10.5, 700.0).mono())
                .color(tokens.kit.c.text_muted),
        );

    if transfers.is_empty() {
        return box_col.child(
            text("Drop files here to upload · double-click to download")
                .font(TextStyle::new(10.0, 400.0).mono())
                .color(tokens.kit.c.text_muted),
        );
    }

    // Show the most recent 4 transfers to keep the inspector compact and overflow-free.
    for item in transfers.iter().rev().take(4) {
        let dir_glyph = match item.direction {
            SftpTransferDirection::Upload => "↑",
            SftpTransferDirection::Download => "↓",
        };
        let pct = (item.progress_fraction() * 100.0).round() as u32;
        let name = item
            .remote_path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or(&item.remote_path);
        let status_label = match &item.status {
            SftpTransferStatus::Queued => "queued".to_owned(),
            SftpTransferStatus::Running => format!("{pct}%"),
            SftpTransferStatus::Paused => format!("paused {pct}%"),
            SftpTransferStatus::Completed => "done".to_owned(),
            SftpTransferStatus::Failed(_) => "failed".to_owned(),
            SftpTransferStatus::Cancelled => "cancelled".to_owned(),
        };
        let resume_suffix = if item.resumed_from_offset > 0 {
            format!(" · +{}", format_bytes(item.resumed_from_offset))
        } else {
            String::new()
        };

        let mut item_row = row().w_full().items_center().gap(6.0).child(
            el().w(0.0).grow(1.0).min_w(0.0).clip_soft(0.0).child(
                text(format!(
                    "{dir_glyph} {name} · {status_label}{resume_suffix}"
                ))
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(tokens.terminal_fg),
            ),
        );

        let tid = item.id;
        if item.status.is_resumable() {
            let on_cmd = Rc::clone(&on_command);
            item_row = item_row.child(
                toolbar_button(
                    &format!("vard-sftp-resume-{}", tid.0),
                    "Resume Transfer",
                    "Resume",
                    tokens,
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    on_cmd(s, AppCommand::SftpResumeTransfer { transfer_id: tid }, tx);
                }),
            );
        } else if item.status.is_active() {
            let on_cmd = Rc::clone(&on_command);
            item_row = item_row.child(
                toolbar_button(
                    &format!("vard-sftp-cancel-{}", tid.0),
                    "Cancel Transfer",
                    "×",
                    tokens,
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    on_cmd(s, AppCommand::SftpCancelTransfer { transfer_id: tid }, tx);
                }),
            );
        }

        box_col = box_col.child(item_row);
    }

    box_col
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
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
