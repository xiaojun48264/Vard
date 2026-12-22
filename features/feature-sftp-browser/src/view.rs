//! Virtualized SFTP file browser & concurrent transfer queue view built with `rune-kit`
//! `Table` / `TableState` (virtualized rows + frozen Name column) and native Rune drag/drop.

use std::borrow::Cow;
use std::path::PathBuf;
use std::rc::Rc;

use app_kernel::{
    AppCommand, SftpConnectionStatus, SftpEntryKind, SftpTransferDirection, SftpTransferItem,
    SftpTransferStatus, parent_remote_path,
};
use app_kit::EnvironmentTokens;
use rune::{Align, Color, DragItem, El, TextStyle, Tx, col, el, row, text};
use rune_kit::{Cell, Table, TableColumn};

use crate::SftpBrowserState;

type CommandCallback<S> = Rc<dyn Fn(&mut S, AppCommand, &mut Tx)>;

pub const SFTP_PANEL_KEY: &str = "vard-sftp-panel";
pub const SFTP_UP_BTN_KEY: &str = "vard-sftp-up-btn";
pub const SFTP_REFRESH_BTN_KEY: &str = "vard-sftp-refresh-btn";
pub const SFTP_FOLLOW_CWD_BTN_KEY: &str = "vard-sftp-follow-cwd-btn";
pub const SFTP_MKDIR_BTN_KEY: &str = "vard-sftp-mkdir-btn";
pub const SFTP_DOWNLOAD_BTN_KEY: &str = "vard-sftp-download-btn";
pub const SFTP_DELETE_BTN_KEY: &str = "vard-sftp-delete-btn";
pub const SFTP_FILE_TABLE_KEY: &str = "vard-sftp-file-table";
pub const SFTP_TRANSFER_QUEUE_KEY: &str = "vard-sftp-transfer-queue";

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

    let path_for_mkdir = current_path.clone();
    let get_mut_mkdir = Rc::clone(&get_mut);
    let on_cmd_mkdir = Rc::clone(&on_command);
    let mkdir_btn = toolbar_button(SFTP_MKDIR_BTN_KEY, "New Folder", "+Dir", tokens).on_press(
        move |s: &mut S, tx: &mut Tx| {
            if let Some(hid) = host_id {
                let name = get_mut_mkdir(s).next_default_folder_name();
                on_cmd_mkdir(
                    s,
                    AppCommand::SftpCreateDir {
                        host_id: hid,
                        parent_path: path_for_mkdir.clone(),
                        name,
                    },
                    tx,
                );
            }
        },
    );

    let selected_for_dl = selected.clone();
    let download_dir = sftp.default_download_dir().to_path_buf();
    let on_cmd_dl = Rc::clone(&on_command);
    let download_btn = toolbar_button(SFTP_DOWNLOAD_BTN_KEY, "Download Selected", "↓", tokens)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            if let (Some(hid), Some(entry)) = (host_id, selected_for_dl.as_ref())
                && !entry.is_dir()
            {
                on_cmd_dl(
                    s,
                    AppCommand::SftpDownloadFile {
                        host_id: hid,
                        remote_path: entry.path.clone(),
                        local_path: download_dir.join(&entry.name),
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
    let on_cmd_drag = Rc::clone(&on_command);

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
                let local_path = sftp_ref.default_download_dir().join(&entry.name);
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
        let drag_remote_path = entry.path.clone();
        let drag_name = entry.name.clone();
        let drag_hid = sftp_ref.active_host_id();
        let dl_dir = sftp_ref.default_download_dir().to_path_buf();
        let on_cmd = Rc::clone(&on_cmd_drag);
        row_el
            .drag_out(move |_: &S| Some(DragItem::new().text(drag_path.clone())))
            .on_drag_start(move |s: &mut S, tx: &mut Tx| {
                if let Some(hid) = drag_hid {
                    on_cmd(
                        s,
                        AppCommand::SftpDownloadFile {
                            host_id: hid,
                            remote_path: drag_remote_path.clone(),
                            local_path: dl_dir.join(&drag_name),
                        },
                        tx,
                    );
                }
            })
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
