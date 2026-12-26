//! Virtualized SFTP file browser & concurrent transfer queue view built with `rune-kit`
//! `Table` / `TableState` (virtualized rows + frozen Name column), 6 semantic SVG file/folder
//! icons, clickable breadcrumbs, right-click context menu hook, and pre-upload `DiffView` modal
//! matching `vard_design_final.html`.

use std::borrow::Cow;
use std::path::PathBuf;
use std::rc::Rc;

use app_kernel::{
    AppCommand, Environment, SftpConnectionStatus, SftpEditStatus, SftpEntry, SftpEntryKind,
    SftpTransferDirection, SftpTransferItem, SftpTransferStatus, parent_remote_path,
};
use app_kit::{EnvironmentTokens, icons};
use rune::{
    Align, Color, DragItem, El, Key, KeyEvent, PointerPress, TextStyle, Tx, col, el, icon, row,
    spacer, text,
};
use rune_kit::diff::{DiffMode, DiffView};
use rune_kit::{Button, ButtonVariant, Cell, Dialog, Table, TableColumn, TextInput};

use crate::{SftpBrowserState, SftpEditSessionUi, SftpNamePromptKind};

type CommandCallback<S> = Rc<dyn Fn(&mut S, AppCommand, &mut Tx)>;

/// Callback invoked when the user right-clicks an SFTP entry or empty viewport.
pub type SftpContextHandler<S> = Rc<dyn Fn(&mut S, SftpContextTarget, [f32; 2], &mut Tx)>;

pub const SFTP_PANEL_KEY: &str = "vard-sftp-panel";
pub const SFTP_UP_BTN_KEY: &str = "vard-sftp-up-btn";
pub const SFTP_REFRESH_BTN_KEY: &str = "vard-sftp-refresh-btn";
pub const SFTP_SHOW_HIDDEN_BTN_KEY: &str = "vard-sftp-show-hidden-btn";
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

/// Target metadata passed to Tier 4 when a user right-clicks an SFTP entry or empty viewport.
#[derive(Clone, Debug)]
pub enum SftpContextTarget {
    Entry(SftpEntry),
    EmptyViewport { current_path: String },
}

fn sftp_entry_icon(entry: &SftpEntry, tokens: &EnvironmentTokens) -> (&'static rune::Icon, Color) {
    if entry.kind == SftpEntryKind::Directory {
        let dev = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
        return (&icons::FOLDER, dev.dot);
    }
    let lower = entry.name.to_ascii_lowercase();
    if lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".crt")
        || lower.ends_with(".pub")
    {
        let stg = EnvironmentTokens::badge_for(Environment::Staging, tokens.dark);
        return (&icons::FILE_KEY, stg.dot);
    }
    if lower.starts_with('.') {
        return (&icons::FILE_HIDDEN, tokens.fg_muted);
    }
    if lower.ends_with(".conf")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".json")
        || lower.ends_with(".toml")
    {
        return (&icons::FILE_CONFIG, tokens.ok_fg);
    }
    if lower.ends_with(".gz")
        || lower.ends_with(".tar")
        || lower.ends_with(".zip")
        || lower.ends_with(".bak")
    {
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

    // ---- Row 1: Clickable Breadcrumb Path Bar + OSC 7 Follow Toggle ----
    let mut breadcrumb_row = row()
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
        .clip_soft(6.0)
        .child(el().size(6.0, 6.0).radius(3.0).fill(status_dot_color));

    let segs: Vec<&str> = current_path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        breadcrumb_row = breadcrumb_row.child(
            text("/")
                .font(TextStyle::new(11.0, 500.0).mono())
                .color(tokens.terminal_fg),
        );
    } else {
        for (idx, seg) in segs.iter().enumerate() {
            let full_target = format!("/{}", segs[..=idx].join("/"));
            let is_last = idx + 1 == segs.len();
            let on_cmd_crumb = Rc::clone(&on_command);
            breadcrumb_row = breadcrumb_row
                .child(
                    text("/")
                        .font(TextStyle::new(10.5, 400.0).mono())
                        .color(tokens.fg_muted),
                )
                .child(
                    el().role("button")
                        .label(format!("Navigate to {full_target}"))
                        .px(2.0)
                        .py(1.0)
                        .radius(3.0)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                                .font(
                                    TextStyle::new(11.0, if is_last { 600.0 } else { 400.0 })
                                        .mono(),
                                )
                                .color(if is_last {
                                    tokens.terminal_fg
                                } else {
                                    tokens.fg_secondary
                                })
                                .truncate(),
                        ),
                );
        }
    }

    let on_cmd_follow = Rc::clone(&on_command);
    let follow_switch = app_kit::square_switch(follow_cwd, tokens)
        .key(SFTP_FOLLOW_CWD_BTN_KEY)
        .label(if follow_cwd {
            "关闭终端目录跟随 (OSC 7)"
        } else {
            "开启终端目录跟随 (OSC 7)"
        })
        .hide_label()
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            on_cmd_follow(s, AppCommand::SftpSetFollowCwd(!follow_cwd), tx);
        })
        .build(&tokens.kit);
    let follow_btn = row()
        .h(26.0)
        .px(7.0)
        .gap(5.0)
        .radius(6.0)
        .items_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            text("OSC 7")
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(if follow_cwd {
                    tokens.terminal_fg
                } else {
                    tokens.fg_muted
                }),
        )
        .child(follow_switch);

    let path_header = row()
        .w_full()
        .items_center()
        .gap(6.0)
        .child(breadcrumb_row)
        .child(follow_btn);

    // ---- Row 2: Compact Carbon Icon Toolbar ----
    let parent_path = parent_remote_path(&current_path);
    let on_cmd_up = Rc::clone(&on_command);
    let up_btn = toolbar_icon_btn(SFTP_UP_BTN_KEY, "上级目录", &icons::FOLDER_UP, "..", tokens)
        .on_press(move |s: &mut S, tx: &mut Tx| {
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

    let top_section = col()
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(6.0)
        .child(path_header)
        .child(toolbar);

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
    let tokens_for_cell = tokens.clone();
    let on_ctx_row = on_context.clone();

    let dir_count = sftp.visible_entries().iter().filter(|e| e.is_dir()).count();
    let file_count = sftp.visible_entries().len().saturating_sub(dir_count);
    let name_col_title = format!("名称 ({dir_count} 目录 · {file_count} 文件)");

    let file_table = Table::new(
        move |s: &S| &get_table(s).file_table,
        move |s: &mut S| &mut get_table_mut(s).file_table,
        move |s: &S| get_len(s).visible_entries().len(),
        move |s: &S, i| Cow::Borrowed(get_row_id(s).visible_entries()[i].path.as_str()),
    )
    .key(SFTP_FILE_TABLE_KEY)
    .name("远端 SFTP 文件")
    .scroll_wide(false)
    .frozen_columns(1)
    .zebra(false)
    .column(
        TableColumn::new("name", name_col_title)
            .flex(2.4)
            .min(160.0)
            .sortable(),
    )
    .column(TableColumn::new("mode", "权限").width(58.0).min(48.0))
    .column(
        TableColumn::new("size", "大小")
            .width(70.0)
            .min(54.0)
            .align(Align::End)
            .sortable(),
    )
    .cell(move |s: &S, i, col_id| {
        let entry = &get_cell(s).visible_entries()[i];
        match col_id {
            "name" => {
                let (ic, ic_color) = sftp_entry_icon(entry, &tokens_for_cell);
                let is_hidden = entry.name.starts_with('.');
                let name_color = if is_hidden {
                    tokens_for_cell.fg_muted
                } else {
                    tokens_for_cell.terminal_fg
                };
                Cell::el(
                    row()
                        .w_full()
                        .gap(7.0)
                        .items_center()
                        .min_w(0.0)
                        .child(icon(ic, 14.0).color(ic_color))
                        .child(
                            text(entry.name.clone())
                                .font(
                                    TextStyle::new(
                                        11.5,
                                        if entry.is_dir() { 500.0 } else { 400.0 },
                                    )
                                    .mono(),
                                )
                                .color(name_color)
                                .truncate()
                                .shrink(),
                        ),
                )
            }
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
        let sftp_ref = get_open(s);
        let Some(hid) = sftp_ref.active_host_id() else {
            return;
        };
        if let Some(entry) = sftp_ref
            .visible_entries()
            .iter()
            .find(|e| e.path == row_path)
        {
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
    .row(move |s: &S, i, mut row_el| {
        let sftp_ref = get_row(s);
        let entry = sftp_ref.visible_entries()[i].clone();
        if let Some(ctx_cb) = &on_ctx_row {
            let cb = Rc::clone(ctx_cb);
            let entry_for_ctx = entry.clone();
            row_el = row_el.on_secondary_press(move |s: &mut S, p: PointerPress, tx: &mut Tx| {
                cb(
                    s,
                    SftpContextTarget::Entry(entry_for_ctx.clone()),
                    [p.x, p.y],
                    tx,
                );
            });
        }
        if entry.is_dir() {
            return row_el;
        }
        let drag_path = entry.path;
        row_el.drag_out(move |_: &S| Some(DragItem::new().text(drag_path.clone())))
    })
    .build(state, &tokens.kit)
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
            .label("Confirm Name")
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
            .label("Cancel Name")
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

    // ---- Transfer Queue Footer ----
    let transfer_section = build_transfer_queue(sftp.transfers(), tokens, on_command);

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

    panel
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(table_frame)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(transfer_section)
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
        .label("Toggle Diff Mode")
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
            .label("Review Diff")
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
            .label("Close Edit Session")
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

fn build_transfer_queue<S: 'static>(
    transfers: &[SftpTransferItem],
    tokens: &EnvironmentTokens,
    on_command: CommandCallback<S>,
) -> El {
    let mut box_col = col()
        .key(SFTP_TRANSFER_QUEUE_KEY)
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(6.0)
        .fill(tokens.surface_bg);

    if transfers.is_empty() {
        return box_col.child(
            text("传输队列空闲 · 支持拖拽文件或文件夹上传与断点续传")
                .font(TextStyle::new(10.5, 400.0))
                .color(tokens.fg_muted)
                .truncate(),
        );
    }

    for item in transfers.iter().rev().take(3) {
        let dir_glyph = match item.direction {
            SftpTransferDirection::Upload => "↑",
            SftpTransferDirection::Download => "↓",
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

        let mut name_row = row().w(0.0).grow(1.0).min_w(0.0).items_center().gap(4.0);
        if item.is_recursive {
            let dev = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
            name_row = name_row.child(icon(&icons::FOLDER, 11.0).color(dev.dot));
        }
        name_row = name_row.child(
            text(format!("{dir_glyph} {name}"))
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(tokens.fg_secondary)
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
                    .color(status_color),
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

        // Compact 4px progress bar matching `vard_design_final.html`.
        let bar_track = row()
            .w_full()
            .h(3.5)
            .radius(2.0)
            .fill(tokens.hover_bg)
            .clip_soft(2.0)
            .child(el().w(0.0).grow(frac.max(0.02)).h_full().fill(status_color))
            .child(el().w(0.0).grow((1.0 - frac).max(0.0)).h_full());

        let mut item_col = col()
            .key(format!("vard-sftp-transfer-item-{}", tid.0))
            .w_full()
            .gap(3.0)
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
        }

        box_col = box_col.child(item_col.child(bar_track));
    }

    box_col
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
