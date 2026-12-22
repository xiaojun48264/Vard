//! Rune / `rune-kit` UI builders for `feature-host-explorer`.
//!
//! Uses real `rune_kit::Sidebar` (`virtual_rows`), `SidebarRow`, and `PopupList` / `PopupItem`.
//! Strict 4-phase tick compliance: NO direct state mutation inside view closures — every
//! interaction routes through the caller's `HostExplorerAction` dispatcher.

use std::borrow::Cow;
use std::rc::Rc;

use app_kernel::{Environment, GroupId, HostId, HostSource, HostSummary, OpenHostTarget};
use app_kit::EnvironmentTokens;
use rune::{Color, El, TextStyle, Tx, col, el, row, text};
use rune_kit::shell::{Sidebar, SidebarRow};
use rune_kit::{PopupItem, PopupList};

use crate::{
    ExplorerTreeRow, FilterPill, HostEditorField, HostExplorerAction, HostExplorerState,
    TreeSectionKind,
};

pub const HOST_SIDEBAR_ROOT_KEY: &str = "host-explorer-sidebar";
pub const HOST_SIDEBAR_QUICK_CONNECT_BTN_KEY: &str = "host-explorer-quick-connect-btn";
pub const HOST_SIDEBAR_NEW_HOST_BTN_KEY: &str = "host-explorer-new-host-btn";
pub const HOST_SIDEBAR_NEW_GROUP_BTN_KEY: &str = "host-explorer-new-group-btn";
pub const QUICK_CONNECT_OVERLAY_KEY: &str = "quick-connect-overlay";
pub const QUICK_CONNECT_PANEL_KEY: &str = "quick-connect-panel";
pub const QUICK_CONNECT_QUERY_KEY: &str = "quick-connect-query";
pub const QUICK_CONNECT_LIST_KEY: &str = "quick-connect-list";
pub const QUICK_CONNECT_PILL_PROD_KEY: &str = "quick-connect-pill-prod";
pub const QUICK_CONNECT_PILL_STAGING_KEY: &str = "quick-connect-pill-staging";
pub const QUICK_CONNECT_PILL_DEV_KEY: &str = "quick-connect-pill-dev";
pub const QUICK_CONNECT_PILL_JUMP_KEY: &str = "quick-connect-pill-jump";
pub const HOST_EDITOR_PANEL_KEY: &str = "host-editor-panel";
pub const HOST_EDITOR_GROUP_ROW_KEY: &str = "host-editor-group-row";
pub const HOST_EDITOR_EXPORT_TOGGLE_KEY: &str = "host-editor-export-toggle";
pub const HOST_GROUP_EDITOR_PANEL_KEY: &str = "host-group-editor-panel";

pub fn host_group_delete_btn_key(group_id: GroupId) -> String {
    format!("host-group-delete-btn-{}", group_id.0)
}

pub const SIDEBAR_ROW_HEIGHT: f32 = 42.0;

pub fn host_tree_row_key(row_item: &ExplorerTreeRow) -> String {
    match row_item {
        ExplorerTreeRow::Group { group_id, .. } => format!("host-tree-group-{}", group_id.0),
        ExplorerTreeRow::Section { kind, .. } => match kind {
            TreeSectionKind::VaultUngrouped => "host-tree-section-vault".to_owned(),
            TreeSectionKind::SshConfigReadOnly => "host-tree-section-ssh-ro".to_owned(),
        },
        ExplorerTreeRow::Host { host, .. } => format!("host-tree-host-{}", host.host_id.0),
    }
}

pub fn quick_connect_item_id(host_id: HostId) -> String {
    format!("qc-host-{}", host_id.0)
}

fn parse_quick_connect_item_id(id: &str) -> Option<HostId> {
    id.strip_prefix("qc-host-")?.parse::<u64>().ok().map(HostId)
}

fn env_badge_style(env: Environment) -> (&'static str, Color, Color) {
    match env {
        Environment::Prod => ("PROD", Color::srgb(0x7F1D1D), Color::srgb(0xFECACA)),
        Environment::Staging => ("STG", Color::srgb(0x5C3D0A), Color::srgb(0xFDE68A)),
        Environment::Dev => ("DEV", Color::srgb(0x1E3A5F), Color::srgb(0x93C5FD)),
    }
}

fn source_badge_style(source: HostSource) -> (&'static str, Color, Color) {
    match source {
        HostSource::Vault => ("VAULT", Color::srgb(0x1E293B), Color::srgb(0x94A3B8)),
        HostSource::SshConfigReadOnly => ("SSH·RO", Color::srgb(0x27272A), Color::srgb(0xA1A1AA)),
        HostSource::VaultOverridingSshConfig => {
            ("OVERRIDE", Color::srgb(0x312E81), Color::srgb(0xC7D2FE))
        }
    }
}

fn mini_pill(key: impl Into<String>, label: &str, bg: Color, fg: Color) -> El {
    el().key(key.into())
        .px(5.0)
        .py(1.5)
        .radius(4.0)
        .fill(bg)
        .child(
            text(label)
                .font(TextStyle::new(9.5, 700.0).mono())
                .color(fg),
        )
}

fn format_endpoint(host: &HostSummary) -> String {
    let user_prefix = host
        .user
        .as_deref()
        .map(|u| format!("{u}@"))
        .unwrap_or_default();
    let base = if host.port == 22 {
        format!("{user_prefix}{}", host.hostname)
    } else {
        format!("{user_prefix}{}:{}", host.hostname, host.port)
    };
    if host.jump_chain.is_empty() {
        base
    } else {
        format!("{base} via {}", host.jump_chain.join("→"))
    }
}

/// Builds the left **Host** Explorer sidebar using real `rune_kit::Sidebar::virtual_rows`.
pub fn build_host_sidebar<S: 'static>(
    explorer: &HostExplorerState,
    tokens: &EnvironmentTokens,
    read_state: impl Fn(&S) -> &HostExplorerState + 'static,
    dispatch: impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static,
) -> El {
    let read_state = Rc::new(read_state);
    let dispatch = Rc::new(dispatch);
    let kit = tokens.kit.clone();
    let header_bg = tokens.header_bg;
    let accent = tokens.accent_border;
    let fg = tokens.terminal_fg;
    let muted = tokens.status_fg;

    let dispatch_qc = Rc::clone(&dispatch);
    let quick_connect_btn = el()
        .key(HOST_SIDEBAR_QUICK_CONNECT_BTN_KEY)
        .role("button")
        .label("Quick Connect (Ctrl+K)")
        .w_full()
        .px(8.0)
        .py(5.0)
        .radius(6.0)
        .fill(header_bg)
        .border(1.0, accent.alpha(0.35))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch_qc(s, HostExplorerAction::OpenQuickConnect, tx);
        })
        .child(
            row()
                .w_full()
                .items_center()
                .child(
                    text("Quick Connect...")
                        .font(TextStyle::new(11.5, 500.0))
                        .color(muted)
                        .grow(1.0)
                        .shrink(),
                )
                .child(mini_pill(
                    "qc-shortcut-hint",
                    if cfg!(target_os = "macos") {
                        "⌘K"
                    } else {
                        "Ctrl+K"
                    },
                    tokens.surface_bg,
                    fg,
                )),
        );

    let dispatch_new = Rc::clone(&dispatch);
    let new_host_btn = el()
        .key(HOST_SIDEBAR_NEW_HOST_BTN_KEY)
        .role("button")
        .label("New Host")
        .px(7.0)
        .py(3.5)
        .radius(5.0)
        .fill(header_bg)
        .border(1.0, accent.alpha(0.4))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch_new(
                s,
                HostExplorerAction::OpenNewHostEditor { group_id: None },
                tx,
            );
        })
        .child(
            text("+ Host")
                .font(TextStyle::new(10.5, 700.0).mono())
                .color(fg),
        );

    let dispatch_new_group = Rc::clone(&dispatch);
    let new_group_btn = el()
        .key(HOST_SIDEBAR_NEW_GROUP_BTN_KEY)
        .role("button")
        .label("New Group")
        .px(6.0)
        .py(3.5)
        .radius(5.0)
        .fill(header_bg)
        .border(1.0, accent.alpha(0.35))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch_new_group(
                s,
                HostExplorerAction::OpenNewGroupEditor { parent_id: None },
                tx,
            );
        })
        .child(
            text("+ Grp")
                .font(TextStyle::new(10.0, 700.0).mono())
                .color(fg),
        );

    let title_bar = row()
        .key("host-explorer-title-bar")
        .w_full()
        .items_center()
        .gap(4.0)
        .child(
            text("HOSTS")
                .font(TextStyle::new(11.0, 700.0).mono())
                .color(muted)
                .grow(1.0),
        )
        .child(new_group_btn)
        .child(new_host_btn);

    let row_count = explorer.tree_rows().len();
    let read_for_key = Rc::clone(&read_state);
    let read_for_build = Rc::clone(&read_state);
    let dispatch_for_row = Rc::clone(&dispatch);
    let kit_for_row = kit.clone();

    let mut sidebar = Sidebar::new()
        .label("Host Explorer")
        .inset(6.0)
        .header_gap(6.0)
        .header_padding(4.0, 6.0)
        .header(title_bar)
        .header(quick_connect_btn)
        .row_height(SIDEBAR_ROW_HEIGHT)
        .virtual_rows::<S>(
            row_count,
            move |s: &S, idx: usize| {
                let rows = read_for_key(s).tree_rows();
                match rows.get(idx) {
                    Some(item) => Cow::Owned(host_tree_row_key(item)),
                    None => Cow::Owned(format!("host-tree-empty-{idx}")),
                }
            },
            move |s: &S, idx: usize| {
                let Some(item) = read_for_build(s).tree_rows().get(idx) else {
                    return el().h(SIDEBAR_ROW_HEIGHT);
                };
                build_tree_row_el(item, &kit_for_row, &dispatch_for_row)
            },
        );

    if let Some(feedback) = explorer.last_feedback() {
        sidebar = sidebar.footer(
            text(feedback.to_owned())
                .key("host-explorer-feedback")
                .font(TextStyle::new(10.5, 500.0).mono())
                .color(muted)
                .truncate(),
        );
    }

    let host_total = explorer.host_count();
    sidebar = sidebar.footer(
        text(format!("{host_total} hosts · Vault + ~/.ssh/config (RO)"))
            .key("host-explorer-footer-summary")
            .font(TextStyle::new(10.0, 500.0).mono())
            .color(muted)
            .truncate(),
    );

    el().key(HOST_SIDEBAR_ROOT_KEY)
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(tokens.header_bg.alpha(0.65))
        .radius(6.0)
        .clip_soft(6.0)
        .child(sidebar.build(&kit))
}

fn build_tree_row_el<S: 'static>(
    item: &ExplorerTreeRow,
    kit: &rune_kit::Kit,
    dispatch: &Rc<impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static>,
) -> El {
    let key = host_tree_row_key(item);
    match item {
        ExplorerTreeRow::Group {
            group_id,
            name,
            depth,
            collapsed,
            host_count,
        } => {
            let gid = *group_id;
            let dispatch_toggle = Rc::clone(dispatch);
            let dispatch_delete = Rc::clone(dispatch);
            let glyph = if *collapsed { "▸" } else { "▾" };
            let title = format!("{glyph} {name}");
            let delete_btn = el()
                .key(host_group_delete_btn_key(gid))
                .role("button")
                .label(format!("Delete group {name}"))
                .px(4.0)
                .py(1.5)
                .radius(4.0)
                .fill(kit.c.layer_03)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch_delete(s, HostExplorerAction::DeleteGroup(gid), tx);
                })
                .child(
                    text("×")
                        .font(TextStyle::new(10.0, 700.0).mono())
                        .color(kit.c.text_muted),
                );
            SidebarRow::new(title)
                .depth(*depth)
                .height(SIDEBAR_ROW_HEIGHT)
                .badge(host_count.to_string())
                .trailing(delete_btn)
                .on_select(move |s: &mut S, tx: &mut Tx| {
                    dispatch_toggle(s, HostExplorerAction::ToggleGroup(gid), tx);
                })
                .build(kit)
                .key(key)
        }
        ExplorerTreeRow::Section {
            kind,
            title,
            collapsed,
            host_count,
        } => {
            let section_kind = *kind;
            let dispatch_toggle = Rc::clone(dispatch);
            let glyph = if *collapsed { "▸" } else { "▾" };
            SidebarRow::new(format!("{glyph} {title}"))
                .height(SIDEBAR_ROW_HEIGHT)
                .badge(host_count.to_string())
                .on_select(move |s: &mut S, tx: &mut Tx| {
                    dispatch_toggle(s, HostExplorerAction::ToggleSection(section_kind), tx);
                })
                .build(kit)
                .key(key)
        }
        ExplorerTreeRow::Host {
            host,
            depth,
            selected,
        } => {
            let host_id = host.host_id;
            let dispatch_open = Rc::clone(dispatch);
            let dispatch_edit = Rc::clone(dispatch);
            let (env_label, env_bg, env_fg) = env_badge_style(host.environment);
            let (src_label, src_bg, src_fg) = source_badge_style(host.source);

            let edit_btn = el()
                .key(format!("host-edit-btn-{}", host_id.0))
                .role("button")
                .label(format!("Edit {}", host.label))
                .px(4.0)
                .py(1.5)
                .radius(4.0)
                .fill(kit.c.layer_03)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch_edit(s, HostExplorerAction::OpenEditHostEditor(host_id), tx);
                })
                .child(
                    text("Edit")
                        .font(TextStyle::new(9.0, 600.0).mono())
                        .color(kit.c.text_muted),
                );

            let mut trailing = row()
                .key(format!("host-badges-{}", host_id.0))
                .gap(4.0)
                .items_center()
                .child(mini_pill(
                    format!("host-env-{}", host_id.0),
                    env_label,
                    env_bg,
                    env_fg,
                ))
                .child(mini_pill(
                    format!("host-src-{}", host_id.0),
                    src_label,
                    src_bg,
                    src_fg,
                ));

            if !host.jump_chain.is_empty() {
                trailing = trailing.child(mini_pill(
                    format!("host-jump-{}", host_id.0),
                    "@jump",
                    Color::srgb(0x164E63),
                    Color::srgb(0xA5F3FC),
                ));
            }
            trailing = trailing.child(edit_btn);

            SidebarRow::new(&host.label)
                .subtitle(format_endpoint(host))
                .depth(*depth)
                .height(SIDEBAR_ROW_HEIGHT)
                .selected(*selected)
                .trailing(trailing)
                .on_select(move |s: &mut S, tx: &mut Tx| {
                    dispatch_open(
                        s,
                        HostExplorerAction::ActivateHost {
                            host_id,
                            target: OpenHostTarget::CurrentTabSplit,
                        },
                        tx,
                    );
                })
                .build(kit)
                .key(key)
        }
    }
}

/// Mounts the centered `Cmd/Ctrl+K` Quick Connect modal overlay backed by `rune_kit::PopupList`.
pub fn build_quick_connect_overlay<S: 'static>(
    explorer: &HostExplorerState,
    tokens: &EnvironmentTokens,
    dispatch: impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static,
    overlays: &mut Vec<El>,
) {
    if !explorer.is_quick_connect_open() {
        return;
    }

    let dispatch = Rc::new(dispatch);

    let pill_chip = |key: &'static str, pill: FilterPill, label: &'static str| {
        let active = explorer.active_pills().contains(&pill);
        let d = Rc::clone(&dispatch);
        let (bg, fg, border) = if active {
            (
                tokens.accent_border.alpha(0.28),
                tokens.terminal_fg,
                tokens.accent_border,
            )
        } else {
            (
                tokens.surface_bg,
                tokens.status_fg,
                tokens.accent_border.alpha(0.25),
            )
        };
        el().key(key)
            .role("button")
            .label(format!("Toggle filter {label}"))
            .px(7.0)
            .py(3.0)
            .radius(10.0)
            .fill(bg)
            .border(1.0, border)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                d(s, HostExplorerAction::ToggleFilterPill(pill), tx);
            })
            .child(
                text(label)
                    .font(TextStyle::new(10.5, 700.0).mono())
                    .color(fg),
            )
    };

    let pills_row = row()
        .key("quick-connect-pills")
        .w_full()
        .gap(6.0)
        .items_center()
        .child(pill_chip(
            QUICK_CONNECT_PILL_PROD_KEY,
            FilterPill::Prod,
            "#prod",
        ))
        .child(pill_chip(
            QUICK_CONNECT_PILL_STAGING_KEY,
            FilterPill::Staging,
            "#staging",
        ))
        .child(pill_chip(
            QUICK_CONNECT_PILL_DEV_KEY,
            FilterPill::Dev,
            "#dev",
        ))
        .child(pill_chip(
            QUICK_CONNECT_PILL_JUMP_KEY,
            FilterPill::JumpChain,
            "@jump",
        ));

    let query_display = if explorer.quick_connect_query().is_empty() {
        "Search hosts by alias, IP, #prod, @jump...".to_owned()
    } else {
        explorer.quick_connect_query().to_owned()
    };
    let query_color = if explorer.quick_connect_query().is_empty() {
        tokens.status_fg
    } else {
        tokens.terminal_fg
    };

    let search_header = col()
        .key("quick-connect-header")
        .w_full()
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .child(
            row()
                .key(QUICK_CONNECT_QUERY_KEY)
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.accent_border.alpha(0.6))
                .items_center()
                .child(
                    text(query_display)
                        .font(TextStyle::new(13.0, 500.0).mono())
                        .color(query_color)
                        .truncate()
                        .grow(1.0),
                ),
        )
        .child(pills_row);

    let items: Vec<PopupItem> = explorer
        .quick_connect_matches()
        .iter()
        .map(|m| {
            let (env_label, env_bg, env_fg) = env_badge_style(m.host.environment);
            let (src_label, src_bg, src_fg) = source_badge_style(m.host.source);
            let mut trailing = row()
                .gap(4.0)
                .items_center()
                .child(mini_pill(
                    format!("qc-env-{}", m.host.host_id.0),
                    env_label,
                    env_bg,
                    env_fg,
                ))
                .child(mini_pill(
                    format!("qc-src-{}", m.host.host_id.0),
                    src_label,
                    src_bg,
                    src_fg,
                ));
            if !m.host.jump_chain.is_empty() {
                trailing = trailing.child(mini_pill(
                    format!("qc-jump-{}", m.host.host_id.0),
                    "@jump",
                    Color::srgb(0x164E63),
                    Color::srgb(0xA5F3FC),
                ));
            }
            let desc = match &m.group_path {
                Some(gp) => format!("{} · {gp}", format_endpoint(&m.host)),
                None => format_endpoint(&m.host),
            };
            PopupItem::new(quick_connect_item_id(m.host.host_id), &m.host.label)
                .description(desc)
                .trailing(trailing)
        })
        .collect();

    let active_opt = (!items.is_empty()).then_some(explorer.quick_connect_active_index());
    let d_choose = Rc::clone(&dispatch);

    let footer = row()
        .key("quick-connect-footer")
        .w_full()
        .px(12.0)
        .py(7.0)
        .items_center()
        .child(
            text("↑↓ select · Enter split pane · Shift+Enter new tab · Esc close")
                .font(TextStyle::new(10.5, 500.0).mono())
                .color(tokens.status_fg)
                .truncate(),
        );

    let list_el = PopupList::<S>::new(QUICK_CONNECT_LIST_KEY, "")
        .label("Quick Connect Hosts")
        .max_height(260.0)
        .padding(6.0)
        .header(search_header)
        .footer(footer)
        .items(items)
        .active(active_opt)
        .empty_message("No matching hosts")
        .on_choose(move |s: &mut S, item_id: &str, tx: &mut Tx| {
            if let Some(host_id) = parse_quick_connect_item_id(item_id) {
                d_choose(
                    s,
                    HostExplorerAction::ChooseQuickConnectHost {
                        host_id,
                        target: OpenHostTarget::CurrentTabSplit,
                    },
                    tx,
                );
            }
        })
        .build_list(&tokens.kit);

    let panel = col()
        .key(QUICK_CONNECT_PANEL_KEY)
        .w(560.0)
        .max_w(560.0)
        .radius(10.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.65))
        .clip_soft(10.0)
        .child(list_el);

    let d_close = Rc::clone(&dispatch);
    let scrim = el()
        .key("quick-connect-scrim")
        .w_full()
        .h_full()
        .fill(Color::srgb(0x000000).alpha(0.48))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            d_close(s, HostExplorerAction::CloseQuickConnect, tx);
        });

    let container = el()
        .key(QUICK_CONNECT_OVERLAY_KEY)
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .child(scrim.absolute(0.0, 0.0))
        .child(
            col()
                .w_full()
                .h_full()
                .pt(56.0)
                .px(16.0)
                .items_center()
                .child(panel),
        );

    overlays.push(container);
}

/// Mounts the centered Host Editor (or Group Editor) overlay when creating or editing records in
/// the **Vault**.
pub fn build_host_editor_overlay<S: 'static>(
    explorer: &HostExplorerState,
    tokens: &EnvironmentTokens,
    dispatch: impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static,
    overlays: &mut Vec<El>,
) {
    let dispatch = Rc::new(dispatch);
    if explorer.is_group_editor_open() {
        build_group_editor_overlay_inner(explorer, tokens, &dispatch, overlays);
        return;
    }

    let editor = explorer.editor();
    if !editor.open {
        return;
    }
    let title = match editor.editing_source {
        Some(HostSource::SshConfigReadOnly) => "Override ~/.ssh/config Host in Vault",
        Some(_) => "Edit Vault Host",
        None => "New Vault Host",
    };

    let field_row = |label: &'static str, field: HostEditorField, value: &str| {
        let focused = editor.active_field == field;
        let d = Rc::clone(&dispatch);
        let border = if focused {
            tokens.accent_border
        } else {
            tokens.accent_border.alpha(0.25)
        };
        let display = if value.is_empty() {
            format!("Enter {label}...")
        } else {
            value.to_owned()
        };
        let text_color = if value.is_empty() {
            tokens.status_fg
        } else {
            tokens.terminal_fg
        };
        row()
            .key(format!("host-editor-field-{label}"))
            .w_full()
            .gap(8.0)
            .items_center()
            .child(
                text(label)
                    .font(TextStyle::new(11.0, 600.0).mono())
                    .color(tokens.status_fg)
                    .w(104.0),
            )
            .child(
                el().role("button")
                    .label(label)
                    .grow(1.0)
                    .px(8.0)
                    .py(3.5)
                    .radius(5.0)
                    .fill(tokens.surface_bg)
                    .border(1.0, border)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        d(s, HostExplorerAction::FocusEditorField(field), tx);
                    })
                    .child(
                        text(display)
                            .font(TextStyle::new(11.5, 500.0).mono())
                            .color(text_color)
                            .truncate(),
                    ),
            )
    };

    let env_btn = |env: Environment, label: &'static str| {
        let active = editor.environment == env;
        let d = Rc::clone(&dispatch);
        let (_, bg, fg) = env_badge_style(env);
        el().key(format!("host-editor-env-{label}"))
            .role("button")
            .label(label)
            .px(8.0)
            .py(3.5)
            .radius(5.0)
            .fill(if active { bg } else { tokens.surface_bg })
            .border(
                1.0,
                if active {
                    tokens.accent_border
                } else {
                    tokens.accent_border.alpha(0.25)
                },
            )
            .on_press(move |s: &mut S, tx: &mut Tx| {
                d(s, HostExplorerAction::SetEditorEnvironment(env), tx);
            })
            .child(
                text(label)
                    .font(TextStyle::new(10.5, 700.0).mono())
                    .color(if active { fg } else { tokens.status_fg }),
            )
    };

    let mut group_chips = row()
        .key(HOST_EDITOR_GROUP_ROW_KEY)
        .w_full()
        .gap(6.0)
        .items_center()
        .child(
            text("Group")
                .font(TextStyle::new(11.0, 600.0).mono())
                .color(tokens.status_fg)
                .w(104.0),
        );

    {
        let active = editor.group_id.is_none();
        let d = Rc::clone(&dispatch);
        group_chips =
            group_chips.child(
                el().key("host-editor-group-none")
                    .role("button")
                    .label("Group None")
                    .px(7.0)
                    .py(3.0)
                    .radius(5.0)
                    .fill(if active {
                        tokens.accent_border.alpha(0.25)
                    } else {
                        tokens.surface_bg
                    })
                    .border(
                        1.0,
                        if active {
                            tokens.accent_border
                        } else {
                            tokens.accent_border.alpha(0.25)
                        },
                    )
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        d(s, HostExplorerAction::SetEditorGroup(None), tx);
                    })
                    .child(text("None").font(TextStyle::new(10.5, 600.0).mono()).color(
                        if active {
                            tokens.terminal_fg
                        } else {
                            tokens.status_fg
                        },
                    )),
            );
    }

    for grp in explorer.groups().iter().take(4) {
        let gid = grp.id;
        let active = editor.group_id == Some(gid);
        let d = Rc::clone(&dispatch);
        group_chips = group_chips.child(
            el().key(format!("host-editor-group-{}", gid.0))
                .role("button")
                .label(format!("Group {}", grp.name))
                .px(7.0)
                .py(3.0)
                .radius(5.0)
                .fill(if active {
                    tokens.accent_border.alpha(0.25)
                } else {
                    tokens.surface_bg
                })
                .border(
                    1.0,
                    if active {
                        tokens.accent_border
                    } else {
                        tokens.accent_border.alpha(0.25)
                    },
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d(s, HostExplorerAction::SetEditorGroup(Some(gid)), tx);
                })
                .child(
                    text(grp.name.clone())
                        .font(TextStyle::new(10.5, 600.0).mono())
                        .color(if active {
                            tokens.terminal_fg
                        } else {
                            tokens.status_fg
                        })
                        .truncate(),
                ),
        );
    }

    let d_export = Rc::clone(&dispatch);
    let export_row = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(
            text("vard.conf")
                .font(TextStyle::new(11.0, 600.0).mono())
                .color(tokens.status_fg)
                .w(104.0),
        )
        .child(
            el().key(HOST_EDITOR_EXPORT_TOGGLE_KEY)
                .role("button")
                .label("Toggle Export to vard.conf")
                .px(8.0)
                .py(3.5)
                .radius(5.0)
                .fill(if editor.export_to_ssh_config {
                    tokens.accent_border.alpha(0.25)
                } else {
                    tokens.surface_bg
                })
                .border(
                    1.0,
                    if editor.export_to_ssh_config {
                        tokens.accent_border
                    } else {
                        tokens.accent_border.alpha(0.25)
                    },
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_export(s, HostExplorerAction::ToggleEditorExportToSshConfig, tx);
                })
                .child(
                    text(if editor.export_to_ssh_config {
                        "Export to vard.conf: ON"
                    } else {
                        "Export to vard.conf: OFF"
                    })
                    .font(TextStyle::new(10.5, 600.0).mono())
                    .color(if editor.export_to_ssh_config {
                        tokens.terminal_fg
                    } else {
                        tokens.status_fg
                    }),
                ),
        );

    let mut card = col()
        .key(HOST_EDITOR_PANEL_KEY)
        .w(540.0)
        .px(14.0)
        .py(10.0)
        .gap(5.0)
        .radius(10.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.65))
        .child(
            text(title)
                .font(TextStyle::new(14.0, 700.0))
                .color(tokens.terminal_fg),
        );

    if editor.editing_source == Some(HostSource::SshConfigReadOnly) {
        card = card.child(
            text("Saving stores an override in the encrypted Vault. ~/.ssh/config is NEVER modified.")
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.status_fg),
        );
    }

    card = card
        .child(field_row("Alias", HostEditorField::Alias, &editor.alias))
        .child(field_row("Label", HostEditorField::Label, &editor.label))
        .child(field_row(
            "Hostname",
            HostEditorField::Hostname,
            &editor.hostname,
        ))
        .child(field_row("Port", HostEditorField::Port, &editor.port))
        .child(field_row("User", HostEditorField::User, &editor.user))
        .child(field_row(
            "JumpChain",
            HostEditorField::JumpChain,
            &editor.jump_chain,
        ))
        .child(field_row("Tags", HostEditorField::Tags, &editor.tags))
        .child(field_row(
            "IdentityFile",
            HostEditorField::IdentityFile,
            &editor.identity_file,
        ))
        .child(group_chips)
        .child(export_row)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    text("Environment")
                        .font(TextStyle::new(11.0, 600.0).mono())
                        .color(tokens.status_fg)
                        .w(104.0),
                )
                .child(env_btn(Environment::Dev, "DEV"))
                .child(env_btn(Environment::Staging, "STAGING"))
                .child(env_btn(Environment::Prod, "PROD")),
        );

    if let Some(err) = &editor.validation_error {
        card = card.child(
            text(err.clone())
                .key("host-editor-error")
                .font(TextStyle::new(11.5, 600.0))
                .color(Color::srgb(0xFCA5A5)),
        );
    }

    let d_save = Rc::clone(&dispatch);
    let d_cancel = Rc::clone(&dispatch);
    let mut actions = row().w_full().gap(8.0).items_center();

    if let Some(host_id) = editor.editing_host_id {
        let d_del = Rc::clone(&dispatch);
        actions = actions.child(
            el().key("host-editor-delete-btn")
                .role("button")
                .label("Delete Host")
                .px(10.0)
                .py(5.0)
                .radius(5.0)
                .fill(Color::srgb(0x7F1D1D))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_del(s, HostExplorerAction::DeleteHost(host_id), tx);
                })
                .child(
                    text("Delete")
                        .font(TextStyle::new(11.5, 600.0))
                        .color(Color::srgb(0xFECACA)),
                ),
        );
    }

    actions = actions
        .child(el().grow(1.0))
        .child(
            el().key("host-editor-cancel-btn")
                .role("button")
                .label("Cancel")
                .px(10.0)
                .py(5.0)
                .radius(5.0)
                .fill(tokens.surface_bg)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_cancel(s, HostExplorerAction::CloseHostEditor, tx);
                })
                .child(
                    text("Cancel")
                        .font(TextStyle::new(11.5, 600.0))
                        .color(tokens.terminal_fg),
                ),
        )
        .child(
            el().key("host-editor-save-btn")
                .role("button")
                .label("Save Host")
                .px(12.0)
                .py(5.0)
                .radius(5.0)
                .fill(tokens.accent_border)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_save(s, HostExplorerAction::SaveHostEditor, tx);
                })
                .child(
                    text("Save")
                        .font(TextStyle::new(11.5, 700.0))
                        .color(Color::srgb(0xFFFFFF)),
                ),
        );

    card = card.child(actions);

    let d_scrim = Rc::clone(&dispatch);
    let container = el()
        .key("host-editor-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .child(
            el().w_full()
                .h_full()
                .fill(Color::srgb(0x000000).alpha(0.48))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_scrim(s, HostExplorerAction::CloseHostEditor, tx);
                })
                .absolute(0.0, 0.0),
        )
        .child(
            col()
                .w_full()
                .h_full()
                .pt(24.0)
                .px(16.0)
                .items_center()
                .child(card),
        );

    overlays.push(container);
}

fn build_group_editor_overlay_inner<S: 'static>(
    explorer: &HostExplorerState,
    tokens: &EnvironmentTokens,
    dispatch: &Rc<impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static>,
    overlays: &mut Vec<El>,
) {
    let ge = explorer.group_editor();
    let display = if ge.name.is_empty() {
        "Enter group name...".to_owned()
    } else {
        ge.name.clone()
    };
    let text_color = if ge.name.is_empty() {
        tokens.status_fg
    } else {
        tokens.terminal_fg
    };

    let mut card = col()
        .key(HOST_GROUP_EDITOR_PANEL_KEY)
        .w(420.0)
        .px(16.0)
        .py(14.0)
        .gap(10.0)
        .radius(10.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.65))
        .child(
            text("New Vault Group")
                .font(TextStyle::new(14.5, 700.0))
                .color(tokens.terminal_fg),
        )
        .child(
            el().key("host-group-editor-name-input")
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.accent_border)
                .child(
                    text(display)
                        .font(TextStyle::new(12.5, 500.0).mono())
                        .color(text_color)
                        .truncate(),
                ),
        );

    if let Some(err) = &ge.validation_error {
        card = card.child(
            text(err.clone())
                .key("host-group-editor-error")
                .font(TextStyle::new(11.5, 600.0))
                .color(Color::srgb(0xFCA5A5)),
        );
    }

    let d_cancel = Rc::clone(dispatch);
    let d_save = Rc::clone(dispatch);
    card = card.child(
        row()
            .w_full()
            .gap(8.0)
            .items_center()
            .child(el().grow(1.0))
            .child(
                el().key("host-group-editor-cancel-btn")
                    .role("button")
                    .label("Cancel")
                    .px(10.0)
                    .py(5.0)
                    .radius(5.0)
                    .fill(tokens.surface_bg)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        d_cancel(s, HostExplorerAction::CloseGroupEditor, tx);
                    })
                    .child(
                        text("Cancel")
                            .font(TextStyle::new(11.5, 600.0))
                            .color(tokens.terminal_fg),
                    ),
            )
            .child(
                el().key("host-group-editor-save-btn")
                    .role("button")
                    .label("Create Group")
                    .px(12.0)
                    .py(5.0)
                    .radius(5.0)
                    .fill(tokens.accent_border)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        d_save(s, HostExplorerAction::SaveGroupEditor, tx);
                    })
                    .child(
                        text("Create")
                            .font(TextStyle::new(11.5, 700.0))
                            .color(Color::srgb(0xFFFFFF)),
                    ),
            ),
    );

    let d_scrim = Rc::clone(dispatch);
    let container = el()
        .key("host-group-editor-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .child(
            el().w_full()
                .h_full()
                .fill(Color::srgb(0x000000).alpha(0.48))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_scrim(s, HostExplorerAction::CloseGroupEditor, tx);
                })
                .absolute(0.0, 0.0),
        )
        .child(
            col()
                .w_full()
                .h_full()
                .pt(80.0)
                .px(16.0)
                .items_center()
                .child(card),
        );

    overlays.push(container);
}
