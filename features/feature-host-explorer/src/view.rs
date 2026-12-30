//! Rune / `rune-kit` UI builders for `feature-host-explorer` matching Vard's OpenCode Minimal
//! design specification (`vard_design_final.html`).
//!
//! Uses real `rune_kit::Sidebar` (`virtual_rows`) and `PopupList` / `PopupItem`.
//! Strict 4-phase tick compliance: NO direct state mutation inside view closures — every
//! interaction routes through the caller's `HostExplorerAction` dispatcher or context callbacks.

use std::borrow::Cow;
use std::path::Path;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use app_kernel::{
    Environment, GroupId, HostAuthMode, HostId, HostProxyMode, HostSource, HostSummary,
    OpenHostTarget, PluginSafeAction, SshCertSummary,
};
use app_kit::{
    COMBOBOX_OPTION_SLOT_HEIGHT, EnvironmentTokens, QUICK_CONNECT_OPTION_PILL_HEIGHT,
    QUICK_CONNECT_OPTION_SLOT_HEIGHT, icons,
};
use rune::{
    Color, El, FileDialogOptions, Key, KeyEvent, PointerPress, ScrollSpec, TextStyle, Transition,
    Tx, TxHandler, col, el, icon, row, spacer, text,
};
use rune_kit::headless::ComboboxFilter;
use rune_kit::shell::Sidebar;
use rune_kit::{Combobox, ComboboxOption, PopupItem, PopupList, TextInput};

use crate::tree::build_group_paths;
use crate::{
    ExplorerTreeRow, FilterPill, HostEditorField, HostExplorerAction, HostExplorerState,
    QuickConnectEntry, TotpPreviewState, TreeSectionKind,
};

pub const HOST_SIDEBAR_ROOT_KEY: &str = "host-explorer-sidebar";
pub const HOST_SIDEBAR_QUICK_CONNECT_BTN_KEY: &str = "host-explorer-quick-connect-btn";
pub const HOST_SIDEBAR_NEW_HOST_BTN_KEY: &str = "host-explorer-new-host-btn";
pub const HOST_SIDEBAR_NEW_GROUP_BTN_KEY: &str = "host-explorer-new-group-btn";
pub const HOST_SIDEBAR_FILTER_INPUT_KEY: &str = "host-explorer-filter-input";
pub const HOST_SIDEBAR_VARD_CONF_BTN_KEY: &str = "host-explorer-vard-conf-btn";
pub const WORKSPACE_PRESETS_SECTION_KEY: &str = "vard-workspace-presets-section";
pub const WORKSPACE_PRESET_SAVE_BTN_KEY: &str = "vard-workspace-preset-save-btn";

pub fn workspace_preset_row_key(preset_id: app_kernel::WorkspacePresetId) -> String {
    format!("vard-workspace-preset-{}", preset_id.0)
}

pub fn workspace_preset_delete_btn_key(preset_id: app_kernel::WorkspacePresetId) -> String {
    format!("vard-workspace-preset-del-{}", preset_id.0)
}

pub fn quick_connect_preset_item_id(preset_id: app_kernel::WorkspacePresetId) -> String {
    format!("qc-preset-{}", preset_id.0)
}
pub const QUICK_CONNECT_OVERLAY_KEY: &str = "quick-connect-overlay";
pub const QUICK_CONNECT_PANEL_KEY: &str = "quick-connect-panel";
pub const QUICK_CONNECT_QUERY_KEY: &str = "quick-connect-query";
pub const QUICK_CONNECT_LIST_KEY: &str = "quick-connect-list";
pub const QUICK_CONNECT_PILL_PROD_KEY: &str = "quick-connect-pill-prod";
pub const QUICK_CONNECT_PILL_STAGING_KEY: &str = "quick-connect-pill-staging";
pub const QUICK_CONNECT_PILL_DEV_KEY: &str = "quick-connect-pill-dev";
pub const QUICK_CONNECT_PILL_JUMP_KEY: &str = "quick-connect-pill-jump";
pub const HOST_EDITOR_PANEL_KEY: &str = "host-editor-panel";
pub const HOST_EDITOR_AUTH_ROW_KEY: &str = "host-editor-auth-row";
pub const HOST_EDITOR_AUTH_INDICATOR_KEY: &str = "host-editor-auth-indicator";
pub const HOST_EDITOR_AUTH_PASSWORD_BTN_KEY: &str = "host-editor-auth-password";
pub const HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY: &str = "host-editor-auth-private-key";
pub const HOST_EDITOR_AUTH_PROMPT_BTN_KEY: &str = "host-editor-auth-prompt";
pub const HOST_EDITOR_AUTH_FIDO2_BTN_KEY: &str = "host-editor-auth-fido2";
pub const HOST_EDITOR_AUTH_AGENT_BTN_KEY: &str = "host-editor-auth-agent";
pub const HOST_EDITOR_FIDO2_APP_FIELD_KEY: &str = "host-editor-field-Fido2Application";
pub const HOST_EDITOR_FIDO2_PIN_TOGGLE_KEY: &str = "host-editor-fido2-pin-toggle";
pub const HOST_EDITOR_ENV_ROW_KEY: &str = "host-editor-env-row";
pub const HOST_EDITOR_ENV_INDICATOR_KEY: &str = "host-editor-env-indicator";
pub const HOST_EDITOR_GROUP_ROW_KEY: &str = "host-editor-group-row";
pub const HOST_EDITOR_GROUP_COMBOBOX_KEY: &str = "host-editor-group-combobox";
pub const HOST_EDITOR_IDENTITY_FIELD_KEY: &str = "host-editor-field-IdentityFile";
pub const HOST_EDITOR_KEY_PATH_DISPLAY_KEY: &str = "host-editor-key-path-display";
pub const HOST_EDITOR_KEY_PICKER_BTN_KEY: &str = "host-editor-key-picker-btn";
pub const HOST_EDITOR_KEY_CLEAR_BTN_KEY: &str = "host-editor-key-clear-btn";
pub const HOST_EDITOR_CERT_FIELD_KEY: &str = "host-editor-field-CertificateFile";
pub const HOST_EDITOR_CERT_PATH_DISPLAY_KEY: &str = "host-editor-cert-path-display";
pub const HOST_EDITOR_CERT_PICKER_BTN_KEY: &str = "host-editor-cert-picker-btn";
pub const HOST_EDITOR_CERT_CLEAR_BTN_KEY: &str = "host-editor-cert-clear-btn";
pub const HOST_EDITOR_CERT_BADGE_KEY: &str = "host-editor-cert-badge";
pub const HOST_EDITOR_EXPORT_TOGGLE_KEY: &str = "host-editor-export-toggle";
pub const HOST_EDITOR_ADVANCED_TOGGLE_KEY: &str = "host-editor-advanced-toggle";
pub const HOST_EDITOR_ADVANCED_BODY_KEY: &str = "host-editor-advanced-body";
pub const HOST_EDITOR_TOTP_FIELD_KEY: &str = "host-editor-field-TotpSecret";
pub const HOST_EDITOR_TOTP_CLEAR_BTN_KEY: &str = "host-editor-totp-clear-btn";
pub const HOST_EDITOR_TOTP_PREVIEW_KEY: &str = "host-editor-totp-preview";
pub const HOST_EDITOR_TOTP_ERROR_KEY: &str = "host-editor-totp-error";
pub const HOST_EDITOR_AUTO_TMUX_FIELD_KEY: &str = "host-editor-field-AutoTmuxSession";
pub const HOST_EDITOR_FORWARD_AGENT_TOGGLE_KEY: &str = "host-editor-forward-agent-toggle";
pub const HOST_EDITOR_STRICT_DANGER_TOGGLE_KEY: &str = "host-editor-strict-danger-toggle";
pub const HOST_EDITOR_AUTO_EXPECT_TOGGLE_KEY: &str = "host-editor-auto-expect-toggle";
pub const HOST_EDITOR_TMUX_CONTROL_TOGGLE_KEY: &str = "host-editor-tmux-control-toggle";
pub const HOST_EDITOR_PROXY_ROW_KEY: &str = "host-editor-proxy-row";
pub const HOST_EDITOR_PROXY_DIRECT_BTN_KEY: &str = "host-editor-proxy-direct";
pub const HOST_EDITOR_PROXY_HTTP_BTN_KEY: &str = "host-editor-proxy-http";
pub const HOST_EDITOR_PROXY_SOCKS5_BTN_KEY: &str = "host-editor-proxy-socks5";
pub const HOST_EDITOR_PROXY_PROXYCMD_BTN_KEY: &str = "host-editor-proxy-command";
pub const HOST_EDITOR_PROXY_HOST_FIELD_KEY: &str = "host-editor-field-ProxyHost";
pub const HOST_EDITOR_PROXY_PORT_FIELD_KEY: &str = "host-editor-field-ProxyPort";
pub const HOST_EDITOR_PROXY_USER_FIELD_KEY: &str = "host-editor-field-ProxyUsername";
pub const HOST_EDITOR_PROXY_PASS_FIELD_KEY: &str = "host-editor-field-ProxyPassword";
pub const HOST_EDITOR_PROXY_PASS_CLEAR_BTN_KEY: &str = "host-editor-proxy-pass-clear";
pub const HOST_EDITOR_PROXY_CMD_FIELD_KEY: &str = "host-editor-field-ProxyCommand";
pub const HOST_GROUP_EDITOR_PANEL_KEY: &str = "host-group-editor-panel";

pub fn host_group_delete_btn_key(group_id: GroupId) -> String {
    format!("host-group-delete-btn-{}", group_id.0)
}

pub const SIDEBAR_ROW_HEIGHT: f32 = 42.0;

/// Target metadata passed to Tier 4 when a user right-clicks a Host, Group, or empty sidebar area.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum HostTreeContextTarget {
    Host(HostSummary),
    Group {
        group_id: GroupId,
        name: String,
        host_count: usize,
        collapsed: bool,
    },
    ProviderSection {
        provider_id: String,
        provider_name: String,
        host_count: usize,
        collapsed: bool,
    },
    EmptyArea,
}

/// Callback invoked when the user right-clicks a Host, Group, or empty area in the sidebar.
pub type HostTreeContextHandler<S> = Rc<dyn Fn(&mut S, HostTreeContextTarget, [f32; 2], &mut Tx)>;

/// Optional Tier-4 callbacks for sidebar secondary interactions (right-click menus & `vard.conf`
/// diagnostics drawer trigger).
pub struct HostSidebarCallbacks<S: 'static> {
    pub on_context_menu: Option<HostTreeContextHandler<S>>,
    pub on_open_vard_conf_diag: Option<TxHandler>,
    pub on_save_workspace_preset: Option<TxHandler>,
}

impl<S: 'static> Default for HostSidebarCallbacks<S> {
    fn default() -> Self {
        Self {
            on_context_menu: None,
            on_open_vard_conf_diag: None,
            on_save_workspace_preset: None,
        }
    }
}

pub fn host_tree_row_key(row_item: &ExplorerTreeRow) -> String {
    match row_item {
        ExplorerTreeRow::Group { group_id, .. } => format!("host-tree-group-{}", group_id.0),
        ExplorerTreeRow::Section { kind, .. } => match kind {
            TreeSectionKind::SshConfigReadOnly => "host-tree-section-ssh-ro".to_owned(),
            TreeSectionKind::PluginProvider { provider_id, .. } => {
                format!("host-tree-section-provider-{provider_id}")
            }
        },
        ExplorerTreeRow::Host { host, .. } => format!("host-tree-host-{}", host.host_id.0),
    }
}

pub fn quick_connect_item_id(host_id: HostId) -> String {
    format!("qc-host-{}", host_id.0)
}

/// Stable `PopupList` item identifier for a trusted external plugin's `Cmd/Ctrl+K` command.
pub fn quick_connect_command_item_id(plugin_id: &str, command_id: &str) -> String {
    format!("qc-cmd:{plugin_id}:{command_id}")
}

fn source_badge_style(
    source: &HostSource,
    tokens: &EnvironmentTokens,
) -> (Cow<'static, str>, Color, Color) {
    match source {
        HostSource::Vault => (Cow::Borrowed("VAULT"), tokens.chrome_bg, tokens.fg_muted),
        HostSource::SshConfigReadOnly => {
            (Cow::Borrowed("SSH·RO"), tokens.chrome_bg, tokens.fg_muted)
        }
        HostSource::VaultOverridingSshConfig => (
            Cow::Borrowed("OVERRIDE"),
            tokens.chrome_bg,
            tokens.fg_secondary,
        ),
        HostSource::PluginProvider {
            provider_name,
            group_name,
            ..
        } => {
            let badge = match group_name
                .as_deref()
                .map(str::trim)
                .filter(|g| !g.is_empty() && !g.eq_ignore_ascii_case(provider_name))
            {
                Some(group) => format!("{provider_name}·{group}·只读"),
                None => format!("{provider_name}·只读"),
            };
            (Cow::Owned(badge), tokens.chrome_bg, tokens.fg_secondary)
        }
    }
}

fn mini_pill(key: impl Into<String>, label: &str, bg: Color, fg: Color) -> El {
    el().key(key.into())
        .px(5.0)
        .py(1.5)
        .radius(3.0)
        .fill(bg)
        .child(
            text(label)
                .font(TextStyle::new(9.5, 600.0).mono())
                .color(fg),
        )
}

fn kbd_chip(label: &str, tokens: &EnvironmentTokens) -> El {
    el().px(5.0)
        .py(2.0)
        .radius(4.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_strong)
        .child(
            text(label)
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(tokens.fg_secondary),
        )
}

fn format_endpoint_short(host: &HostSummary) -> String {
    if !host.jump_chain.is_empty() {
        return format!("via {}", host.jump_chain.join("→"));
    }
    if host.port == 22 {
        host.hostname.clone()
    } else {
        format!("{}:{}", host.hostname, host.port)
    }
}

fn format_endpoint_full(host: &HostSummary) -> String {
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
        format!("{base} · via {}", host.jump_chain.join("→"))
    }
}

fn ghost_icon_btn(
    key: &'static str,
    label: &'static str,
    ic: &'static rune::Icon,
    tokens: &EnvironmentTokens,
) -> El {
    el().key(key)
        .role("button")
        .label(label)
        .size(24.0, 24.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .hover_fill(tokens.hover_bg)
        .child(icon(ic, 13.5).color(tokens.fg_secondary))
}

/// Builds the flush 232px left **Host** Explorer sidebar using real `rune_kit::Sidebar::virtual_rows`.
pub fn build_host_sidebar<S: 'static>(
    explorer: &HostExplorerState,
    tokens: &EnvironmentTokens,
    read_state: impl Fn(&S) -> &HostExplorerState + 'static,
    read_mut: impl Fn(&mut S) -> &mut HostExplorerState + 'static,
    dispatch: impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static,
) -> El {
    build_host_sidebar_with_callbacks(
        explorer,
        tokens,
        read_state,
        read_mut,
        dispatch,
        HostSidebarCallbacks::default(),
    )
}

/// Builds the flush 232px left **Host** Explorer sidebar with right-click context menus and footer
/// `vard.conf` diagnostics wiring.
pub fn build_host_sidebar_with_callbacks<S: 'static>(
    explorer: &HostExplorerState,
    tokens: &EnvironmentTokens,
    read_state: impl Fn(&S) -> &HostExplorerState + 'static,
    read_mut: impl Fn(&mut S) -> &mut HostExplorerState + 'static,
    dispatch: impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static,
    callbacks: HostSidebarCallbacks<S>,
) -> El {
    let read_state = Rc::new(read_state);
    let read_mut = Rc::new(read_mut);
    let dispatch = Rc::new(dispatch);
    let kit = tokens.kit.clone();

    let dispatch_qc = Rc::clone(&dispatch);
    let search_btn = ghost_icon_btn(
        HOST_SIDEBAR_QUICK_CONNECT_BTN_KEY,
        "快速连接 (Ctrl+K)",
        &icons::SEARCH,
        tokens,
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        dispatch_qc(s, HostExplorerAction::OpenQuickConnect, tx);
    });

    let dispatch_new_group = Rc::clone(&dispatch);
    let new_group_btn = ghost_icon_btn(
        HOST_SIDEBAR_NEW_GROUP_BTN_KEY,
        "新建分组",
        &icons::FOLDER_PLUS,
        tokens,
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        dispatch_new_group(
            s,
            HostExplorerAction::OpenNewGroupEditor { parent_id: None },
            tx,
        );
    });

    let dispatch_new = Rc::clone(&dispatch);
    let new_host_btn = ghost_icon_btn(
        HOST_SIDEBAR_NEW_HOST_BTN_KEY,
        "新建主机",
        &icons::PLUS,
        tokens,
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        dispatch_new(
            s,
            HostExplorerAction::OpenNewHostEditor { group_id: None },
            tx,
        );
    });

    let title_bar = col()
        .w_full()
        .child(
            row()
                .key("host-explorer-title-bar")
                .w_full()
                .h(36.0)
                .px(10.0)
                .items_center()
                .gap(2.0)
                .child(
                    text("主机")
                        .font(TextStyle::new(11.5, 600.0))
                        .color(tokens.fg_muted)
                        .grow(1.0),
                )
                .child(search_btn)
                .child(new_group_btn)
                .child(new_host_btn),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline));

    let rm_filter = Rc::clone(&read_mut);
    let rm_filter_esc = Rc::clone(&read_mut);
    let d_filter_change = Rc::clone(&dispatch);
    let d_filter_esc = Rc::clone(&dispatch);
    let mut filter_ti = TextInput::new(explorer.sidebar_filter_edit())
        .label("筛选主机 / IP / 标签")
        .placeholder("筛选主机 / IP / 标签...")
        .plain()
        .width(None)
        .height(24.0)
        .text_style(TextStyle::new(11.0, 400.0).lh(16.0))
        .on_edit(move |s: &mut S| rm_filter(s).sidebar_filter_edit_mut())
        .on_change(move |s: &mut S, tx: &mut Tx| {
            d_filter_change(s, HostExplorerAction::SyncSidebarFilter, tx);
        })
        .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| {
            if ev.key == Key::Escape {
                let ex = rm_filter_esc(s);
                if !ex.sidebar_filter_edit().text.is_empty() {
                    ex.sidebar_filter_edit_mut().replace_text("");
                    d_filter_esc(s, HostExplorerAction::SyncSidebarFilter, tx);
                    return true;
                }
            }
            false
        });
    if !explorer.sidebar_filter_query().is_empty() {
        filter_ti = filter_ti.clear_button();
    }
    let filter_input = el()
        .key(HOST_SIDEBAR_FILTER_INPUT_KEY)
        .w_full()
        .h(26.0)
        .px(6.0)
        .radius(5.0)
        .items_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(filter_ti.build(&kit));

    let filter_bar = col()
        .w_full()
        .child(el().w_full().px(8.0).py(6.0).child(filter_input))
        .child(el().w_full().h(1.0).fill(tokens.border_hairline));

    let row_count = explorer.tree_rows().len();
    let read_for_key = Rc::clone(&read_state);
    let read_for_build = Rc::clone(&read_state);
    let dispatch_for_row = Rc::clone(&dispatch);
    let ctx_for_row = callbacks.on_context_menu.clone();
    let tokens_for_row = tokens.clone();

    let mut sidebar = Sidebar::new()
        .label("Host Explorer")
        .inset(0.0)
        .header_gap(0.0)
        .header_padding(0.0, 0.0)
        .header(title_bar)
        .header(filter_bar)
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
                build_tree_row_el(item, &tokens_for_row, &dispatch_for_row, &ctx_for_row)
            },
        );

    if let Some(feedback) = explorer.last_feedback() {
        sidebar = sidebar.footer(
            el().w_full().px(10.0).py(4.0).child(
                text(feedback.to_owned())
                    .key("host-explorer-feedback")
                    .font(TextStyle::new(10.0, 500.0).mono())
                    .color(tokens.fg_secondary)
                    .truncate(),
            ),
        );
    }

    // ---- Workspace Layout Presets Section ----
    let presets = explorer.workspace_presets();
    if callbacks.on_save_workspace_preset.is_some() || !presets.is_empty() {
        let mut save_btn = el()
            .key(WORKSPACE_PRESET_SAVE_BTN_KEY)
            .role("button")
            .label("保存当前布局为预设")
            .px(6.0)
            .py(2.0)
            .radius(4.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_hairline)
            .hover_fill(tokens.hover_bg)
            .child(
                text("保存布局")
                    .font(TextStyle::new(10.0, 500.0))
                    .color(tokens.fg_secondary)
                    .single_line(),
            );
        if let Some(h) = callbacks.on_save_workspace_preset {
            save_btn = save_btn.on_press(h);
        }

        let mut presets_col = col()
            .key(WORKSPACE_PRESETS_SECTION_KEY)
            .w_full()
            .px(10.0)
            .py(6.0)
            .gap(4.0)
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(6.0)
                    .child(
                        text("工作区预设")
                            .font(TextStyle::new(10.5, 600.0))
                            .color(tokens.fg_muted)
                            .grow(1.0)
                            .truncate(),
                    )
                    .child(save_btn),
            );

        for preset in presets.iter().take(6) {
            let pid = preset.id;
            let dispatch_launch = Rc::clone(&dispatch);
            let dispatch_delete = Rc::clone(&dispatch);
            let meta = if preset.tunnel_ids.is_empty() {
                format!("{} 窗格", preset.pane_count)
            } else {
                format!(
                    "{} 窗格 · {} 隧道",
                    preset.pane_count,
                    preset.tunnel_ids.len()
                )
            };
            presets_col = presets_col.child(
                row()
                    .w_full()
                    .h(24.0)
                    .px(6.0)
                    .gap(4.0)
                    .items_center()
                    .radius(4.0)
                    .hover_fill(tokens.hover_bg)
                    .child(
                        row()
                            .key(workspace_preset_row_key(pid))
                            .role("button")
                            .label(format!("启动预设 {}", preset.name))
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .h_full()
                            .gap(6.0)
                            .items_center()
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch_launch(
                                    s,
                                    HostExplorerAction::LaunchWorkspacePreset(pid),
                                    tx,
                                );
                            })
                            .child(
                                text(preset.name.clone())
                                    .font(TextStyle::new(11.0, 500.0))
                                    .color(tokens.terminal_fg)
                                    .truncate()
                                    .w(0.0)
                                    .grow(1.0)
                                    .min_w(0.0),
                            )
                            .child(
                                text(meta)
                                    .font(TextStyle::new(9.5, 400.0).mono())
                                    .color(tokens.fg_muted)
                                    .single_line(),
                            ),
                    )
                    .child(
                        el().key(workspace_preset_delete_btn_key(pid))
                            .role("button")
                            .label(format!("删除预设 {}", preset.name))
                            .size(18.0, 18.0)
                            .radius(3.0)
                            .items_center()
                            .justify_center()
                            .hover_fill(tokens.active_bg)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch_delete(
                                    s,
                                    HostExplorerAction::DeleteWorkspacePreset(pid),
                                    tx,
                                );
                            })
                            .child(icon(&icons::CLOSE, 9.0).color(tokens.fg_muted)),
                    ),
            );
        }

        sidebar = sidebar.footer(
            col()
                .w_full()
                .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                .child(presets_col),
        );
    }

    let host_total = explorer.host_count();
    let mut vard_conf_btn = el()
        .key(HOST_SIDEBAR_VARD_CONF_BTN_KEY)
        .role("button")
        .label("SSH Config & vard.conf Diagnostics")
        .px(4.0)
        .py(2.0)
        .radius(3.0)
        .hover_fill(tokens.hover_bg)
        .child(
            text("vard.conf")
                .font(TextStyle::new(10.0, 400.0).mono())
                .color(tokens.fg_muted),
        );
    if let Some(h) = callbacks.on_open_vard_conf_diag {
        vard_conf_btn = vard_conf_btn.on_press(h);
    }

    let footer_bar = col()
        .w_full()
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .h(32.0)
                .px(12.0)
                .gap(6.0)
                .items_center()
                .child(el().size(6.0, 6.0).radius(3.0).fill(tokens.ok_fg))
                .child(
                    text(format!("Vault · {host_total} 台主机"))
                        .key("host-explorer-footer-summary")
                        .font(TextStyle::new(11.0, 400.0))
                        .color(tokens.fg_muted)
                        .truncate()
                        .grow(1.0)
                        .shrink(),
                )
                .child(vard_conf_btn),
        );

    sidebar = sidebar.footer(footer_bar);

    let mut root_el = el()
        .key(HOST_SIDEBAR_ROOT_KEY)
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(tokens.chrome_bg)
        .clip_soft(0.0)
        .child(sidebar.build(&kit));
    if let Some(ctx_cb) = callbacks.on_context_menu {
        root_el = root_el.on_secondary_press(move |s: &mut S, p: PointerPress, tx: &mut Tx| {
            ctx_cb(s, HostTreeContextTarget::EmptyArea, [p.x, p.y], tx);
        });
    }
    root_el
}

fn build_tree_row_el<S: 'static>(
    item: &ExplorerTreeRow,
    tokens: &EnvironmentTokens,
    dispatch: &Rc<impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static>,
    on_context_menu: &Option<HostTreeContextHandler<S>>,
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
            let ctx_cb = on_context_menu.clone();
            let name_owned = name.clone();
            let is_collapsed = *collapsed;
            let count = *host_count;
            let (folder_icon, icon_state_key) = if is_collapsed {
                (
                    &icons::FOLDER,
                    format!("host-tree-group-icon-{}-closed", gid.0),
                )
            } else {
                (
                    &icons::FOLDER_OPEN,
                    format!("host-tree-group-icon-{}-open", gid.0),
                )
            };
            let indent = f32::from(*depth) * 10.0;

            let mut row_el = row()
                .key(key)
                .role("button")
                .label(format!("Group {name}"))
                .w_full()
                .h(SIDEBAR_ROW_HEIGHT)
                .pl(10.0 + indent)
                .pr(10.0)
                .pt(8.0)
                .gap(6.0)
                .items_center()
                .radius(5.0)
                .hover_fill(tokens.hover_bg)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch_toggle(s, HostExplorerAction::ToggleGroup(gid), tx);
                })
                .child(
                    el().key(icon_state_key)
                        .size(14.0, 14.0)
                        .items_center()
                        .justify_center()
                        .child(icon(folder_icon, 13.5).color(tokens.fg_muted)),
                )
                .child(
                    text(name.clone())
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.fg_muted)
                        .truncate()
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    text(host_count.to_string())
                        .font(TextStyle::new(10.0, 400.0).mono())
                        .color(tokens.fg_muted),
                );
            if let Some(cb) = ctx_cb {
                row_el =
                    row_el.on_secondary_press(move |s: &mut S, p: PointerPress, tx: &mut Tx| {
                        cb(
                            s,
                            HostTreeContextTarget::Group {
                                group_id: gid,
                                name: name_owned.clone(),
                                host_count: count,
                                collapsed: is_collapsed,
                            },
                            [p.x, p.y],
                            tx,
                        );
                    });
            }

            row_el = el().w_full().h(SIDEBAR_ROW_HEIGHT).px(4.0).child(row_el);
            row_el
        }
        ExplorerTreeRow::Section {
            kind,
            title,
            collapsed,
            host_count,
        } => {
            let section_kind = kind.clone();
            let dispatch_toggle = Rc::clone(dispatch);
            let glyph = if *collapsed { "▸" } else { "▾" };
            let mut row_el = row()
                .key(key)
                .role("button")
                .label(title.clone())
                .w_full()
                .h(SIDEBAR_ROW_HEIGHT)
                .px(10.0)
                .pt(8.0)
                .gap(5.0)
                .items_center()
                .radius(5.0)
                .hover_fill(tokens.hover_bg)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch_toggle(
                        s,
                        HostExplorerAction::ToggleSection(section_kind.clone()),
                        tx,
                    );
                })
                .child(
                    text(glyph)
                        .font(TextStyle::new(9.5, 500.0))
                        .color(tokens.fg_muted)
                        .w(10.0),
                )
                .child(
                    text(title.clone())
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.fg_muted)
                        .truncate()
                        .grow(1.0)
                        .shrink(),
                );
            if let TreeSectionKind::PluginProvider {
                provider_id,
                provider_name,
            } = kind
            {
                let dispatch_refresh = Rc::clone(dispatch);
                let refresh_btn = el()
                    .key(format!("host-tree-provider-refresh-{provider_id}"))
                    .role("button")
                    .label("刷新主机清单")
                    .size(20.0, 20.0)
                    .radius(4.0)
                    .items_center()
                    .justify_center()
                    .hover_fill(tokens.active_bg)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch_refresh(s, HostExplorerAction::RefreshHostProviders, tx);
                    })
                    .child(icon(&icons::REFRESH, 11.5).color(tokens.fg_muted));
                row_el = row_el.child(refresh_btn);
                if let Some(cb) = on_context_menu.clone() {
                    let pid = provider_id.clone();
                    let pname = provider_name.clone();
                    let count = *host_count;
                    let is_collapsed = *collapsed;
                    row_el = row_el.on_secondary_press(
                        move |s: &mut S, p: PointerPress, tx: &mut Tx| {
                            cb(
                                s,
                                HostTreeContextTarget::ProviderSection {
                                    provider_id: pid.clone(),
                                    provider_name: pname.clone(),
                                    host_count: count,
                                    collapsed: is_collapsed,
                                },
                                [p.x, p.y],
                                tx,
                            );
                        },
                    );
                }
            }
            row_el = row_el.child(
                text(host_count.to_string())
                    .font(TextStyle::new(10.0, 400.0).mono())
                    .color(tokens.fg_muted),
            );
            el().w_full().h(SIDEBAR_ROW_HEIGHT).px(4.0).child(row_el)
        }
        ExplorerTreeRow::Host {
            host,
            depth,
            selected,
        } => {
            let host_id = host.host_id;
            let host_clone = host.clone();
            let dispatch_select = Rc::clone(dispatch);
            let dispatch_open = Rc::clone(dispatch);
            let ctx_cb = on_context_menu.clone();
            let badge = EnvironmentTokens::badge_for(host.environment, tokens.dark);
            let indent = f32::from(*depth) * 8.0;

            let mut title_line = row().gap(5.0).items_center().min_w(0.0).child(
                text(host.alias.clone())
                    .font(TextStyle::new(12.0, if *selected { 500.0 } else { 400.0 }).mono())
                    .color(if *selected {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_secondary
                    })
                    .truncate()
                    .shrink(),
            );
            if host.source == HostSource::VaultOverridingSshConfig {
                title_line = title_line.child(
                    el().px(4.0)
                        .py(1.0)
                        .radius(3.0)
                        .fill(tokens.surface_bg)
                        .child(
                            text("OVR")
                                .font(TextStyle::new(9.0, 600.0).mono())
                                .color(tokens.fg_muted),
                        ),
                );
            }

            let subtitle = text(format_endpoint_short(host))
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(tokens.fg_muted)
                .truncate()
                .shrink();

            let mut row_btn = row()
                .key(key)
                .role("button")
                .label(format!("Host {}", host.label))
                .w_full()
                .h(SIDEBAR_ROW_HEIGHT - 2.0)
                .pl(10.0 + indent)
                .pr(8.0)
                .gap(8.0)
                .items_center()
                .radius(6.0)
                .fill(if *selected {
                    tokens.active_bg
                } else {
                    Color::TRANSPARENT
                })
                .hover_fill(if *selected {
                    tokens.active_bg
                } else {
                    tokens.hover_bg
                })
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch_select(s, HostExplorerAction::SelectHost(host_id), tx);
                })
                .on_double_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch_open(
                        s,
                        HostExplorerAction::ActivateHost {
                            host_id,
                            target: OpenHostTarget::NewTab,
                        },
                        tx,
                    );
                })
                .child(el().size(6.0, 6.0).radius(3.0).fill(badge.dot))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(title_line)
                        .child(subtitle),
                );
            if let Some(cb) = ctx_cb {
                row_btn =
                    row_btn.on_secondary_press(move |s: &mut S, p: PointerPress, tx: &mut Tx| {
                        cb(
                            s,
                            HostTreeContextTarget::Host(host_clone.clone()),
                            [p.x, p.y],
                            tx,
                        );
                    });
            }

            el().w_full()
                .h(SIDEBAR_ROW_HEIGHT)
                .px(6.0)
                .py(1.0)
                .child(row_btn)
        }
    }
}

/// Mounts the centered `Cmd/Ctrl+K` Quick Connect modal overlay backed by `rune_kit::PopupList`.
pub fn build_quick_connect_overlay<S: 'static>(
    explorer: &HostExplorerState,
    tokens: &EnvironmentTokens,
    read_mut: impl Fn(&mut S) -> &mut HostExplorerState + 'static,
    dispatch: impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static,
    overlays: &mut Vec<El>,
) {
    if !explorer.is_quick_connect_open() {
        return;
    }

    let read_mut = Rc::new(read_mut);
    let dispatch = Rc::new(dispatch);

    let all_active = explorer.active_pills().is_empty();
    let all_pill = {
        let d = Rc::clone(&dispatch);
        let active_pills = explorer.active_pills().to_vec();
        el().key("quick-connect-pill-all")
            .role("button")
            .label("Show All Hosts")
            .px(8.0)
            .py(3.0)
            .radius(5.0)
            .fill(if all_active {
                tokens.active_bg
            } else {
                Color::TRANSPARENT
            })
            .border(
                1.0,
                if all_active {
                    tokens.border_strong
                } else {
                    Color::TRANSPARENT
                },
            )
            .hover_fill(tokens.hover_bg)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                for pill in &active_pills {
                    d(s, HostExplorerAction::ToggleFilterPill(*pill), tx);
                }
            })
            .child(
                text("全部")
                    .font(TextStyle::new(11.0, 500.0))
                    .color(if all_active {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_muted
                    }),
            )
    };

    let pill_chip = |key: &'static str, pill: FilterPill, label: &'static str| {
        let active = explorer.active_pills().contains(&pill);
        let d = Rc::clone(&dispatch);
        el().key(key)
            .role("button")
            .label(format!("Toggle filter {label}"))
            .px(8.0)
            .py(3.0)
            .radius(5.0)
            .fill(if active {
                tokens.active_bg
            } else {
                Color::TRANSPARENT
            })
            .border(
                1.0,
                if active {
                    tokens.border_strong
                } else {
                    Color::TRANSPARENT
                },
            )
            .hover_fill(tokens.hover_bg)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                d(s, HostExplorerAction::ToggleFilterPill(pill), tx);
            })
            .child(
                text(label)
                    .font(TextStyle::new(11.0, 500.0).mono())
                    .color(if active {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_muted
                    }),
            )
    };

    let pills_row = row()
        .key("quick-connect-pills")
        .w_full()
        .px(14.0)
        .py(8.0)
        .gap(6.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .child(all_pill)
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

    let rm_qc = Rc::clone(&read_mut);
    let rm_qc_key = Rc::clone(&read_mut);
    let d_qc_change = Rc::clone(&dispatch);
    let d_qc_key = Rc::clone(&dispatch);
    let qc_input = TextInput::new(explorer.quick_connect_edit())
        .label("快速连接搜索")
        .placeholder("搜索主机、输入 #prod / @jump 过滤，或直接输入别名...")
        .plain()
        .width(None)
        .height(34.0)
        .text_style(TextStyle::new(13.0, 400.0).lh(20.0))
        .on_edit(move |s: &mut S| rm_qc(s).quick_connect_edit_mut())
        .on_change(move |s: &mut S, tx: &mut Tx| {
            d_qc_change(s, HostExplorerAction::SyncQuickConnectQuery, tx);
        })
        .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| match &ev.key {
            Key::Escape => {
                d_qc_key(s, HostExplorerAction::CloseQuickConnect, tx);
                true
            }
            Key::Down => {
                let ex = rm_qc_key(s);
                let len = ex.quick_connect_entries().len();
                if len > 0 {
                    let next = (ex.quick_connect_active_index() + 1) % len;
                    d_qc_key(s, HostExplorerAction::SetQuickConnectActive(next), tx);
                }
                true
            }
            Key::Up => {
                let ex = rm_qc_key(s);
                let len = ex.quick_connect_entries().len();
                if len > 0 {
                    let next = (ex.quick_connect_active_index() + len - 1) % len;
                    d_qc_key(s, HostExplorerAction::SetQuickConnectActive(next), tx);
                }
                true
            }
            Key::Enter => {
                let chosen = {
                    let ex = rm_qc_key(s);
                    ex.quick_connect_entries()
                        .get(ex.quick_connect_active_index())
                        .cloned()
                };
                match chosen {
                    Some(QuickConnectEntry::Host(m)) => {
                        let target = if ev.mods.shift {
                            OpenHostTarget::CurrentTabSplit
                        } else {
                            OpenHostTarget::NewTab
                        };
                        d_qc_key(
                            s,
                            HostExplorerAction::ChooseQuickConnectHost {
                                host_id: m.host.host_id,
                                target,
                            },
                            tx,
                        );
                    }
                    Some(QuickConnectEntry::PluginCommand(c)) => {
                        d_qc_key(
                            s,
                            HostExplorerAction::ChooseQuickConnectPluginCommand {
                                plugin_id: c.command.plugin_id,
                                command_id: c.command.command_id,
                            },
                            tx,
                        );
                    }
                    Some(QuickConnectEntry::WorkspacePreset(p)) => {
                        d_qc_key(
                            s,
                            HostExplorerAction::LaunchWorkspacePreset(p.preset.id),
                            tx,
                        );
                    }
                    None => {}
                }
                true
            }
            _ => false,
        })
        .build(&tokens.kit);

    let search_header = col()
        .key("quick-connect-header")
        .w_full()
        .child(
            row()
                .key(QUICK_CONNECT_QUERY_KEY)
                .w_full()
                .h(44.0)
                .px(14.0)
                .gap(10.0)
                .items_center()
                .fill(tokens.elevated_bg)
                .child(icon(&icons::SEARCH, 15.0).color(tokens.fg_muted))
                .child(el().w(0.0).grow(1.0).min_w(0.0).child(qc_input))
                .child(kbd_chip("Esc", tokens)),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(pills_row)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline));

    let active_idx = explorer.quick_connect_active_index();
    let items: Vec<PopupItem> = explorer
        .quick_connect_entries()
        .iter()
        .enumerate()
        .map(|(idx, entry)| match entry {
            QuickConnectEntry::Host(m) => {
                let badge = EnvironmentTokens::badge_for(m.host.environment, tokens.dark);
                let (src_label, src_bg, src_fg) = source_badge_style(&m.host.source, tokens);
                let mut trailing = row()
                    .gap(5.0)
                    .items_center()
                    .child(mini_pill(
                        format!("qc-env-{}", m.host.host_id.0),
                        badge.label,
                        badge.bg,
                        badge.fg,
                    ))
                    .child(mini_pill(
                        format!("qc-src-{}", m.host.host_id.0),
                        &src_label,
                        src_bg,
                        src_fg,
                    ));
                if !m.host.jump_chain.is_empty() {
                    trailing = trailing.child(mini_pill(
                        format!("qc-jump-{}", m.host.host_id.0),
                        "@jump",
                        tokens.chrome_bg,
                        tokens.fg_secondary,
                    ));
                }
                trailing = trailing.child(
                    text("连接")
                        .font(TextStyle::new(10.5, 400.0))
                        .color(tokens.fg_muted),
                );
                let desc = match &m.group_path {
                    Some(gp) => format!("{} · {gp}", format_endpoint_full(&m.host)),
                    None => format_endpoint_full(&m.host),
                };
                let item_id = quick_connect_item_id(m.host.host_id);
                let is_active = idx == active_idx;
                let inner_pill = row()
                    .key(EnvironmentTokens::popup_option_pill_key(
                        QUICK_CONNECT_LIST_KEY,
                        &item_id,
                    ))
                    .w_full()
                    .min_w(0.0)
                    .h(QUICK_CONNECT_OPTION_PILL_HEIGHT)
                    .px(8.0)
                    .gap(8.0)
                    .items_center()
                    .radius(tokens.kit.radius.sm)
                    .fill(if is_active {
                        tokens.hover_bg
                    } else {
                        Color::TRANSPARENT
                    })
                    .hover_fill(tokens.hover_bg)
                    .child(
                        text(m.host.alias.clone())
                            .font(TextStyle::new(12.5, 500.0))
                            .color(tokens.terminal_fg)
                            .shrink()
                            .truncate(),
                    )
                    .child(
                        text(desc)
                            .font(TextStyle::new(11.5, 400.0))
                            .color(tokens.fg_muted)
                            .grow(1.0)
                            .shrink()
                            .truncate(),
                    )
                    .child(trailing);
                PopupItem::new(item_id, &m.host.alias).label_with(inner_pill)
            }
            QuickConnectEntry::PluginCommand(c) => {
                let item_id =
                    quick_connect_command_item_id(&c.command.plugin_id, &c.command.command_id);
                let is_active = idx == active_idx;
                let action_hint = match &c.command.action {
                    PluginSafeAction::InsertSnippetDraft { .. } => "填入草稿",
                    PluginSafeAction::CopyText { .. } => "复制",
                    PluginSafeAction::OpenUrl { .. } => "打开链接",
                };
                let trailing = row()
                    .gap(5.0)
                    .items_center()
                    .child(mini_pill(
                        format!(
                            "qc-cmd-badge-{}-{}",
                            c.command.plugin_id, c.command.command_id
                        ),
                        "插件命令",
                        tokens.active_bg,
                        tokens.fg_secondary,
                    ))
                    .child(
                        text(action_hint)
                            .font(TextStyle::new(10.5, 400.0))
                            .color(tokens.fg_muted),
                    );
                let subtitle = if c.command.subtitle.is_empty() {
                    c.command.plugin_id.clone()
                } else {
                    c.command.subtitle.clone()
                };
                let inner_pill = row()
                    .key(EnvironmentTokens::popup_option_pill_key(
                        QUICK_CONNECT_LIST_KEY,
                        &item_id,
                    ))
                    .w_full()
                    .min_w(0.0)
                    .h(QUICK_CONNECT_OPTION_PILL_HEIGHT)
                    .px(8.0)
                    .gap(8.0)
                    .items_center()
                    .radius(tokens.kit.radius.sm)
                    .fill(if is_active {
                        tokens.hover_bg
                    } else {
                        Color::TRANSPARENT
                    })
                    .hover_fill(tokens.hover_bg)
                    .child(
                        text(c.command.title.clone())
                            .font(TextStyle::new(12.5, 500.0))
                            .color(tokens.terminal_fg)
                            .shrink()
                            .truncate(),
                    )
                    .child(
                        text(subtitle)
                            .font(TextStyle::new(11.5, 400.0))
                            .color(tokens.fg_muted)
                            .grow(1.0)
                            .shrink()
                            .truncate(),
                    )
                    .child(trailing);
                PopupItem::new(item_id, &c.command.title).label_with(inner_pill)
            }
            QuickConnectEntry::WorkspacePreset(p) => {
                let item_id = quick_connect_preset_item_id(p.preset.id);
                let is_active = idx == active_idx;
                let desc = if p.preset.tunnel_ids.is_empty() {
                    format!("{} 个窗格", p.preset.pane_count)
                } else {
                    format!(
                        "{} 个窗格 · {} 条隧道",
                        p.preset.pane_count,
                        p.preset.tunnel_ids.len()
                    )
                };
                let trailing = row()
                    .gap(5.0)
                    .items_center()
                    .child(mini_pill(
                        format!("qc-preset-badge-{}", p.preset.id.0),
                        "工作区预设",
                        tokens.active_bg,
                        tokens.fg_secondary,
                    ))
                    .child(
                        text("启动")
                            .font(TextStyle::new(10.5, 400.0))
                            .color(tokens.fg_muted),
                    );
                let inner_pill = row()
                    .key(EnvironmentTokens::popup_option_pill_key(
                        QUICK_CONNECT_LIST_KEY,
                        &item_id,
                    ))
                    .w_full()
                    .min_w(0.0)
                    .h(QUICK_CONNECT_OPTION_PILL_HEIGHT)
                    .px(8.0)
                    .gap(8.0)
                    .items_center()
                    .radius(tokens.kit.radius.sm)
                    .fill(if is_active {
                        tokens.hover_bg
                    } else {
                        Color::TRANSPARENT
                    })
                    .hover_fill(tokens.hover_bg)
                    .child(
                        text(p.preset.name.clone())
                            .font(TextStyle::new(12.5, 500.0))
                            .color(tokens.terminal_fg)
                            .shrink()
                            .truncate(),
                    )
                    .child(
                        text(desc)
                            .font(TextStyle::new(11.5, 400.0))
                            .color(tokens.fg_muted)
                            .grow(1.0)
                            .shrink()
                            .truncate(),
                    )
                    .child(trailing);
                PopupItem::new(item_id, &p.preset.name).label_with(inner_pill)
            }
        })
        .collect();

    let active_opt = (!items.is_empty()).then_some(active_idx);
    let d_choose = Rc::clone(&dispatch);

    let footer = col()
        .w_full()
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .key("quick-connect-footer")
                .w_full()
                .px(14.0)
                .py(8.0)
                .gap(12.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(
                    row()
                        .gap(4.0)
                        .items_center()
                        .child(kbd_chip("↑↓", tokens))
                        .child(
                            text("上下选择")
                                .font(TextStyle::new(11.0, 400.0))
                                .color(tokens.fg_muted),
                        ),
                )
                .child(
                    row()
                        .gap(4.0)
                        .items_center()
                        .child(kbd_chip("↵", tokens))
                        .child(
                            text("新标签打开")
                                .font(TextStyle::new(11.0, 400.0))
                                .color(tokens.fg_muted),
                        ),
                )
                .child(
                    row()
                        .gap(4.0)
                        .items_center()
                        .child(kbd_chip("⇧↵", tokens))
                        .child(
                            text("分屏打开")
                                .font(TextStyle::new(11.0, 400.0))
                                .color(tokens.fg_muted),
                        ),
                ),
        );

    let qc_list_kit = tokens.spaced_popup_kit(QUICK_CONNECT_OPTION_SLOT_HEIGHT);
    let list_el = PopupList::<S>::new(QUICK_CONNECT_LIST_KEY, "")
        .label("快速连接主机")
        .max_height(310.0)
        .padding(4.0)
        .header(search_header)
        .footer(footer)
        .items(items)
        .active(active_opt)
        .empty_message("未匹配到任何主机或命令")
        .on_choose(move |s: &mut S, item_id: &str, tx: &mut Tx| {
            d_choose(
                s,
                HostExplorerAction::ChooseQuickConnectItemId(item_id.to_owned()),
                tx,
            );
        })
        .build_list(&qc_list_kit);

    let d_close = Rc::clone(&dispatch);
    let overlay_motion = tokens.kit.motion.overlay;

    let panel = col()
        .key(QUICK_CONNECT_PANEL_KEY)
        .w_full()
        .max_w(560.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .transition(Transition::scale(0.96))
        .motion(overlay_motion)
        .modal_tx(true, move |s: &mut S, tx: &mut Tx| {
            d_close(s, HostExplorerAction::CloseQuickConnect, tx);
        })
        .child(list_el.shrink().min_h(0.0));

    let scrim = el()
        .key("quick-connect-scrim")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(Color::srgb(0x000000).alpha(if tokens.dark { 0.56 } else { 0.32 }))
        .transition(Transition::opacity())
        .motion(overlay_motion)
        .a11y_hidden();

    let layer_box = col()
        .key(QUICK_CONNECT_OVERLAY_KEY)
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .py(16.0)
        .px(16.0)
        .items_center()
        .justify_center()
        .child(panel);

    overlays.push(scrim);
    overlays.push(layer_box);
}

fn build_editor_certificate_section<S: 'static>(
    certificate_path: &str,
    certificate_preview: Option<&SshCertSummary>,
    default_dir: Option<std::path::PathBuf>,
    tokens: &EnvironmentTokens,
    dispatch: &Rc<impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static>,
) -> El {
    let current = if certificate_path.is_empty() {
        "自动查找同名 -cert.pub 文件".to_owned()
    } else {
        certificate_path.to_owned()
    };
    let d_pick = Rc::clone(dispatch);
    let d_clear = Rc::clone(dispatch);
    let open = move |_s: &mut S, tx: &mut Tx| {
        let options = FileDialogOptions {
            title: "选择 OpenSSH 用户证书".to_owned(),
            directory: default_dir.clone(),
            ..Default::default()
        }
        .add_to_recent(false);
        let d_ans = Rc::clone(&d_pick);
        tx.open_file::<S>(options, move |s, result, tx| {
            if let Ok(Some(path)) = result {
                d_ans(
                    s,
                    HostExplorerAction::SetEditorCertificateFile(Some(
                        path.to_string_lossy().into_owned(),
                    )),
                    tx,
                );
            }
        });
    };
    let pick = el()
        .key(HOST_EDITOR_CERT_PICKER_BTN_KEY)
        .role("button")
        .label("选择 SSH 用户证书")
        .h(30.0)
        .px(10.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_strong)
        .hover_fill(tokens.hover_bg)
        .on_press(open.clone())
        .child(
            text("选择文件...")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.terminal_fg),
        );
    let mut row_view = row().w_full().h(30.0).gap(6.0).items_center().child(
        row()
            .key(HOST_EDITOR_CERT_PATH_DISPLAY_KEY)
            .role("button")
            .label("选择 SSH 用户证书")
            .w(0.0)
            .grow(1.0)
            .min_w(0.0)
            .h(30.0)
            .px(8.0)
            .gap(6.0)
            .radius(6.0)
            .items_center()
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_hairline)
            .hover_fill(tokens.hover_bg)
            .on_press(open)
            .child(icon(&icons::FILE_KEY, 12.0).color(tokens.fg_muted))
            .child(
                text(current)
                    .w(0.0)
                    .grow(1.0)
                    .min_w(0.0)
                    .font(TextStyle::new(11.5, 400.0).mono())
                    .color(if certificate_path.is_empty() {
                        tokens.fg_muted
                    } else {
                        tokens.terminal_fg
                    })
                    .truncate(),
            ),
    );
    if !certificate_path.is_empty() {
        row_view = row_view.child(
            el().key(HOST_EDITOR_CERT_CLEAR_BTN_KEY)
                .role("button")
                .label("清除证书路径")
                .size(28.0, 30.0)
                .items_center()
                .justify_center()
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_clear(s, HostExplorerAction::SetEditorCertificateFile(None), tx);
                })
                .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
        );
    }
    let mut body = col()
        .key(HOST_EDITOR_CERT_FIELD_KEY)
        .w_full()
        .gap(4.0)
        .child(
            text("用户证书（可选）")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary),
        )
        .child(row_view.child(pick));
    if let Some(summary) = certificate_preview {
        let label = summary.status_badge_label();
        let color = match summary.validity {
            app_kernel::SshCertValidity::Valid { .. } => tokens.ok_fg,
            app_kernel::SshCertValidity::ExpiringSoon { .. } => tokens.warn_fg,
            _ => tokens.err_fg,
        };
        body = body.child(
            text(format!(
                "{} · 适用用户：{}",
                label,
                summary.principals_display()
            ))
            .key(HOST_EDITOR_CERT_BADGE_KEY)
            .w_full()
            .wrap()
            .font(TextStyle::new(10.5, 500.0))
            .color(color),
        );
    }
    body
}

/// Mounts the centered Host Editor (or Group Editor) overlay matching `ref_08a_host_editor_dark.png`.
pub fn build_host_editor_overlay<S: 'static>(
    explorer: &HostExplorerState,
    tokens: &EnvironmentTokens,
    read_mut: impl Fn(&mut S) -> &mut HostExplorerState + 'static,
    dispatch: impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static,
    overlays: &mut Vec<El>,
) {
    let read_mut = Rc::new(read_mut);
    let dispatch = Rc::new(dispatch);
    if explorer.is_group_editor_open() {
        build_group_editor_overlay_inner(explorer, tokens, &read_mut, &dispatch, overlays);
        return;
    }

    let editor = explorer.editor();
    if !editor.open {
        return;
    }

    let env_badge = EnvironmentTokens::badge_for(editor.environment, tokens.dark);
    let is_ro_override = editor
        .editing_source
        .as_ref()
        .is_some_and(HostSource::is_read_only);
    let title = match &editor.editing_source {
        Some(HostSource::SshConfigReadOnly) => {
            format!("覆盖只读主机 · {}", editor.alias)
        }
        Some(HostSource::PluginProvider { provider_name, .. }) => {
            format!("导入只读主机 · {} ({provider_name})", editor.alias)
        }
        Some(_) => format!("编辑连接 · {}", editor.alias),
        None => "新建 SSH 连接".to_owned(),
    };

    // Build live SSH command preview (`$ ssh -A -J ... -i ... -p ... user@host`).
    let mut ssh_parts = vec!["ssh".to_owned()];
    if editor.forward_agent {
        ssh_parts.push("-A".to_owned());
    }
    let jc = editor.jump_chain.trim();
    if !jc.is_empty() {
        ssh_parts.push(format!("-J {jc}"));
    }
    if matches!(
        editor.auth_mode,
        HostAuthMode::PrivateKey | HostAuthMode::Fido2
    ) {
        let idf = editor.identity_file.trim();
        if !idf.is_empty() {
            ssh_parts.push(format!("-i {idf}"));
        }
        let cert = editor.certificate_file.trim();
        if !cert.is_empty() {
            ssh_parts.push(format!("-o CertificateFile=\"{cert}\""));
        }
    }
    let port_trim = editor.port.trim();
    if !port_trim.is_empty() && port_trim != "22" {
        ssh_parts.push(format!("-p {port_trim}"));
    }
    let user_trim = editor.user.trim();
    let host_trim = editor.hostname.trim();
    let dest = if host_trim.is_empty() {
        "<hostname>"
    } else {
        host_trim
    };
    if user_trim.is_empty() {
        ssh_parts.push(dest.to_owned());
    } else {
        ssh_parts.push(format!("{user_trim}@{dest}"));
    }
    let preview_cmd = ssh_parts.join(" ");

    let field_box_opts = |label: &'static str,
                          key_suffix: &'static str,
                          field: HostEditorField,
                          placeholder: &'static str,
                          required: bool,
                          secure: bool| {
        let rm_edit = Rc::clone(&read_mut);
        let d_change = Rc::clone(&dispatch);
        let d_focus = Rc::clone(&dispatch);
        let d_submit = Rc::clone(&dispatch);
        let d_esc = Rc::clone(&dispatch);
        let mut lbl_row = row().gap(3.0).items_center().child(
            text(label)
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary),
        );
        if required {
            lbl_row = lbl_row.child(
                text("*")
                    .font(TextStyle::new(11.0, 600.0))
                    .color(tokens.err_fg),
            );
        }

        let mut input = TextInput::new(editor.edit_for(field))
            .label(label)
            .placeholder(placeholder)
            .width(None)
            .height(30.0)
            .text_style(TextStyle::new(11.5, 400.0).mono().lh(17.0))
            .on_edit(move |s: &mut S| rm_edit(s).editor_mut().edit_for_mut(field))
            .on_change(move |s: &mut S, tx: &mut Tx| {
                d_change(s, HostExplorerAction::SyncEditorFromEdits, tx);
            })
            .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                if focused {
                    d_focus(s, HostExplorerAction::FocusEditorField(field), tx);
                }
            })
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                d_submit(s, HostExplorerAction::SaveHostEditor, tx);
            })
            .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| {
                if ev.key == Key::Escape {
                    d_esc(s, HostExplorerAction::CloseHostEditor, tx);
                    return true;
                }
                false
            });
        if secure {
            input = input.secure();
        }
        let input_el = input.build(&tokens.kit);

        col()
            .key(format!("host-editor-field-{key_suffix}"))
            .w(0.0)
            .grow(1.0)
            .min_w(0.0)
            .gap(4.0)
            .child(lbl_row)
            .child(input_el)
    };

    let field_box = |label: &'static str,
                     key_suffix: &'static str,
                     field: HostEditorField,
                     placeholder: &'static str,
                     required: bool| {
        field_box_opts(label, key_suffix, field, placeholder, required, false)
    };

    let auth_idx = match editor.auth_mode {
        HostAuthMode::Password => 0usize,
        HostAuthMode::PrivateKey => 1usize,
        HostAuthMode::PasswordPrompt => 2usize,
        HostAuthMode::Fido2 => 3usize,
        HostAuthMode::Agent => 4usize,
    };
    let auth_indicator = el()
        .key(HOST_EDITOR_AUTH_INDICATOR_KEY)
        .h(22.0)
        .radius(5.0)
        .fill(tokens.active_bg)
        .motion(tokens.kit.motion.control)
        .a11y_hidden()
        .grid_cell(auth_idx);

    let auth_seg_btn = |idx: usize, mode: HostAuthMode, key: &'static str, label: &'static str| {
        let active = editor.auth_mode == mode;
        let d = Rc::clone(&dispatch);
        el().key(key)
            .role("tab")
            .label(label)
            .h(22.0)
            .px(10.0)
            .radius(5.0)
            .items_center()
            .justify_center()
            .fill(Color::TRANSPARENT)
            .hover_fill(if active {
                Color::TRANSPARENT
            } else {
                tokens.hover_bg
            })
            .on_press(move |s: &mut S, tx: &mut Tx| {
                d(s, HostExplorerAction::SetEditorAuthMode(mode), tx);
            })
            .grid_cell(idx)
            .child(
                text(label)
                    .font(TextStyle::new(11.0, if active { 600.0 } else { 400.0 }))
                    .color(if active {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_muted
                    })
                    .single_line(),
            )
    };

    let auth_segmented = row()
        .key(HOST_EDITOR_AUTH_ROW_KEY)
        .h(28.0)
        .px(2.0)
        .py(2.0)
        .gap(2.0)
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .items_center()
        .equal_columns(5)
        .child(auth_indicator)
        .child(auth_seg_btn(
            0,
            HostAuthMode::Password,
            HOST_EDITOR_AUTH_PASSWORD_BTN_KEY,
            "密码",
        ))
        .child(auth_seg_btn(
            1,
            HostAuthMode::PrivateKey,
            HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY,
            "私钥",
        ))
        .child(auth_seg_btn(
            2,
            HostAuthMode::PasswordPrompt,
            HOST_EDITOR_AUTH_PROMPT_BTN_KEY,
            "询问密码",
        ))
        .child(auth_seg_btn(
            3,
            HostAuthMode::Fido2,
            HOST_EDITOR_AUTH_FIDO2_BTN_KEY,
            "硬件密钥",
        ))
        .child(auth_seg_btn(
            4,
            HostAuthMode::Agent,
            HOST_EDITOR_AUTH_AGENT_BTN_KEY,
            "SSH Agent",
        ));

    let env_idx = match editor.environment {
        Environment::Dev => 0usize,
        Environment::Staging => 1usize,
        Environment::Prod => 2usize,
    };
    let env_indicator = el()
        .key(HOST_EDITOR_ENV_INDICATOR_KEY)
        .h(20.0)
        .radius(4.0)
        .fill(env_badge.bg)
        .motion(tokens.kit.motion.control)
        .a11y_hidden()
        .grid_cell(env_idx);

    let env_seg_btn = |idx: usize, env: Environment, label: &'static str| {
        let active = editor.environment == env;
        let d = Rc::clone(&dispatch);
        let b = EnvironmentTokens::badge_for(env, tokens.dark);
        el().key(format!("host-editor-env-{label}"))
            .role("tab")
            .label(label)
            .h(20.0)
            .px(8.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .fill(Color::TRANSPARENT)
            .hover_fill(if active {
                Color::TRANSPARENT
            } else {
                tokens.hover_bg
            })
            .on_press(move |s: &mut S, tx: &mut Tx| {
                d(s, HostExplorerAction::SetEditorEnvironment(env), tx);
            })
            .grid_cell(idx)
            .child(
                row()
                    .gap(5.0)
                    .items_center()
                    .child(el().size(6.0, 6.0).radius(3.0).fill(b.dot))
                    .child(
                        text(label)
                            .font(TextStyle::new(10.5, 600.0).mono())
                            .color(if active { b.fg } else { tokens.fg_muted })
                            .single_line(),
                    ),
            )
    };

    let env_segmented = row()
        .key(HOST_EDITOR_ENV_ROW_KEY)
        .h(26.0)
        .px(2.0)
        .py(2.0)
        .gap(2.0)
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .items_center()
        .equal_columns(3)
        .child(env_indicator)
        .child(env_seg_btn(0, Environment::Dev, "DEV"))
        .child(env_seg_btn(1, Environment::Staging, "STAGING"))
        .child(env_seg_btn(2, Environment::Prod, "PROD"));

    let group_paths = build_group_paths(explorer.groups());
    let mut sorted_groups: Vec<(GroupId, String)> = explorer
        .groups()
        .iter()
        .map(|g| {
            let path = group_paths
                .get(&g.id)
                .cloned()
                .unwrap_or_else(|| g.name.clone());
            (g.id, path)
        })
        .collect();
    sorted_groups.sort_by(|(id_a, path_a), (id_b, path_b)| {
        path_a
            .to_ascii_lowercase()
            .cmp(&path_b.to_ascii_lowercase())
            .then_with(|| id_a.cmp(id_b))
    });

    let mut group_options = Vec::with_capacity(sorted_groups.len() + 1);
    group_options.push(ComboboxOption::new("group:none", "无分组"));
    for (gid, path) in &sorted_groups {
        group_options.push(ComboboxOption::new(
            format!("group:{}", gid.0),
            path.clone(),
        ));
    }

    let current_group_id = editor.group_id.map(|gid| format!("group:{}", gid.0));
    let filtered_groups =
        ComboboxFilter::BuiltIn.apply(&group_options, &editor.group_combobox.search().text);
    let active_group_option_id = editor
        .group_combobox
        .active_index(&group_options, &filtered_groups)
        .map(|idx| group_options[idx].id.clone());

    let mut combobox_overlays = Vec::new();
    let rm_group_cb_trigger = Rc::clone(&read_mut);
    let group_combobox_el = Combobox::new(
        HOST_EDITOR_GROUP_COMBOBOX_KEY,
        &editor.group_combobox,
        &group_options,
        move |s: &mut S| &mut rm_group_cb_trigger(s).editor_mut().group_combobox,
    )
    .label("所属分组")
    .placeholder("选择分组（可选）")
    .fill()
    .current(current_group_id.as_deref())
    .build_trigger(&tokens.kit);

    let combo_overlay_kit = tokens.spaced_popup_kit(COMBOBOX_OPTION_SLOT_HEIGHT);
    let pill_tokens = tokens.clone();
    let rm_group_cb_overlay = Rc::clone(&read_mut);
    let d_group_cb = Rc::clone(&dispatch);
    Combobox::new(
        HOST_EDITOR_GROUP_COMBOBOX_KEY,
        &editor.group_combobox,
        &group_options,
        move |s: &mut S| &mut rm_group_cb_overlay(s).editor_mut().group_combobox,
    )
    .label("所属分组")
    .placeholder("选择分组（可选）")
    .search_placeholder("搜索分组...")
    .empty_message("未找到匹配分组")
    .fill()
    .match_trigger_width()
    .max_height(210.0)
    .show_check(false)
    .current(current_group_id.as_deref())
    .render_option(move |opt, chosen| {
        let is_active = active_group_option_id.as_deref() == Some(opt.id.as_str());
        pill_tokens.combobox_option_pill(
            HOST_EDITOR_GROUP_COMBOBOX_KEY,
            &opt.id,
            &opt.label,
            chosen,
            is_active,
        )
    })
    .on_choose(move |s: &mut S, option_id: &str, tx: &mut Tx| {
        let next_gid = option_id
            .strip_prefix("group:")
            .and_then(|raw| raw.parse::<u64>().ok())
            .map(GroupId);
        d_group_cb(s, HostExplorerAction::SetEditorGroup(next_gid), tx);
    })
    .build_overlay(&combo_overlay_kit, &mut combobox_overlays);

    let group_chips = el()
        .key(HOST_EDITOR_GROUP_ROW_KEY)
        .w_full()
        .child(group_combobox_el);

    let d_export = Rc::clone(&dispatch);
    let export_switch = app_kit::square_switch(editor.export_to_ssh_config, tokens)
        .key(HOST_EDITOR_EXPORT_TOGGLE_KEY)
        .label("导出 vard.conf")
        .hide_label()
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            d_export(s, HostExplorerAction::ToggleEditorExportToSshConfig, tx);
        })
        .build(&tokens.kit);
    let export_card = row()
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(10.0)
        .radius(7.0)
        .fill(tokens.surface_bg)
        .border(
            1.0,
            if editor.export_to_ssh_config {
                tokens.border_strong
            } else {
                tokens.border_hairline
            },
        )
        .items_center()
        .child(
            col()
                .grow(1.0)
                .gap(1.0)
                .child(
                    text("导出 vard.conf")
                        .font(TextStyle::new(11.5, 500.0))
                        .color(tokens.terminal_fg),
                )
                .child(
                    text("~/.ssh/config.d/vard.conf")
                        .font(TextStyle::new(10.0, 400.0).mono())
                        .color(tokens.fg_muted),
                ),
        )
        .child(export_switch);

    let d_close_x = Rc::clone(&dispatch);
    let close_x = el()
        .key("host-editor-close-x")
        .role("button")
        .label("Close")
        .size(24.0, 24.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            d_close_x(s, HostExplorerAction::CloseHostEditor, tx);
        })
        .child(icon(&icons::CLOSE, 12.0).color(tokens.fg_muted));

    let mut card = col()
        .key(HOST_EDITOR_PANEL_KEY)
        .w_full()
        .max_w(600.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0);

    // 3px top env accent stripe for Staging / Prod.
    if editor.environment != Environment::Dev {
        card = card.child(
            el().key("host-editor-env-stripe")
                .w_full()
                .h(3.0)
                .fill(env_badge.dot),
        );
    }

    // Header bar.
    card = card
        .child(
            row()
                .key("host-editor-header")
                .w_full()
                .px(18.0)
                .py(11.0)
                .gap(8.0)
                .items_center()
                .child(
                    text(title)
                        .font(TextStyle::new(13.5, 600.0))
                        .color(tokens.terminal_fg)
                        .truncate(),
                )
                .child(mini_pill(
                    "host-editor-env-pill",
                    env_badge.label,
                    env_badge.bg,
                    env_badge.fg,
                ))
                .child(spacer())
                .child(close_x),
        )
        .child(
            el().key("host-editor-div-header")
                .w_full()
                .h(1.0)
                .fill(tokens.border_hairline),
        )
        // Live SSH preview strip.
        .child(
            row()
                .key("host-editor-preview")
                .w_full()
                .px(18.0)
                .py(7.0)
                .gap(8.0)
                .items_center()
                .fill(tokens.surface_bg)
                .child(
                    text("$ ")
                        .font(TextStyle::new(11.0, 400.0).mono())
                        .color(tokens.fg_muted),
                )
                .child(
                    text(preview_cmd)
                        .font(TextStyle::new(11.0, 400.0).mono())
                        .color(tokens.fg_secondary)
                        .truncate()
                        .grow(1.0)
                        .shrink(),
                ),
        )
        .child(
            el().key("host-editor-div-preview")
                .w_full()
                .h(1.0)
                .fill(tokens.border_hairline),
        );

    if is_ro_override {
        let dev_b = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
        card = card
            .child(
                row()
                    .key("host-editor-ro-banner")
                    .w_full()
                    .px(18.0)
                    .py(7.0)
                    .gap(8.0)
                    .items_center()
                    .fill(dev_b.bg)
                    .child(
                        text("只读覆盖")
                            .font(TextStyle::new(10.5, 600.0).mono())
                            .color(dev_b.fg),
                    )
                    .child(
                        text("仅保存于 Vault，不修改 ~/.ssh/config。")
                            .font(TextStyle::new(11.0, 400.0))
                            .color(dev_b.fg)
                            .truncate()
                            .shrink(),
                    ),
            )
            .child(
                el().key("host-editor-div-ro")
                    .w_full()
                    .h(1.0)
                    .fill(tokens.border_hairline),
            );
    }

    let auth_detail_row = match editor.auth_mode {
        HostAuthMode::Password => {
            let pw_placeholder = if editor.has_saved_password {
                "已保存（留空不变）"
            } else {
                "输入 SSH 密码"
            };
            row()
                .key("host-editor-auth-detail-password")
                .w_full()
                .gap(10.0)
                .child(field_box_opts(
                    "登录密码",
                    "Password",
                    HostEditorField::Password,
                    pw_placeholder,
                    !editor.has_saved_password,
                    true,
                ))
        }
        HostAuthMode::PrivateKey => {
            let key_path = editor.identity_file.trim();
            let has_key = !key_path.is_empty();
            let default_dir = explorer.default_ssh_key_dir().map(Path::to_path_buf);

            let open_key_picker = Rc::new({
                let d_pick = Rc::clone(&dispatch);
                move |tx: &mut Tx| {
                    let options = FileDialogOptions {
                        title: "选择 SSH 私钥文件".to_owned(),
                        directory: default_dir.clone(),
                        ..Default::default()
                    }
                    .add_to_recent(false);
                    let d_ans = Rc::clone(&d_pick);
                    tx.open_file::<S>(options, move |s: &mut S, result, tx| {
                        if let Ok(Some(path)) = result {
                            d_ans(
                                s,
                                HostExplorerAction::SetEditorIdentityFile(Some(
                                    path.to_string_lossy().into_owned(),
                                )),
                                tx,
                            );
                        }
                    });
                }
            });

            let open_from_display = Rc::clone(&open_key_picker);
            let path_display = row()
                .key(HOST_EDITOR_KEY_PATH_DISPLAY_KEY)
                .role("button")
                .label("选择私钥文件")
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .h(30.0)
                .px(8.0)
                .gap(6.0)
                .radius(6.0)
                .items_center()
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .hover_fill(tokens.hover_bg)
                .on_press(move |_s: &mut S, tx: &mut Tx| {
                    open_from_display(tx);
                })
                .child(icon(&icons::FILE_KEY, 12.0).color(if has_key {
                    tokens.fg_secondary
                } else {
                    tokens.fg_muted
                }))
                .child(
                    text(if has_key {
                        key_path.to_owned()
                    } else {
                        "未选择私钥文件".to_owned()
                    })
                    .font(TextStyle::new(11.5, 400.0).mono())
                    .color(if has_key {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_muted
                    })
                    .truncate()
                    .w(0.0)
                    .grow(1.0)
                    .min_w(0.0),
                );

            let open_from_btn = Rc::clone(&open_key_picker);
            let pick_btn = el()
                .key(HOST_EDITOR_KEY_PICKER_BTN_KEY)
                .role("button")
                .label("选择文件...")
                .h(30.0)
                .px(10.0)
                .radius(6.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .hover_fill(tokens.hover_bg)
                .on_press(move |_s: &mut S, tx: &mut Tx| {
                    open_from_btn(tx);
                })
                .child(
                    text("选择文件...")
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                );

            let mut picker_row = row()
                .w_full()
                .h(30.0)
                .gap(6.0)
                .items_center()
                .child(path_display);

            if has_key {
                let d_clear = Rc::clone(&dispatch);
                picker_row = picker_row.child(
                    el().key(HOST_EDITOR_KEY_CLEAR_BTN_KEY)
                        .role("button")
                        .label("清除私钥路径")
                        .size(28.0, 30.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_hairline)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            d_clear(s, HostExplorerAction::SetEditorIdentityFile(None), tx);
                        })
                        .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
                );
            }

            picker_row = picker_row.child(pick_btn);

            let key_picker_col = col()
                .key(HOST_EDITOR_IDENTITY_FIELD_KEY)
                .w(0.0)
                .grow(1.35)
                .min_w(0.0)
                .gap(4.0)
                .child(
                    row().gap(3.0).items_center().child(
                        text("私钥路径")
                            .font(TextStyle::new(11.0, 500.0))
                            .color(tokens.fg_secondary),
                    ),
                )
                .child(picker_row);

            let cert_section = build_editor_certificate_section(
                editor.certificate_file.trim(),
                editor.certificate_preview.as_ref(),
                explorer.default_ssh_key_dir().map(Path::to_path_buf),
                tokens,
                &dispatch,
            );

            col()
                .key("host-editor-auth-detail-key")
                .w_full()
                .gap(8.0)
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .child(key_picker_col)
                        .child(field_box_opts(
                            "私钥口令",
                            "Passphrase",
                            HostEditorField::Passphrase,
                            "无口令可留空",
                            false,
                            true,
                        )),
                )
                .child(cert_section)
        }
        HostAuthMode::PasswordPrompt => row()
            .key("host-editor-auth-detail-prompt")
            .w_full()
            .px(10.0)
            .py(8.0)
            .radius(6.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_hairline)
            .child(
                text("每次连接时手动输入密码。")
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_secondary),
            ),
        HostAuthMode::Fido2 => {
            let key_path = editor.identity_file.trim();
            let has_key = !key_path.is_empty();
            let default_dir = explorer.default_ssh_key_dir().map(Path::to_path_buf);

            let open_key_picker = Rc::new({
                let d_pick = Rc::clone(&dispatch);
                move |tx: &mut Tx| {
                    let options = FileDialogOptions {
                        title: "选择 OpenSSH FIDO2/U2F 硬件密钥句柄文件 (sk-*)".to_owned(),
                        directory: default_dir.clone(),
                        ..Default::default()
                    }
                    .add_to_recent(false);
                    let d_ans = Rc::clone(&d_pick);
                    tx.open_file::<S>(options, move |s: &mut S, result, tx| {
                        if let Ok(Some(path)) = result {
                            d_ans(
                                s,
                                HostExplorerAction::SetEditorIdentityFile(Some(
                                    path.to_string_lossy().into_owned(),
                                )),
                                tx,
                            );
                        }
                    });
                }
            });

            let open_from_display = Rc::clone(&open_key_picker);
            let path_display = row()
                .key(HOST_EDITOR_KEY_PATH_DISPLAY_KEY)
                .role("button")
                .label("选择硬件密钥句柄文件")
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .h(30.0)
                .px(8.0)
                .gap(6.0)
                .radius(6.0)
                .items_center()
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .hover_fill(tokens.hover_bg)
                .on_press(move |_s: &mut S, tx: &mut Tx| {
                    open_from_display(tx);
                })
                .child(icon(&icons::LOCK, 12.0).color(tokens.fg_muted))
                .child(
                    text(if has_key {
                        key_path.to_owned()
                    } else {
                        "请选择 OpenSSH sk-* 密钥句柄文件（例如 ~/.ssh/id_ed25519_sk）".to_owned()
                    })
                    .font(TextStyle::new(11.0, 400.0).mono())
                    .color(if has_key {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_muted
                    })
                    .truncate()
                    .shrink(),
                );

            let open_from_btn = Rc::clone(&open_key_picker);
            let mut picker_row = row()
                .w_full()
                .gap(6.0)
                .items_center()
                .child(path_display)
                .child(
                    el().key(HOST_EDITOR_KEY_PICKER_BTN_KEY)
                        .role("button")
                        .label("浏览密钥文件")
                        .h(30.0)
                        .px(10.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |_s: &mut S, tx: &mut Tx| {
                            open_from_btn(tx);
                        })
                        .child(
                            text("选择文件...")
                                .font(TextStyle::new(11.0, 500.0))
                                .color(tokens.terminal_fg),
                        ),
                );
            if has_key {
                let d_clear = Rc::clone(&dispatch);
                picker_row = picker_row.child(
                    el().key(HOST_EDITOR_KEY_CLEAR_BTN_KEY)
                        .role("button")
                        .label("清除已选密钥文件")
                        .size(30.0, 30.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            d_clear(s, HostExplorerAction::SetEditorIdentityFile(None), tx);
                        })
                        .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
                );
            }

            let d_pin = Rc::clone(&dispatch);
            let pin_row = row()
                .w_full()
                .px(10.0)
                .py(7.0)
                .gap(8.0)
                .radius(6.0)
                .items_center()
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text("要求硬件 PIN / 生物验证 (UV)")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("连接时要求安全密钥验证 PIN 码或生物特征。")
                                .font(TextStyle::new(10.5, 400.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(editor.fido2_require_pin, tokens)
                        .key(HOST_EDITOR_FIDO2_PIN_TOGGLE_KEY)
                        .label("要求硬件 PIN 验证")
                        .hide_label()
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            d_pin(s, HostExplorerAction::ToggleEditorFido2RequirePin, tx);
                        })
                        .build(&tokens.kit),
                );

            let cert_section = build_editor_certificate_section(
                editor.certificate_file.trim(),
                editor.certificate_preview.as_ref(),
                explorer.default_ssh_key_dir().map(Path::to_path_buf),
                tokens,
                &dispatch,
            );

            col()
                .key("host-editor-auth-detail-fido2")
                .w_full()
                .gap(8.0)
                .child(
                    col()
                        .key(HOST_EDITOR_IDENTITY_FIELD_KEY)
                        .w_full()
                        .gap(4.0)
                        .child(
                            text("硬件密钥句柄文件 (sk-*)")
                                .font(TextStyle::new(11.0, 500.0))
                                .color(tokens.fg_secondary),
                        )
                        .child(picker_row),
                )
                .child(cert_section)
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .child(el().w(0.0).grow(1.0).min_w(0.0).child(field_box_opts(
                            "应用标识 (可选)",
                            "Application",
                            HostEditorField::Fido2Application,
                            "默认使用密钥内 ssh:",
                            false,
                            false,
                        )))
                        .child(el().w(0.0).grow(1.0).min_w(0.0).child(field_box_opts(
                            "句柄口令 (可选)",
                            "Passphrase",
                            HostEditorField::Passphrase,
                            "无口令可留空",
                            false,
                            true,
                        ))),
                )
                .child(pin_row)
        }
        HostAuthMode::Agent => row()
            .key("host-editor-auth-detail-agent")
            .w_full()
            .px(10.0)
            .py(8.0)
            .radius(6.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_hairline)
            .child(
                text("使用系统 SSH Agent 认证。")
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_secondary),
            ),
    };

    let mut form_body = col()
        .key("host-editor-form-body")
        .w_full()
        .px(18.0)
        .py(14.0)
        .gap(10.0)
        .child(
            row()
                .key("host-editor-section-basic")
                .w_full()
                .items_center()
                .child(
                    text("基础连接")
                        .font(TextStyle::new(11.0, 600.0))
                        .color(tokens.fg_muted),
                )
                .child(spacer())
                .child(env_segmented),
        )
        .child(
            row()
                .key("host-editor-row-alias")
                .w_full()
                .gap(10.0)
                .child(field_box(
                    "别名",
                    "Alias",
                    HostEditorField::Alias,
                    "prod-cache-01",
                    true,
                ))
                .child(field_box(
                    "显示备注",
                    "Label",
                    HostEditorField::Label,
                    "可选显示名称",
                    false,
                )),
        )
        .child(
            row()
                .key("host-editor-row-endpoint")
                .w_full()
                .gap(10.0)
                .child(field_box(
                    "主机 / IP",
                    "Hostname",
                    HostEditorField::Hostname,
                    "10.0.4.35",
                    true,
                ))
                .child(
                    col()
                        .key("host-editor-field-Port")
                        .w(78.0)
                        .gap(4.0)
                        .child(
                            row()
                                .gap(3.0)
                                .items_center()
                                .child(
                                    text("端口")
                                        .font(TextStyle::new(11.0, 500.0))
                                        .color(tokens.fg_secondary),
                                )
                                .child(
                                    text("*")
                                        .font(TextStyle::new(11.0, 600.0))
                                        .color(tokens.err_fg),
                                ),
                        )
                        .child({
                            let rm_p = Rc::clone(&read_mut);
                            let d_p_ch = Rc::clone(&dispatch);
                            let d_p_f = Rc::clone(&dispatch);
                            let d_p_s = Rc::clone(&dispatch);
                            let d_p_e = Rc::clone(&dispatch);
                            TextInput::new(editor.edit_for(HostEditorField::Port))
                                .label("端口")
                                .placeholder("22")
                                .width(None)
                                .height(30.0)
                                .text_style(TextStyle::new(11.5, 400.0).mono().lh(17.0))
                                .on_edit(move |s: &mut S| {
                                    rm_p(s).editor_mut().edit_for_mut(HostEditorField::Port)
                                })
                                .on_change(move |s: &mut S, tx: &mut Tx| {
                                    d_p_ch(s, HostExplorerAction::SyncEditorFromEdits, tx);
                                })
                                .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                                    if focused {
                                        d_p_f(
                                            s,
                                            HostExplorerAction::FocusEditorField(
                                                HostEditorField::Port,
                                            ),
                                            tx,
                                        );
                                    }
                                })
                                .on_submit(move |s: &mut S, tx: &mut Tx| {
                                    d_p_s(s, HostExplorerAction::SaveHostEditor, tx);
                                })
                                .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| {
                                    if ev.key == Key::Escape {
                                        d_p_e(s, HostExplorerAction::CloseHostEditor, tx);
                                        return true;
                                    }
                                    false
                                })
                                .build(&tokens.kit)
                        }),
                )
                .child(field_box(
                    "用户名",
                    "User",
                    HostEditorField::User,
                    "root",
                    true,
                )),
        )
        .child(
            col()
                .key("host-editor-section-auth")
                .w_full()
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .items_center()
                        .child(
                            text("认证方式")
                                .font(TextStyle::new(11.0, 600.0))
                                .color(tokens.fg_muted),
                        )
                        .child(spacer())
                        .child(auth_segmented),
                )
                .child(auth_detail_row),
        )
        .child(
            row()
                .key("host-editor-row-jump-tags")
                .w_full()
                .gap(10.0)
                .child(field_box(
                    "跳板链路 (ProxyJump)",
                    "JumpChain",
                    HostEditorField::JumpChain,
                    "bastion-hk（多跳以逗号分隔）",
                    false,
                ))
                .child(field_box(
                    "标签",
                    "Tags",
                    HostEditorField::Tags,
                    "redis, hk, core",
                    false,
                )),
        )
        .child(
            col()
                .key("host-editor-section-group")
                .w_full()
                .gap(4.0)
                .child(
                    text("所属分组")
                        .font(TextStyle::new(11.0, 600.0))
                        .color(tokens.fg_muted),
                )
                .child(group_chips),
        )
        .child(export_card);

    let now_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let totp_preview_state = editor.totp_preview_state(now_unix_secs);

    let mut collapsed_badges: Vec<&'static str> = Vec::new();
    if editor.has_active_totp() {
        collapsed_badges.push("TOTP");
    }
    if editor
        .auto_tmux_session
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        collapsed_badges.push("tmux");
    }
    if editor.forward_agent {
        collapsed_badges.push("Agent 转发");
    }
    if editor.strict_danger_guard {
        collapsed_badges.push("严格保护");
    }
    if editor.auto_expect {
        collapsed_badges.push("自动应答");
    }
    if editor.tmux_control_mode {
        collapsed_badges.push("tmux 控制模式");
    }

    let d_adv_toggle = Rc::clone(&dispatch);
    let mut adv_header = row()
        .key(HOST_EDITOR_ADVANCED_TOGGLE_KEY)
        .role("button")
        .label("高级选项")
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(6.0)
        .items_center()
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            d_adv_toggle(s, HostExplorerAction::ToggleEditorAdvanced, tx);
        })
        .child(
            icon(
                if editor.advanced_expanded {
                    &icons::CHEVRON_DOWN
                } else {
                    &icons::CHEVRON_RIGHT
                },
                12.0,
            )
            .color(tokens.fg_muted),
        )
        .child(
            text("高级选项")
                .font(TextStyle::new(11.5, 600.0))
                .color(tokens.terminal_fg)
                .single_line(),
        )
        .child(spacer());

    if !editor.advanced_expanded && !collapsed_badges.is_empty() {
        adv_header = adv_header.child(
            text(collapsed_badges.join(" · "))
                .font(TextStyle::new(10.5, 400.0))
                .color(tokens.fg_muted)
                .truncate()
                .shrink(),
        );
    }

    let mut adv_card = col()
        .key("host-editor-section-advanced")
        .w_full()
        .radius(7.0)
        .fill(tokens.surface_bg)
        .border(
            1.0,
            if editor.advanced_expanded {
                tokens.border_strong
            } else {
                tokens.border_hairline
            },
        )
        .clip_soft(7.0)
        .child(adv_header);

    if editor.advanced_expanded {
        let totp_placeholder = if editor.has_saved_totp && !editor.clear_totp_secret {
            "已保存（留空不变）"
        } else if editor.has_saved_totp && editor.clear_totp_secret {
            "保存后将清除已存密钥"
        } else {
            "输入 Base32 密钥（可选）"
        };
        let show_totp_clear =
            (editor.has_saved_totp && !editor.clear_totp_secret) || !editor.totp_secret.is_empty();

        let rm_totp = Rc::clone(&read_mut);
        let d_totp_ch = Rc::clone(&dispatch);
        let d_totp_f = Rc::clone(&dispatch);
        let d_totp_s = Rc::clone(&dispatch);
        let d_totp_e = Rc::clone(&dispatch);
        let totp_input = TextInput::new(editor.edit_for(HostEditorField::TotpSecret))
            .label("内置 TOTP 密钥")
            .placeholder(totp_placeholder)
            .secure()
            .width(None)
            .height(30.0)
            .text_style(TextStyle::new(11.5, 400.0).mono().lh(17.0))
            .on_edit(move |s: &mut S| {
                rm_totp(s)
                    .editor_mut()
                    .edit_for_mut(HostEditorField::TotpSecret)
            })
            .on_change(move |s: &mut S, tx: &mut Tx| {
                d_totp_ch(s, HostExplorerAction::SyncEditorFromEdits, tx);
            })
            .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                if focused {
                    d_totp_f(
                        s,
                        HostExplorerAction::FocusEditorField(HostEditorField::TotpSecret),
                        tx,
                    );
                }
            })
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                d_totp_s(s, HostExplorerAction::SaveHostEditor, tx);
            })
            .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| {
                if ev.key == Key::Escape {
                    d_totp_e(s, HostExplorerAction::CloseHostEditor, tx);
                    return true;
                }
                false
            })
            .build(&tokens.kit);

        let mut totp_input_row = row()
            .w_full()
            .gap(6.0)
            .items_center()
            .child(el().w(0.0).grow(1.0).min_w(0.0).child(totp_input));
        if show_totp_clear {
            let d_totp_clear = Rc::clone(&dispatch);
            totp_input_row = totp_input_row.child(
                el().key(HOST_EDITOR_TOTP_CLEAR_BTN_KEY)
                    .role("button")
                    .label("清除 TOTP 密钥")
                    .h(30.0)
                    .px(10.0)
                    .radius(6.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        d_totp_clear(s, HostExplorerAction::ClearEditorTotpSecret, tx);
                    })
                    .child(
                        text("清除")
                            .font(TextStyle::new(11.0, 500.0))
                            .color(tokens.fg_secondary)
                            .single_line(),
                    ),
            );
        }

        let mut totp_col = col()
            .key(HOST_EDITOR_TOTP_FIELD_KEY)
            .w_full()
            .gap(4.0)
            .child(
                row().w_full().items_center().gap(6.0).child(
                    text("内置 TOTP 密钥")
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.fg_secondary),
                ),
            )
            .child(totp_input_row);

        match totp_preview_state {
            TotpPreviewState::Ready {
                code,
                remaining_secs,
                ..
            } => {
                let dev_badge = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
                totp_col = totp_col.child(
                    row()
                        .key(HOST_EDITOR_TOTP_PREVIEW_KEY)
                        .w_full()
                        .px(8.0)
                        .py(5.0)
                        .gap(8.0)
                        .radius(5.0)
                        .items_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text("当前动态码")
                                .font(TextStyle::new(10.5, 400.0))
                                .color(tokens.fg_muted)
                                .single_line(),
                        )
                        .child(
                            text(code)
                                .font(TextStyle::new(12.5, 600.0).mono())
                                .color(dev_badge.fg)
                                .single_line(),
                        )
                        .child(spacer())
                        .child(
                            text(format!("剩余 {remaining_secs}s"))
                                .font(TextStyle::new(10.5, 500.0).mono())
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                );
            }
            TotpPreviewState::Invalid(err_msg) => {
                totp_col = totp_col.child(
                    text(err_msg)
                        .key(HOST_EDITOR_TOTP_ERROR_KEY)
                        .w_full()
                        .wrap()
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.err_fg),
                );
            }
            TotpPreviewState::NotConfigured { pending_clear } => {
                if pending_clear {
                    totp_col = totp_col.child(
                        text("已标记清除，点击保存后生效。")
                            .key("host-editor-totp-pending-clear")
                            .w_full()
                            .wrap()
                            .font(TextStyle::new(10.5, 400.0))
                            .color(tokens.fg_muted),
                    );
                }
            }
        }

        let rm_tmux = Rc::clone(&read_mut);
        let d_tmux_ch = Rc::clone(&dispatch);
        let d_tmux_f = Rc::clone(&dispatch);
        let d_tmux_s = Rc::clone(&dispatch);
        let d_tmux_e = Rc::clone(&dispatch);
        let tmux_col = col()
            .key(HOST_EDITOR_AUTO_TMUX_FIELD_KEY)
            .w_full()
            .gap(4.0)
            .child(
                text("断线自动连接 tmux 会话")
                    .font(TextStyle::new(11.0, 500.0))
                    .color(tokens.fg_secondary),
            )
            .child(
                TextInput::new(editor.edit_for(HostEditorField::AutoTmuxSession))
                    .label("断线自动连接 tmux 会话")
                    .placeholder("会话名称，例如 main（可选）")
                    .width(None)
                    .height(30.0)
                    .text_style(TextStyle::new(11.5, 400.0).mono().lh(17.0))
                    .on_edit(move |s: &mut S| {
                        rm_tmux(s)
                            .editor_mut()
                            .edit_for_mut(HostEditorField::AutoTmuxSession)
                    })
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        d_tmux_ch(s, HostExplorerAction::SyncEditorFromEdits, tx);
                    })
                    .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                        if focused {
                            d_tmux_f(
                                s,
                                HostExplorerAction::FocusEditorField(
                                    HostEditorField::AutoTmuxSession,
                                ),
                                tx,
                            );
                        }
                    })
                    .on_submit(move |s: &mut S, tx: &mut Tx| {
                        d_tmux_s(s, HostExplorerAction::SaveHostEditor, tx);
                    })
                    .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| {
                        if ev.key == Key::Escape {
                            d_tmux_e(s, HostExplorerAction::CloseHostEditor, tx);
                            return true;
                        }
                        false
                    })
                    .build(&tokens.kit),
            );

        let toggle_row = |row_key: &'static str,
                          switch_key: &'static str,
                          title_str: &'static str,
                          caption_str: &'static str,
                          caption_color: Color,
                          checked: bool,
                          action: HostExplorerAction| {
            let d_sw = Rc::clone(&dispatch);
            let sw = app_kit::square_switch(checked, tokens)
                .key(switch_key)
                .label(title_str)
                .hide_label()
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    d_sw(s, action.clone(), tx);
                })
                .build(&tokens.kit);
            row()
                .key(row_key)
                .w_full()
                .py(3.0)
                .gap(10.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text(title_str)
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.terminal_fg)
                                .w_full()
                                .wrap(),
                        )
                        .child(
                            text(caption_str)
                                .font(TextStyle::new(10.5, 400.0))
                                .color(caption_color)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(sw)
        };

        let warn_badge = EnvironmentTokens::badge_for(Environment::Staging, tokens.dark);
        let forward_agent_caption_color = if editor.forward_agent {
            warn_badge.fg
        } else {
            tokens.fg_muted
        };

        let mut proxy_col = col()
            .key(HOST_EDITOR_PROXY_ROW_KEY)
            .w_full()
            .gap(6.0)
            .child(
                text("出站代理 / ProxyCommand")
                    .font(TextStyle::new(11.0, 500.0))
                    .color(tokens.fg_secondary),
            );
        let mut proxy_seg = row()
            .w_full()
            .h(28.0)
            .px(2.0)
            .py(2.0)
            .gap(2.0)
            .radius(6.0)
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline);
        for (mode, label, key) in [
            (
                HostProxyMode::Direct,
                "直连",
                HOST_EDITOR_PROXY_DIRECT_BTN_KEY,
            ),
            (
                HostProxyMode::HttpConnect,
                "HTTP 代理",
                HOST_EDITOR_PROXY_HTTP_BTN_KEY,
            ),
            (
                HostProxyMode::Socks5,
                "SOCKS5 代理",
                HOST_EDITOR_PROXY_SOCKS5_BTN_KEY,
            ),
            (
                HostProxyMode::ProxyCommand,
                "ProxyCommand",
                HOST_EDITOR_PROXY_PROXYCMD_BTN_KEY,
            ),
        ] {
            let active = editor.proxy_mode == mode;
            let d_mode = Rc::clone(&dispatch);
            proxy_seg = proxy_seg.child(
                el().key(key)
                    .role("button")
                    .label(label)
                    .w(0.0)
                    .grow(1.0)
                    .h(22.0)
                    .radius(4.0)
                    .items_center()
                    .justify_center()
                    .fill(if active {
                        tokens.active_bg
                    } else {
                        Color::TRANSPARENT
                    })
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        d_mode(s, HostExplorerAction::SetEditorProxyMode(mode), tx);
                    })
                    .child(
                        text(label)
                            .font(TextStyle::new(10.5, if active { 600.0 } else { 400.0 }))
                            .color(if active {
                                tokens.terminal_fg
                            } else {
                                tokens.fg_secondary
                            }),
                    ),
            );
        }
        proxy_col = proxy_col.child(proxy_seg);

        match editor.proxy_mode {
            HostProxyMode::Direct => {}
            HostProxyMode::HttpConnect | HostProxyMode::Socks5 => {
                let make_proxy_input = |key: &'static str,
                                        title: &'static str,
                                        placeholder: &'static str,
                                        field: HostEditorField,
                                        secure: bool|
                 -> El {
                    let rm_f = Rc::clone(&read_mut);
                    let d_ch = Rc::clone(&dispatch);
                    let d_fo = Rc::clone(&dispatch);
                    let mut input = TextInput::new(editor.edit_for(field))
                        .label(title)
                        .placeholder(placeholder)
                        .width(None)
                        .height(30.0)
                        .text_style(TextStyle::new(11.5, 400.0).mono().lh(17.0))
                        .on_edit(move |s: &mut S| rm_f(s).editor_mut().edit_for_mut(field))
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            d_ch(s, HostExplorerAction::SyncEditorFromEdits, tx);
                        })
                        .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                            if focused {
                                d_fo(s, HostExplorerAction::FocusEditorField(field), tx);
                            }
                        });
                    if secure {
                        input = input.secure();
                    }
                    col()
                        .key(key)
                        .w_full()
                        .gap(3.0)
                        .child(
                            text(title)
                                .font(TextStyle::new(10.5, 500.0))
                                .color(tokens.fg_secondary),
                        )
                        .child(input.build(&tokens.kit))
                };
                let host_port_row = row()
                    .w_full()
                    .gap(8.0)
                    .child(el().w(0.0).grow(2.5).min_w(0.0).child(make_proxy_input(
                        HOST_EDITOR_PROXY_HOST_FIELD_KEY,
                        "代理主机",
                        "127.0.0.1 或 proxy.corp.internal",
                        HostEditorField::ProxyHost,
                        false,
                    )))
                    .child(el().w(0.0).grow(1.0).min_w(0.0).child(make_proxy_input(
                        HOST_EDITOR_PROXY_PORT_FIELD_KEY,
                        "代理端口",
                        if editor.proxy_mode == HostProxyMode::HttpConnect {
                            "8080"
                        } else {
                            "1080"
                        },
                        HostEditorField::ProxyPort,
                        false,
                    )));
                let pw_placeholder =
                    if editor.has_saved_proxy_password && !editor.clear_proxy_password {
                        "已保存代理密码（留空保持不变）"
                    } else {
                        "可选（加密存储于凭据库）"
                    };
                let cred_row = row()
                    .w_full()
                    .gap(8.0)
                    .child(el().w(0.0).grow(1.0).min_w(0.0).child(make_proxy_input(
                        HOST_EDITOR_PROXY_USER_FIELD_KEY,
                        "代理用户名（可选）",
                        "username",
                        HostEditorField::ProxyUsername,
                        false,
                    )))
                    .child(el().w(0.0).grow(1.0).min_w(0.0).child(make_proxy_input(
                        HOST_EDITOR_PROXY_PASS_FIELD_KEY,
                        "代理密码（可选）",
                        pw_placeholder,
                        HostEditorField::ProxyPassword,
                        true,
                    )));
                proxy_col = proxy_col.child(host_port_row).child(cred_row);
                if editor.has_saved_proxy_password && !editor.clear_proxy_password {
                    let d_clear_pw = Rc::clone(&dispatch);
                    proxy_col = proxy_col.child(
                        row()
                            .w_full()
                            .items_center()
                            .child(
                                text("代理凭据仅加密保存于本地凭据库，不会写入 vard.conf。")
                                    .font(TextStyle::new(10.0, 400.0))
                                    .color(tokens.fg_muted),
                            )
                            .child(spacer())
                            .child(
                                el().key(HOST_EDITOR_PROXY_PASS_CLEAR_BTN_KEY)
                                    .role("button")
                                    .label("清除已保存代理密码")
                                    .px(6.0)
                                    .py(2.0)
                                    .radius(4.0)
                                    .hover_fill(tokens.hover_bg)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        d_clear_pw(
                                            s,
                                            HostExplorerAction::ClearEditorProxyPassword,
                                            tx,
                                        );
                                    })
                                    .child(
                                        text("清除密码")
                                            .font(TextStyle::new(10.0, 500.0))
                                            .color(tokens.err_fg),
                                    ),
                            ),
                    );
                }
            }
            HostProxyMode::ProxyCommand => {
                let rm_pc = Rc::clone(&read_mut);
                let d_pc_ch = Rc::clone(&dispatch);
                let d_pc_fo = Rc::clone(&dispatch);
                proxy_col = proxy_col.child(
                    col()
                        .key(HOST_EDITOR_PROXY_CMD_FIELD_KEY)
                        .w_full()
                        .gap(3.0)
                        .child(
                            text("ProxyCommand 命令（支持 %h / %p / %r）")
                                .font(TextStyle::new(10.5, 500.0))
                                .color(tokens.fg_secondary),
                        )
                        .child(
                            TextInput::new(editor.edit_for(HostEditorField::ProxyCommand))
                                .label("ProxyCommand 命令")
                                .placeholder("例如：cloudflared access ssh --hostname %h")
                                .width(None)
                                .height(30.0)
                                .text_style(TextStyle::new(11.5, 400.0).mono().lh(17.0))
                                .on_edit(move |s: &mut S| {
                                    rm_pc(s)
                                        .editor_mut()
                                        .edit_for_mut(HostEditorField::ProxyCommand)
                                })
                                .on_change(move |s: &mut S, tx: &mut Tx| {
                                    d_pc_ch(s, HostExplorerAction::SyncEditorFromEdits, tx);
                                })
                                .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                                    if focused {
                                        d_pc_fo(
                                            s,
                                            HostExplorerAction::FocusEditorField(
                                                HostEditorField::ProxyCommand,
                                            ),
                                            tx,
                                        );
                                    }
                                })
                                .build(&tokens.kit),
                        ),
                );
            }
        }

        let adv_body = col()
            .key(HOST_EDITOR_ADVANCED_BODY_KEY)
            .w_full()
            .px(10.0)
            .py(10.0)
            .gap(10.0)
            .child(totp_col)
            .child(tmux_col)
            .child(el().w_full().h(1.0).fill(tokens.border_hairline))
            .child(proxy_col)
            .child(el().w_full().h(1.0).fill(tokens.border_hairline))
            .child(toggle_row(
                "host-editor-row-forward-agent",
                HOST_EDITOR_FORWARD_AGENT_TOGGLE_KEY,
                "SSH Agent 转发",
                "仅在可信主机上启用，开启后远端可请求使用本地 SSH Agent 密钥。",
                forward_agent_caption_color,
                editor.forward_agent,
                HostExplorerAction::ToggleEditorForwardAgent,
            ))
            .child(toggle_row(
                "host-editor-row-strict-danger",
                HOST_EDITOR_STRICT_DANGER_TOGGLE_KEY,
                "严格高危命令保护",
                "在全屏交互界面中继续启用高危命令拦截保护。",
                tokens.fg_muted,
                editor.strict_danger_guard,
                HostExplorerAction::ToggleEditorStrictDangerGuard,
            ))
            .child(toggle_row(
                "host-editor-row-auto-expect",
                HOST_EDITOR_AUTO_EXPECT_TOGGLE_KEY,
                "启用受控自动应答",
                "连接该主机时允许执行受控自动应答规则。",
                tokens.fg_muted,
                editor.auto_expect,
                HostExplorerAction::ToggleEditorAutoExpect,
            ))
            .child(toggle_row(
                "host-editor-row-tmux-control",
                HOST_EDITOR_TMUX_CONTROL_TOGGLE_KEY,
                "tmux 控制模式",
                "将远程 tmux 的窗口和窗格映射为 Vard 标签页与分屏。",
                tokens.fg_muted,
                editor.tmux_control_mode,
                HostExplorerAction::ToggleEditorTmuxControlMode,
            ));

        adv_card = adv_card
            .child(el().w_full().h(1.0).fill(tokens.border_hairline))
            .child(adv_body);
    }

    form_body = form_body.child(adv_card);

    if let Some(err) = &editor.validation_error {
        form_body = form_body.child(
            el().key("host-editor-error")
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(err.clone())
                        .font(TextStyle::new(11.5, 500.0).mono())
                        .color(tokens.err_fg),
                ),
        );
    }

    let form_scroll = col()
        .key("host-editor-form-scroll")
        .w_full()
        .shrink()
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(form_body);

    card = card.child(form_scroll).child(
        el().key("host-editor-div-footer")
            .w_full()
            .h(1.0)
            .fill(tokens.border_hairline),
    );

    let d_save = Rc::clone(&dispatch);
    let d_cancel = Rc::clone(&dispatch);
    let mut actions = row()
        .key("host-editor-actions")
        .w_full()
        .px(18.0)
        .py(11.0)
        .gap(8.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .child(spacer());

    if let Some(host_id) = editor.editing_host_id {
        let d_del = Rc::clone(&dispatch);
        actions = actions.child(
            el().key("host-editor-delete-btn")
                .role("button")
                .label("Delete Host")
                .px(11.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .border(1.0, Color::srgb(0xEF4444).alpha(0.4))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_del(s, HostExplorerAction::DeleteHost(host_id), tx);
                })
                .child(
                    text("删除")
                        .font(TextStyle::new(11.5, 500.0))
                        .color(tokens.err_fg),
                ),
        );
    }

    actions = actions
        .child(
            el().key("host-editor-cancel-btn")
                .role("button")
                .label("取消")
                .px(12.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.hover_bg)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_cancel(s, HostExplorerAction::CloseHostEditor, tx);
                })
                .child(
                    text("取消")
                        .font(TextStyle::new(11.5, 500.0))
                        .color(tokens.fg_secondary),
                ),
        )
        .child(
            el().key("host-editor-save-btn")
                .role("button")
                .label("保存主机")
                .px(14.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.btn_primary_bg)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    d_save(s, HostExplorerAction::SaveHostEditor, tx);
                })
                .child(
                    text("保存")
                        .font(TextStyle::new(11.5, 600.0))
                        .color(tokens.btn_primary_fg),
                ),
        );

    let overlay_motion = tokens.kit.motion.overlay;
    let d_scrim = Rc::clone(&dispatch);
    card = card
        .child(actions)
        .transition(Transition::scale(0.96))
        .motion(overlay_motion)
        .modal_tx(false, move |s: &mut S, tx: &mut Tx| {
            d_scrim(s, HostExplorerAction::CloseHostEditor, tx);
        });

    let scrim = el()
        .key("host-editor-scrim")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(Color::srgb(0x000000).alpha(if tokens.dark { 0.56 } else { 0.34 }))
        .transition(Transition::opacity())
        .motion(overlay_motion)
        .a11y_hidden();

    let layer_box = col()
        .key("host-editor-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .py(16.0)
        .px(16.0)
        .items_center()
        .justify_center()
        .child(card);

    overlays.push(scrim);
    overlays.push(layer_box);
    overlays.extend(combobox_overlays);
}

fn build_group_editor_overlay_inner<S: 'static>(
    explorer: &HostExplorerState,
    tokens: &EnvironmentTokens,
    read_mut: &Rc<impl Fn(&mut S) -> &mut HostExplorerState + 'static>,
    dispatch: &Rc<impl Fn(&mut S, HostExplorerAction, &mut Tx) + 'static>,
    overlays: &mut Vec<El>,
) {
    let ge = explorer.group_editor();
    let rm_ge = Rc::clone(read_mut);
    let d_ge_change = Rc::clone(dispatch);
    let d_ge_submit = Rc::clone(dispatch);
    let d_ge_esc = Rc::clone(dispatch);

    let name_input = el().key("host-group-editor-name-input").w_full().child(
        TextInput::new(&ge.name_edit)
            .label("分组名称")
            .placeholder("输入分组名称...")
            .width(None)
            .height(32.0)
            .text_style(TextStyle::new(12.0, 400.0).lh(18.0))
            .on_edit(move |s: &mut S| &mut rm_ge(s).group_editor_mut().name_edit)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                d_ge_change(s, HostExplorerAction::SyncGroupEditorFromEdit, tx);
            })
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                d_ge_submit(s, HostExplorerAction::SaveGroupEditor, tx);
            })
            .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| {
                if ev.key == Key::Escape {
                    d_ge_esc(s, HostExplorerAction::CloseGroupEditor, tx);
                    return true;
                }
                false
            })
            .build(&tokens.kit),
    );

    let mut body = col().w_full().px(18.0).py(14.0).gap(10.0).child(name_input);

    if let Some(err) = &ge.validation_error {
        body = body.child(
            text(err.clone())
                .key("host-group-editor-error")
                .font(TextStyle::new(11.5, 500.0))
                .color(tokens.err_fg),
        );
    }

    let d_cancel = Rc::clone(dispatch);
    let d_save = Rc::clone(dispatch);
    let body_scroll = col()
        .key("host-group-editor-body-scroll")
        .w_full()
        .shrink()
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body);
    let card = col()
        .key(HOST_GROUP_EDITOR_PANEL_KEY)
        .w_full()
        .max_w(420.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(
            row().w_full().px(18.0).py(12.0).items_center().child(
                text("新建 Vault 分组")
                    .font(TextStyle::new(13.5, 600.0))
                    .color(tokens.terminal_fg),
            ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(body_scroll)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .px(18.0)
                .py(10.0)
                .gap(8.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(spacer())
                .child(
                    el().key("host-group-editor-cancel-btn")
                        .role("button")
                        .label("取消")
                        .px(12.0)
                        .py(6.0)
                        .radius(6.0)
                        .fill(tokens.hover_bg)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            d_cancel(s, HostExplorerAction::CloseGroupEditor, tx);
                        })
                        .child(
                            text("取消")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.fg_secondary),
                        ),
                )
                .child(
                    el().key("host-group-editor-save-btn")
                        .role("button")
                        .label("创建分组")
                        .px(14.0)
                        .py(6.0)
                        .radius(6.0)
                        .fill(tokens.btn_primary_bg)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            d_save(s, HostExplorerAction::SaveGroupEditor, tx);
                        })
                        .child(
                            text("创建")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.btn_primary_fg),
                        ),
                ),
        );

    let overlay_motion = tokens.kit.motion.overlay;
    let d_scrim = Rc::clone(dispatch);
    let card = card
        .transition(Transition::scale(0.96))
        .motion(overlay_motion)
        .modal_tx(false, move |s: &mut S, tx: &mut Tx| {
            d_scrim(s, HostExplorerAction::CloseGroupEditor, tx);
        });

    let scrim = el()
        .key("host-group-editor-scrim")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(Color::srgb(0x000000).alpha(if tokens.dark { 0.56 } else { 0.34 }))
        .transition(Transition::opacity())
        .motion(overlay_motion)
        .a11y_hidden();

    let layer_box = col()
        .key("host-group-editor-overlay")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .py(16.0)
        .px(16.0)
        .items_center()
        .justify_center()
        .child(card);

    overlays.push(scrim);
    overlays.push(layer_box);
}
