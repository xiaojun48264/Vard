//! Native secondary OS windows for torn-off workspace **Tabs** (`SharedWindowSpec<DesktopApp>`).
//!
//! Each secondary window shares the single-threaded [`DesktopApp`] state, live `SessionPool`,
//! **Vault** lock state, and 4-phase tick bus (`docs/architecture.md`), while independently
//! deriving its `Environment` visual isolation chrome from its own focused **Pane**.

use app_kernel::{AppCommand, DetachedWindowId, Environment, PaneId, SplitAxis, TabId};
use app_kit::{EnvironmentTokens, icons};
use rune::{
    Color, Cx, El, Ime, KeyEvent, PasteHandler, PointerPress, SharedWindowSpec, TextStyle,
    Titlebar, Tx, col, el, icon, row, spacer, text,
};

use crate::tick::TickInput;
use crate::ui_overlays::{ContextMenuAction, ContextMenuEntry, ContextMenuState};
use crate::{
    DesktopApp, ENV_STATUS_CUE_KEY, build_broadcast_banner, build_environment_warning_bar_for_pane,
    build_environment_warning_stripe, build_split_tree, build_vault_lock_screen, on_ime,
};

pub const DETACHED_WINDOW_SIZE: (f32, f32) = (960.0, 640.0);
pub const DETACHED_WINDOW_MIN_SIZE: (f32, f32) = (480.0, 320.0);
pub const DETACHED_WINDOW_ROOT_KEY: &str = "vard-detached-window-root";
pub const DETACHED_TITLEBAR_KEY: &str = "vard-detached-titlebar";
pub const DETACHED_REATTACH_BTN_KEY: &str = "vard-detached-reattach-btn";
pub const DETACHED_FOOTER_KEY: &str = "vard-detached-footer";

const DETACHED_KEY_PREFIX: &str = "vard-detached-window-";

/// Stable Rune secondary window key for a [`DetachedWindowId`].
pub fn detached_window_key(window_id: DetachedWindowId) -> String {
    format!("{DETACHED_KEY_PREFIX}{}", window_id.0)
}

/// Parses a Rune window key back into a [`DetachedWindowId`], returning `None` for the main window.
pub fn parse_detached_window_key(key: &str) -> Option<DetachedWindowId> {
    key.strip_prefix(DETACHED_KEY_PREFIX)?
        .parse::<u64>()
        .ok()
        .map(DetachedWindowId)
}

/// Builds a Rune [`SharedWindowSpec`] hosting `window_id` as a real native OS secondary window.
pub fn build_detached_window_spec(
    app: &DesktopApp,
    window_id: DetachedWindowId,
) -> Option<SharedWindowSpec<DesktopApp>> {
    let detached = app.app_state.workspace_layout.detached_window(window_id)?;
    let title = detached
        .active_tab()
        .map(|tab| format!("{} — Vard", tab.title))
        .unwrap_or_else(|| "Vard".to_owned());

    let mut spec = SharedWindowSpec::new(
        detached_window_key(window_id),
        title,
        DETACHED_WINDOW_SIZE,
        detached_window_view,
    )
    .min_size(DETACHED_WINDOW_MIN_SIZE)
    .color_scheme(app.app_state.shell_ui.theme_mode.to_color_scheme())
    .titlebar(Titlebar::new(36.0).controls(true).own_frame(true))
    .on_key(detached_on_key)
    .on_key_capture(detached_on_key_capture)
    .on_ime(detached_on_ime)
    .on_focus(detached_on_focus)
    .on_close(detached_on_close);

    if let Some([x, y]) = detached.drop_position
        && x.is_finite()
        && y.is_finite()
    {
        spec = spec.logical_position((f64::from(x), f64::from(y)));
    } else {
        spec = spec.centered();
    }

    Some(spec)
}

/// Focuses `window_id`'s active **Pane** if the global focus currently targets another window.
fn ensure_detached_window_pane_focused(
    app: &mut DesktopApp,
    window_id: DetachedWindowId,
    tx: &mut Tx,
) {
    let Some(target_pane) = app
        .app_state
        .workspace_layout
        .detached_window(window_id)
        .and_then(|w| w.focused_pane_id())
    else {
        return;
    };
    let current_owner = app
        .app_state
        .focused_pane_id()
        .and_then(|pid| app.app_state.workspace_layout.detached_window_for_pane(pid));
    if current_owner != Some(window_id) {
        app.dispatch_input(TickInput::Command(AppCommand::FocusPane(target_pane)), tx);
    }
}

/// Ensures primary-window focus restores keyboard routing to the main window's active **Pane**
/// and updates `AppState::window_focused` for quiet-when-focused completion notifications.
pub fn main_on_focus(app: &mut DesktopApp, focused: bool, tx: &mut Tx) {
    app.dispatch_input(TickInput::WindowFocusChanged(focused), tx);
    if !focused {
        return;
    }
    let current_in_detached = app.app_state.focused_pane_id().is_some_and(|pid| {
        app.app_state
            .workspace_layout
            .detached_window_for_pane(pid)
            .is_some()
    });
    if current_in_detached
        && let Some(main_pane) = app.app_state.workspace_layout.main_focused_pane_id()
    {
        app.dispatch_input(TickInput::Command(AppCommand::FocusPane(main_pane)), tx);
    }
}

fn detached_on_focus(app: &mut DesktopApp, focused: bool, tx: &mut Tx) {
    app.dispatch_input(TickInput::WindowFocusChanged(focused), tx);
    if !focused {
        return;
    }
    if let Some(window_id) = tx.window_key().and_then(parse_detached_window_key) {
        ensure_detached_window_pane_focused(app, window_id, tx);
    }
}

fn detached_on_key(app: &mut DesktopApp, event: &KeyEvent, tx: &mut Tx) -> bool {
    if let Some(window_id) = tx.window_key().and_then(parse_detached_window_key) {
        ensure_detached_window_pane_focused(app, window_id, tx);
    }
    crate::on_key_with_scope(app, event, tx, true)
}

fn detached_on_key_capture(app: &mut DesktopApp, event: &KeyEvent, tx: &mut Tx) -> bool {
    let agent_sign_modal = app.app_state.auth_dialog.is_agent_sign_request_open();
    // Only bypass focused text inputs on Escape for modals actually rendered inside a detached
    // window (`danger_dialog`, `auth_dialog`, `context_menu`) so Escape never silently dismisses
    // an invisible main-window modal.
    let escape_on_detached_modal = event.key == rune::Key::Escape
        && (app.app_state.danger_dialog.is_open()
            || app.app_state.auth_dialog.is_open()
            || app.app_state.shell_ui.context_menu.is_some());
    if tx.text_focused() && !escape_on_detached_modal && !agent_sign_modal {
        return false;
    }
    detached_on_key(app, event, tx)
}

fn detached_on_ime(app: &mut DesktopApp, event: &Ime, tx: &mut Tx) -> bool {
    if let Some(window_id) = tx.window_key().and_then(parse_detached_window_key) {
        ensure_detached_window_pane_focused(app, window_id, tx);
    }
    on_ime(app, event, tx)
}

fn detached_on_close(app: &mut DesktopApp, tx: &mut Tx) {
    let Some(window_id) = tx.window_key().and_then(parse_detached_window_key) else {
        return;
    };
    app.secondary_windows.remove(&window_id);
    // Reattach any remaining live Tabs back into the main workspace in one tick so closing a
    // secondary OS window never silently drops active SSH sessions or partially re-opens it.
    let remaining_tabs: Vec<TabId> = app
        .app_state
        .workspace_layout
        .detached_window(window_id)
        .map(|w| w.tabs.iter().map(|t| t.id).collect())
        .unwrap_or_default();
    if !remaining_tabs.is_empty() {
        app.dispatch_inputs(
            remaining_tabs
                .into_iter()
                .map(|tab_id| TickInput::Command(AppCommand::ReattachTab { window_id, tab_id })),
            tx,
        );
    }
}

fn detached_window_view(app: &DesktopApp, cx: &mut Cx<DesktopApp>) -> El {
    let Some(window_id) = cx.window_key().and_then(parse_detached_window_key) else {
        return el().key("vard-detached-window-missing").w_full().h_full();
    };
    build_detached_window_view(app, window_id, cx)
}

/// Renders the view tree for a detached secondary window (`window_id`).
///
/// Publicly callable so both native [`SharedWindowSpec`] windows and single-window headless
/// integration tests can verify live rendering, per-window `Environment` visual isolation,
/// Vault lock coverage, and one-click `"合并回主窗口"` reattachment deterministically.
pub fn build_detached_window_view(
    app: &DesktopApp,
    window_id: DetachedWindowId,
    cx: &mut Cx<DesktopApp>,
) -> El {
    let system_dark = cx.system_dark();
    let effective_dark = app.app_state.shell_ui.theme_mode.resolve(system_dark);

    let detached = app.app_state.workspace_layout.detached_window(window_id);
    let active_tab = detached.and_then(|w| w.active_tab());
    let focused_pane_id: Option<PaneId> = active_tab.map(|t| t.focused_pane_id);
    let focused_summary = focused_pane_id.and_then(|pid| app.host.summary_for_pane(pid));
    let window_env = focused_summary
        .map(|s| s.environment)
        .unwrap_or(Environment::Dev);
    let tokens = EnvironmentTokens::for_environment(window_env, effective_dark);
    cx.caption_color(tokens.fg_secondary);

    let paste_handler = PasteHandler::new(move |app: &mut DesktopApp, text: &str, tx: &mut Tx| {
        ensure_detached_window_pane_focused(app, window_id, tx);
        app.dispatch_input(TickInput::Paste(text.to_owned()), tx);
    });

    // Vault lock immediately covers every open secondary window, and unlocking restores them.
    if !app.app_state.vault_status.lock_state.is_unlocked() {
        return build_vault_lock_screen(app, cx, &tokens).on_paste_handler(paste_handler);
    }

    let Some(tab) = active_tab else {
        return col()
            .key(DETACHED_WINDOW_ROOT_KEY)
            .w_full()
            .h_full()
            .fill(tokens.surface_bg);
    };

    let tab_id = tab.id;
    let pane_ids = tab.pane_ids();
    let is_split = pane_ids.len() > 1;
    let env_badge = EnvironmentTokens::badge_for(window_env, tokens.dark);
    let target_pane_for_split = tab.focused_pane_id;

    let split_h_btn = el()
        .key("vard-detached-split-h-btn")
        .role("button")
        .label("左右分屏")
        .no_window_drag()
        .size(24.0, 24.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(Color::TRANSPARENT)
        .hover_fill(tokens.hover_bg)
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::Command(AppCommand::SplitPane {
                    pane_id: target_pane_for_split,
                    axis: SplitAxis::Horizontal,
                }),
                tx,
            );
        })
        .child(icon(&icons::SPLIT_GRID, 13.5).color(tokens.fg_secondary));

    let split_v_btn = el()
        .key("vard-detached-split-v-btn")
        .role("button")
        .label("上下分屏")
        .no_window_drag()
        .size(24.0, 24.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(Color::TRANSPARENT)
        .hover_fill(tokens.hover_bg)
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::Command(AppCommand::SplitPane {
                    pane_id: target_pane_for_split,
                    axis: SplitAxis::Vertical,
                }),
                tx,
            );
        })
        .child(icon(&icons::SPLIT_HORIZONTAL, 13.5).color(tokens.fg_secondary));

    let reattach_btn = el()
        .key(DETACHED_REATTACH_BTN_KEY)
        .role("button")
        .label("合并回主窗口")
        .no_window_drag()
        .h(24.0)
        .px(9.0)
        .gap(5.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(tokens.active_bg)
        .border(1.0, tokens.border_strong)
        .hover_fill(tokens.hover_bg)
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            tx.instant();
            app.dispatch_input(
                TickInput::Command(AppCommand::ReattachTab { window_id, tab_id }),
                tx,
            );
        })
        .child(
            text("↩ 合并回主窗口")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.terminal_fg)
                .single_line(),
        );

    let title_label = if is_split {
        format!("{} ({})", tab.title, pane_ids.len())
    } else {
        tab.title.clone()
    };

    let chrome = cx.chrome_insets();
    let titlebar = row()
        .key(DETACHED_TITLEBAR_KEY)
        .w_full()
        .h(36.0)
        .pl(12.0 + chrome.leading)
        .pr(10.0 + chrome.trailing)
        .gap(8.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .window_drag()
        .on_secondary_press(move |app: &mut DesktopApp, p: PointerPress, _tx: &mut Tx| {
            app.app_state.shell_ui.close_all_popovers();
            app.app_state.shell_ui.context_menu = Some(ContextMenuState {
                x: p.x,
                y: p.y,
                items: vec![
                    ContextMenuEntry::Action {
                        label: "合并回主窗口".to_owned(),
                        kbd: None,
                        danger: false,
                        disabled: false,
                        action: ContextMenuAction::ReattachDetachedTab { window_id, tab_id },
                    },
                    ContextMenuEntry::Divider,
                    ContextMenuEntry::Action {
                        label: "左右分屏".to_owned(),
                        kbd: None,
                        danger: false,
                        disabled: false,
                        action: ContextMenuAction::PaneSplitAxis {
                            pane_id: target_pane_for_split,
                            axis: SplitAxis::Horizontal,
                        },
                    },
                    ContextMenuEntry::Action {
                        label: "上下分屏".to_owned(),
                        kbd: None,
                        danger: false,
                        disabled: false,
                        action: ContextMenuAction::PaneSplitAxis {
                            pane_id: target_pane_for_split,
                            axis: SplitAxis::Vertical,
                        },
                    },
                    ContextMenuEntry::Divider,
                    ContextMenuEntry::Action {
                        label: "关闭当前窗格".to_owned(),
                        kbd: None,
                        danger: true,
                        disabled: false,
                        action: ContextMenuAction::PaneClose(target_pane_for_split),
                    },
                ],
            });
        })
        .child(icon(&icons::BRAND_MARK, 14.0).color(tokens.terminal_fg))
        .child(el().size(6.0, 6.0).radius(3.0).fill(env_badge.dot))
        .child(
            text(title_label)
                .font(TextStyle::new(12.0, 600.0).mono())
                .color(tokens.terminal_fg)
                .truncate()
                .shrink(),
        )
        .child(
            el().px(4.5).py(1.0).radius(3.0).fill(env_badge.bg).child(
                text(env_badge.label)
                    .font(TextStyle::new(9.5, 700.0).mono())
                    .color(env_badge.fg),
            ),
        )
        .child(spacer())
        .child(split_h_btn)
        .child(split_v_btn)
        .child(reattach_btn);

    let pane_area = build_split_tree(app, &tab.root, is_split, &tokens);
    let content_area = if app.app_state.is_tab_broadcast_active(tab.id) {
        col()
            .key("detached-broadcast-shell")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .min_w(0.0)
            .child(build_broadcast_banner(app, tab.id, &pane_ids, &tokens))
            .child(
                el().w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .min_w(0.0)
                    .child(pane_area),
            )
    } else {
        el().key("detached-content-slot")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .min_w(0.0)
            .child(pane_area)
    };

    let footer = build_detached_footer(focused_summary, pane_ids.len(), &tokens);

    let mut base = col()
        .key(DETACHED_WINDOW_ROOT_KEY)
        .w_full()
        .h_full()
        .fill(tokens.surface_bg)
        .on_pointer_move_local(|app: &mut DesktopApp, ev, _tx: &mut Tx| {
            app.last_pointer_pos = [ev.x, ev.y];
        });

    if let Some(stripe) = build_environment_warning_stripe(&tokens) {
        base = base.child(stripe);
    }
    base = base
        .child(titlebar)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline));
    if let Some(env_bar) = build_environment_warning_bar_for_pane(app, focused_pane_id, &tokens) {
        base = base.child(env_bar);
    }
    base = base.child(content_area).child(footer);

    let mut overlays = Vec::new();
    let window_owns_focus = app.app_state.focused_pane_id().is_some_and(|pid| {
        app.app_state.workspace_layout.detached_window_for_pane(pid) == Some(window_id)
    });

    if window_owns_focus {
        if !app.app_state.danger_dialog.is_open() {
            let auth_host_label = app
                .app_state
                .auth_dialog
                .active_host_id()
                .map(|hid| app.host.resolve_host_label(hid))
                .or_else(|| focused_summary.map(|s| s.host_label.clone()))
                .unwrap_or_else(|| "SSH 主机".to_owned());
            let auth_env = app
                .app_state
                .auth_dialog
                .active_host_id()
                .map(|hid| app.host.resolve_host_environment(hid))
                .or_else(|| focused_summary.map(|s| s.environment))
                .unwrap_or(app_kernel::Environment::Dev);
            crate::auth_dialog::build_auth_dialog(
                &app.app_state.auth_dialog,
                &auth_host_label,
                auth_env,
                &tokens,
                |app: &mut DesktopApp| &mut app.app_state.auth_dialog,
                |app: &mut DesktopApp, action| {
                    app.dispatch_input_no_tx(TickInput::AuthDialog(action));
                },
                &mut overlays,
            );
        }
        crate::danger_dialog::build_danger_dialog(
            &app.app_state.danger_dialog,
            &tokens,
            |app: &mut DesktopApp, action| {
                app.dispatch_input_no_tx(TickInput::DangerDialog(action));
            },
            &mut overlays,
        );
        if let Some(menu) = app.app_state.shell_ui.context_menu.as_ref() {
            crate::ui_overlays::build_context_menu_overlay(
                menu,
                [DETACHED_WINDOW_SIZE.0, DETACHED_WINDOW_SIZE.1],
                &tokens,
                |app: &mut DesktopApp, action, tx: &mut Tx| {
                    app.execute_context_menu_action(action, tx);
                },
                |app: &mut DesktopApp, _tx: &mut Tx| {
                    app.app_state.shell_ui.context_menu = None;
                    app.app_state.shell_ui.context_menu_tab = None;
                },
                &mut overlays,
            );
        }
    }

    rune_kit::root(base, overlays).on_paste_handler(paste_handler)
}

fn build_detached_footer(
    summary: Option<&app_kernel::PaneSummary>,
    pane_count: usize,
    tokens: &EnvironmentTokens,
) -> El {
    let cue = if let Some(summary) = summary {
        let env_badge = EnvironmentTokens::badge_for(summary.environment, tokens.dark);
        let status_dot = if summary.connected {
            tokens.ok_fg
        } else {
            tokens.err_fg
        };
        let status_text = if summary.connected {
            "已连接"
        } else {
            "已断开"
        };
        row()
            .key(ENV_STATUS_CUE_KEY)
            .role("status")
            .label(format!("当前环境：{}", tokens.status_prompt))
            .gap(6.0)
            .items_center()
            .child(el().size(6.0, 6.0).radius(3.0).fill(env_badge.dot))
            .child(
                text(summary.host_label.clone())
                    .font(TextStyle::new(10.5, 600.0).mono())
                    .color(tokens.terminal_fg),
            )
            .child(
                el().px(4.5).py(1.0).radius(3.0).fill(env_badge.bg).child(
                    text(env_badge.label)
                        .font(TextStyle::new(9.5, 700.0).mono())
                        .color(env_badge.fg),
                ),
            )
            .child(el().size(5.0, 5.0).radius(2.5).fill(status_dot))
            .child(
                text(status_text)
                    .font(TextStyle::new(10.5, 500.0))
                    .color(tokens.fg_muted),
            )
    } else {
        row().key(ENV_STATUS_CUE_KEY).items_center().child(
            text("独立窗口")
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.fg_muted),
        )
    };

    col()
        .w_full()
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .key(DETACHED_FOOTER_KEY)
                .w_full()
                .h(26.0)
                .px(10.0)
                .gap(8.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(cue)
                .child(spacer())
                .child(
                    text(format!("独立窗口 · {pane_count} 窗格"))
                        .font(TextStyle::new(10.0, 500.0).mono())
                        .color(tokens.fg_muted),
                ),
        )
}
