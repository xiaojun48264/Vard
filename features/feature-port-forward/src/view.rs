//! Rune UI view for `feature-port-forward` tailored for the 372px unified right tool drawer
//! matching `ref_04b_drawer_tunnels_dark.png`.

use std::rc::Rc;

use app_kernel::{Environment, TunnelCardProjection, TunnelId, TunnelKind, TunnelStatus};
use app_kit::EnvironmentTokens;
use rune::{Color, El, Key, KeyEvent, ScrollSpec, TextStyle, Tx, col, el, row, spacer, text};
use rune_kit::TextInput;

use crate::{PortForwardAction, PortForwardState, TunnelFormField, format_bytes_compact};

type ActionCallback<S> = Rc<dyn Fn(&mut S, PortForwardAction, &mut Tx)>;
type StateMutCallback<S> = Rc<dyn Fn(&mut S) -> &mut PortForwardState>;

pub const PORT_FORWARD_PANEL_KEY: &str = "vard-port-forward-panel";
pub const PORT_FORWARD_HEADER_KEY: &str = "vard-port-forward-header";
pub const PORT_FORWARD_ADD_BTN_KEY: &str = "vard-port-forward-add-btn";
pub const PORT_FORWARD_FILTER_BTN_KEY: &str = "vard-port-forward-filter-btn";
pub const PORT_FORWARD_LIST_KEY: &str = "vard-port-forward-list";
pub const PORT_FORWARD_FORM_KEY: &str = "vard-port-forward-form";
pub const PORT_FORWARD_FORM_FLOW_PREVIEW_KEY: &str = "vard-tunnel-form-flow-preview";
pub const PORT_FORWARD_FORM_CMD_PREVIEW_KEY: &str = "vard-tunnel-form-cmd-preview";
pub const PORT_FORWARD_FORM_COPY_CMD_BTN_KEY: &str = "vard-tunnel-form-copy-cmd-btn";
pub const PORT_FORWARD_FORM_CONFLICT_WARN_KEY: &str = "vard-tunnel-form-conflict-warn";
pub const PORT_FORWARD_FORM_SAVE_BTN_KEY: &str = "vard-port-forward-form-save-btn";
pub const PORT_FORWARD_FORM_CANCEL_BTN_KEY: &str = "vard-port-forward-form-cancel-btn";

pub fn tunnel_card_key(id: TunnelId) -> String {
    format!("vard-tunnel-card-{}", id.0)
}

pub fn tunnel_kind_badge_key(id: TunnelId) -> String {
    format!("vard-tunnel-kind-{}", id.0)
}

pub fn tunnel_status_badge_key(id: TunnelId) -> String {
    format!("vard-tunnel-status-{}", id.0)
}

pub fn tunnel_toggle_btn_key(id: TunnelId) -> String {
    format!("vard-tunnel-toggle-{}", id.0)
}

pub fn tunnel_edit_btn_key(id: TunnelId) -> String {
    format!("vard-tunnel-edit-{}", id.0)
}

pub fn tunnel_delete_btn_key(id: TunnelId) -> String {
    format!("vard-tunnel-delete-{}", id.0)
}

pub fn tunnel_copy_btn_key(id: TunnelId) -> String {
    format!("vard-tunnel-copy-{}", id.0)
}

pub fn tunnel_traffic_key(id: TunnelId) -> String {
    format!("vard-tunnel-traffic-{}", id.0)
}

/// Builds the Port Forward vertical drawer view matching `vard_design_final.html`.
pub fn build_port_forward_panel<S: 'static>(
    state: &PortForwardState,
    tokens: &EnvironmentTokens,
    get_mut: impl Fn(&mut S) -> &mut PortForwardState + 'static,
    on_action: impl Fn(&mut S, PortForwardAction, &mut Tx) + 'static,
) -> El {
    let get_mut: StateMutCallback<S> = Rc::new(get_mut);
    let on_action: ActionCallback<S> = Rc::new(on_action);

    let header = build_header(state, tokens, Rc::clone(&on_action));

    let mut panel = col()
        .key(PORT_FORWARD_PANEL_KEY)
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(tokens.chrome_bg)
        .clip_soft(0.0)
        .child(header)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline));

    if state.is_form_open() {
        panel = panel
            .child(build_tunnel_form(
                state,
                tokens,
                Rc::clone(&get_mut),
                Rc::clone(&on_action),
            ))
            .child(el().w_full().h(1.0).fill(tokens.border_hairline));
    }

    let cards = state.cards();
    let mut list = col()
        .key(PORT_FORWARD_LIST_KEY)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .px(10.0)
        .py(10.0)
        .gap(8.0)
        .scroll(ScrollSpec::default());

    if cards.is_empty() {
        list = list.child(
            el().key("vard-tunnel-empty")
                .w_full()
                .px(12.0)
                .py(24.0)
                .items_center()
                .justify_center()
                .child(
                    text("暂无隧道")
                        .font(TextStyle::new(11.5, 400.0))
                        .color(tokens.fg_muted),
                ),
        );
    } else {
        for card in &cards {
            let copied = state.copied_tunnel_id() == Some(card.spec.id);
            list = list.child(build_tunnel_card(
                card,
                copied,
                tokens,
                Rc::clone(&on_action),
            ));
        }
    }

    panel.child(list)
}

fn build_header<S: 'static>(
    state: &PortForwardState,
    tokens: &EnvironmentTokens,
    on_action: ActionCallback<S>,
) -> El {
    let filter_only = state.filter_focused_host_only();

    let on_filter = Rc::clone(&on_action);
    let filter_btn = el()
        .key(PORT_FORWARD_FILTER_BTN_KEY)
        .role("button")
        .label("仅显示当前主机隧道")
        .px(8.0)
        .py(3.5)
        .radius(5.0)
        .fill(if filter_only {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_filter(s, PortForwardAction::ToggleHostFilter, tx);
        })
        .child(
            text(if filter_only {
                "当前主机"
            } else {
                "全部主机"
            })
            .font(TextStyle::new(11.0, 400.0))
            .color(if filter_only {
                tokens.terminal_fg
            } else {
                tokens.fg_muted
            })
            .single_line(),
        );

    let on_add = Rc::clone(&on_action);
    let add_btn = el()
        .key(PORT_FORWARD_ADD_BTN_KEY)
        .role("button")
        .label("新建隧道")
        .px(9.0)
        .py(4.0)
        .radius(5.0)
        .fill(tokens.active_bg)
        .border(1.0, tokens.border_strong)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_add(s, PortForwardAction::OpenCreateForm, tx);
        })
        .child(
            text(if state.is_form_open() {
                "收起表单"
            } else {
                "+ 新建隧道"
            })
            .font(TextStyle::new(11.0, 500.0))
            .color(tokens.terminal_fg)
            .single_line(),
        );

    row()
        .key(PORT_FORWARD_HEADER_KEY)
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(8.0)
        .items_center()
        .child(filter_btn)
        .child(spacer())
        .child(add_btn)
}

fn build_tunnel_card<S: 'static>(
    card: &TunnelCardProjection,
    copied: bool,
    tokens: &EnvironmentTokens,
    on_action: ActionCallback<S>,
) -> El {
    let tid = card.spec.id;
    let is_on = card.status.is_running_or_starting();
    let is_err = matches!(card.status, TunnelStatus::Error(_));
    let stg = EnvironmentTokens::badge_for(Environment::Staging, tokens.dark);

    let kind_badge = el()
        .key(tunnel_kind_badge_key(tid))
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(tokens.hover_bg)
        .child(
            text(card.spec.kind.flag())
                .font(TextStyle::new(10.0, 600.0).mono())
                .color(tokens.fg_secondary)
                .single_line(),
        );

    let (status_bg, status_fg) = status_badge_colors(&card.status, tokens);
    let status_badge = el()
        .key(tunnel_status_badge_key(tid))
        .px(5.0)
        .py(1.5)
        .radius(3.0)
        .fill(status_bg)
        .child(
            text(status_badge_label(&card.status))
                .font(TextStyle::new(9.5, 600.0))
                .color(status_fg)
                .single_line(),
        );

    let on_toggle = Rc::clone(&on_action);
    let toggle_switch = app_kit::square_switch(is_on, tokens)
        .key(tunnel_toggle_btn_key(tid))
        .label(if is_on {
            "停止隧道"
        } else {
            "启动隧道"
        })
        .hide_label()
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            on_toggle(s, PortForwardAction::ToggleTunnel(tid), tx);
        })
        .build(&tokens.kit);

    let on_edit = Rc::clone(&on_action);
    let edit_btn = el()
        .key(tunnel_edit_btn_key(tid))
        .role("button")
        .label("编辑隧道")
        .px(4.0)
        .py(2.0)
        .radius(4.0)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_edit(s, PortForwardAction::OpenEditForm(tid), tx);
        })
        .child(rune::icon(&app_kit::icons::EDIT, 11.0).color(tokens.fg_muted));

    let on_delete = Rc::clone(&on_action);
    let delete_btn = el()
        .key(tunnel_delete_btn_key(tid))
        .role("button")
        .label("删除隧道")
        .px(4.0)
        .py(2.0)
        .radius(4.0)
        .hover_fill(tokens.err_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_delete(s, PortForwardAction::DeleteTunnel(tid), tx);
        })
        .child(rune::icon(&app_kit::icons::CLOSE, 10.5).color(tokens.fg_muted));

    let endpoint = card.spec.endpoint_summary(card.effective_bind_port);
    let traffic_text = if is_on {
        format!(
            "↑{} ↓{} · {} 连接",
            format_bytes_compact(card.traffic.bytes_tx),
            format_bytes_compact(card.traffic.bytes_rx),
            card.traffic.active_connections,
        )
    } else {
        "已停止".to_owned()
    };

    let mut top_row = row()
        .w_full()
        .gap(6.0)
        .items_center()
        .child(kind_badge)
        .child(
            text(card.spec.name.clone())
                .font(TextStyle::new(12.0, 500.0))
                .color(tokens.terminal_fg)
                .truncate()
                .grow(1.0)
                .shrink(),
        );
    if is_err {
        top_row = top_row
            .child(status_badge)
            .child(edit_btn)
            .child(delete_btn)
            .child(toggle_switch);
    } else {
        top_row = top_row
            .child(edit_btn)
            .child(delete_btn)
            .child(el().key(tunnel_status_badge_key(tid)).child(toggle_switch));
    }

    let on_copy = Rc::clone(&on_action);
    let copy_btn = el()
        .key(tunnel_copy_btn_key(tid))
        .role("button")
        .label("复制隧道地址")
        .px(5.0)
        .py(1.5)
        .radius(4.0)
        .fill(if copied {
            tokens.ok_bg
        } else {
            tokens.chrome_bg
        })
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_copy(s, PortForwardAction::CopyTunnelEndpoint(tid), tx);
        })
        .child(
            text(if copied { "已复制" } else { "复制" })
                .font(TextStyle::new(9.5, 500.0))
                .color(if copied {
                    tokens.ok_fg
                } else {
                    tokens.fg_secondary
                })
                .single_line(),
        );

    let endpoint_row = row()
        .w_full()
        .gap(6.0)
        .items_center()
        .child(
            text(endpoint)
                .font(TextStyle::new(11.0, 400.0).mono())
                .color(tokens.fg_secondary)
                .truncate()
                .grow(1.0)
                .shrink(),
        )
        .child(copy_btn);

    let meta_row = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(
            text(format!("via {}", card.host_label))
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(tokens.fg_muted)
                .truncate()
                .grow(1.0)
                .shrink(),
        )
        .child(
            el().key(tunnel_traffic_key(tid)).child(
                text(traffic_text)
                    .font(TextStyle::new(10.5, 400.0).mono())
                    .color(tokens.fg_muted)
                    .single_line(),
            ),
        );

    let mut card_col = col()
        .key(tunnel_card_key(tid))
        .w_full()
        .px(11.0)
        .py(10.0)
        .gap(5.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(
            1.0,
            if is_err {
                stg.dot
            } else {
                tokens.border_hairline
            },
        )
        .clip_soft(8.0)
        .child(top_row)
        .child(endpoint_row)
        .child(meta_row);

    if let TunnelStatus::Error(ref reason) = card.status {
        card_col = card_col.child(
            text(format!("错误：{reason}"))
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(tokens.err_fg)
                .truncate(),
        );
    }

    card_col
}

fn build_tunnel_form<S: 'static>(
    state: &PortForwardState,
    tokens: &EnvironmentTokens,
    get_mut: StateMutCallback<S>,
    on_action: ActionCallback<S>,
) -> El {
    let ed = state.editor();

    let kind_pills = row()
        .gap(4.0)
        .items_center()
        .child(kind_pill(
            TunnelKind::Local,
            ed.kind == TunnelKind::Local,
            tokens,
            Rc::clone(&on_action),
        ))
        .child(kind_pill(
            TunnelKind::Remote,
            ed.kind == TunnelKind::Remote,
            tokens,
            Rc::clone(&on_action),
        ))
        .child(kind_pill(
            TunnelKind::Dynamic,
            ed.kind == TunnelKind::Dynamic,
            tokens,
            Rc::clone(&on_action),
        ));

    let on_auto = Rc::clone(&on_action);
    let auto_switch = app_kit::square_switch(ed.auto_start, tokens)
        .key("vard-tunnel-form-autostart")
        .label("切换自动启动")
        .hide_label()
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            on_auto(s, PortForwardAction::ToggleFormAutoStart, tx);
        })
        .build(&tokens.kit);
    let auto_btn = row()
        .gap(5.0)
        .items_center()
        .child(
            text("自动启动")
                .font(TextStyle::new(10.0, 500.0))
                .color(if ed.auto_start {
                    tokens.terminal_fg
                } else {
                    tokens.fg_muted
                })
                .single_line(),
        )
        .child(auto_switch);

    let on_save = Rc::clone(&on_action);
    let save_btn = el()
        .key(PORT_FORWARD_FORM_SAVE_BTN_KEY)
        .role("button")
        .label("保存隧道")
        .px(10.0)
        .py(4.5)
        .radius(5.0)
        .fill(tokens.btn_primary_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_save(s, PortForwardAction::SubmitForm, tx);
        })
        .child(
            text(if ed.editing_id.is_some() {
                "保存修改"
            } else {
                "保存并启动"
            })
            .font(TextStyle::new(11.0, 600.0))
            .color(tokens.btn_primary_fg)
            .single_line(),
        );

    let on_cancel = Rc::clone(&on_action);
    let cancel_btn = el()
        .key(PORT_FORWARD_FORM_CANCEL_BTN_KEY)
        .role("button")
        .label("取消")
        .px(8.0)
        .py(4.5)
        .radius(5.0)
        .fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_cancel(s, PortForwardAction::CancelForm, tx);
        })
        .child(
            text("取消")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary)
                .single_line(),
        );

    let row1 = row().w_full().gap(6.0).child(form_field_box(
        "Name",
        "名称",
        ed.edit_for(TunnelFormField::Name),
        TunnelFormField::Name,
        tokens,
        Rc::clone(&get_mut),
        Rc::clone(&on_action),
    ));

    let row2 = row()
        .w_full()
        .gap(6.0)
        .child(form_field_box(
            "Bind",
            "监听",
            ed.edit_for(TunnelFormField::BindAddr),
            TunnelFormField::BindAddr,
            tokens,
            Rc::clone(&get_mut),
            Rc::clone(&on_action),
        ))
        .child(form_field_box(
            "Port",
            "端口",
            ed.edit_for(TunnelFormField::BindPort),
            TunnelFormField::BindPort,
            tokens,
            Rc::clone(&get_mut),
            Rc::clone(&on_action),
        ));

    let mut form = col()
        .key(PORT_FORWARD_FORM_KEY)
        .w_full()
        .px(10.0)
        .py(10.0)
        .gap(6.0)
        .fill(tokens.surface_bg)
        .child(
            row()
                .w_full()
                .gap(6.0)
                .items_center()
                .child(kind_pills)
                .child(spacer())
                .child(auto_btn),
        )
        .child(row1)
        .child(row2);

    if ed.kind.requires_target() {
        form = form.child(
            row()
                .w_full()
                .gap(6.0)
                .child(form_field_box(
                    "Target",
                    "目标",
                    ed.edit_for(TunnelFormField::TargetHost),
                    TunnelFormField::TargetHost,
                    tokens,
                    Rc::clone(&get_mut),
                    Rc::clone(&on_action),
                ))
                .child(form_field_box(
                    "TPort",
                    "目标端口",
                    ed.edit_for(TunnelFormField::TargetPort),
                    TunnelFormField::TargetPort,
                    tokens,
                    Rc::clone(&get_mut),
                    Rc::clone(&on_action),
                )),
        );
    }

    let on_copy_cmd = Rc::clone(&on_action);
    let copy_cmd_label = if state.form_command_copied() {
        "已复制"
    } else {
        "复制命令"
    };
    let copy_cmd_btn = el()
        .key(PORT_FORWARD_FORM_COPY_CMD_BTN_KEY)
        .role("button")
        .label("复制等效转发命令")
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(tokens.hover_bg)
        .hover_fill(tokens.active_bg)
        .border(1.0, tokens.border_hairline)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_copy_cmd(s, PortForwardAction::CopyFormProxyCommand, tx);
        })
        .child(
            text(copy_cmd_label)
                .font(TextStyle::new(9.5, 500.0))
                .color(tokens.terminal_fg)
                .single_line(),
        );

    let cmd_preview_row = row()
        .key(PORT_FORWARD_FORM_CMD_PREVIEW_KEY)
        .w_full()
        .gap(6.0)
        .items_center()
        .child(
            text(state.editor_tunnel_command_preview())
                .font(TextStyle::new(9.5, 500.0).mono())
                .color(tokens.fg_muted)
                .grow(1.0)
                .truncate(),
        )
        .child(copy_cmd_btn);

    let flow_preview = col()
        .key(PORT_FORWARD_FORM_FLOW_PREVIEW_KEY)
        .w_full()
        .px(8.0)
        .py(6.0)
        .gap(3.0)
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            text(ed.flow_preview())
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(tokens.terminal_fg)
                .w_full()
                .wrap(),
        )
        .child(
            text(ed.mode_hint())
                .font(TextStyle::new(9.5, 400.0))
                .color(tokens.fg_muted)
                .w_full()
                .wrap(),
        )
        .child(cmd_preview_row);

    form = form.child(flow_preview);

    if let Some(warn) = state.editor_local_port_conflict() {
        form = form.child(
            el().key(PORT_FORWARD_FORM_CONFLICT_WARN_KEY)
                .w_full()
                .px(8.0)
                .py(5.0)
                .radius(5.0)
                .fill(tokens.warn_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text(warn)
                        .font(TextStyle::new(10.0, 500.0))
                        .color(tokens.warn_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    if let Some(ref err) = ed.validation_error {
        form = form.child(
            text(err.clone())
                .font(TextStyle::new(10.5, 500.0).mono())
                .color(tokens.err_fg)
                .truncate(),
        );
    }

    form.child(
        row()
            .w_full()
            .gap(6.0)
            .items_center()
            .child(spacer())
            .child(cancel_btn)
            .child(save_btn),
    )
}

fn kind_pill<S: 'static>(
    kind: TunnelKind,
    selected: bool,
    tokens: &EnvironmentTokens,
    on_action: ActionCallback<S>,
) -> El {
    el().key(format!("vard-tunnel-form-kind-{}", kind.flag()))
        .role("button")
        .label(format!("选择 {} {}", kind.flag(), kind.short_label()))
        .px(7.0)
        .py(3.0)
        .radius(4.0)
        .fill(if selected {
            tokens.active_bg
        } else {
            tokens.chrome_bg
        })
        .border(
            1.0,
            if selected {
                tokens.border_strong
            } else {
                tokens.border_hairline
            },
        )
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_action(s, PortForwardAction::SetFormKind(kind), tx);
        })
        .child(
            text(format!("{} {}", kind.flag(), kind.short_label()))
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(if selected {
                    tokens.terminal_fg
                } else {
                    tokens.fg_muted
                })
                .single_line(),
        )
}

#[allow(clippy::too_many_arguments)]
fn form_field_box<S: 'static>(
    key_suffix: &'static str,
    label: &'static str,
    edit: &rune::TextEdit,
    field: TunnelFormField,
    tokens: &EnvironmentTokens,
    get_mut: StateMutCallback<S>,
    on_action: ActionCallback<S>,
) -> El {
    let act_change = Rc::clone(&on_action);
    let act_focus = Rc::clone(&on_action);
    let act_submit = Rc::clone(&on_action);
    let act_esc = Rc::clone(&on_action);
    el().key(format!("vard-tunnel-field-{key_suffix}"))
        .w(0.0)
        .grow(1.0)
        .min_w(0.0)
        .child(
            TextInput::new(edit)
                .label(format!("编辑{label}"))
                .placeholder(format!("{label}..."))
                .width(None)
                .height(28.0)
                .text_style(TextStyle::new(10.5, 400.0).mono().lh(15.0))
                .on_edit(move |s: &mut S| get_mut(s).editor_mut().edit_for_mut(field))
                .on_change(move |s: &mut S, tx: &mut Tx| {
                    act_change(s, PortForwardAction::SyncFormFromEdits, tx);
                })
                .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                    if focused {
                        act_focus(s, PortForwardAction::FocusFormField(field), tx);
                    }
                })
                .on_submit(move |s: &mut S, tx: &mut Tx| {
                    act_submit(s, PortForwardAction::SubmitForm, tx);
                })
                .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| {
                    if ev.key == Key::Escape {
                        act_esc(s, PortForwardAction::CancelForm, tx);
                        return true;
                    }
                    false
                })
                .build(&tokens.kit),
        )
}

fn status_badge_label(status: &TunnelStatus) -> &'static str {
    match status {
        TunnelStatus::Active => "运行中",
        TunnelStatus::Starting => "启动中",
        TunnelStatus::Stopped => "已停止",
        TunnelStatus::Error(_) => "异常",
    }
}

fn status_badge_colors(status: &TunnelStatus, tokens: &EnvironmentTokens) -> (Color, Color) {
    match status {
        TunnelStatus::Active => (tokens.ok_bg, tokens.ok_fg),
        TunnelStatus::Starting => (tokens.warn_bg, tokens.warn_fg),
        TunnelStatus::Stopped => (tokens.chrome_bg, tokens.fg_muted),
        TunnelStatus::Error(_) => (tokens.err_bg, tokens.err_fg),
    }
}
