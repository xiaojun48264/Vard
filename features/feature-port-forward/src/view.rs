//! Rune UI view for `feature-port-forward`: Tunnel card list (`-L`/`-R`/`-D` badge, endpoints,
//! status badge, live TX/RX byte counters & active connections, Start/Stop switch, Edit, Delete)
//! and inline `+ Tunnel` creation/edit form.

use std::rc::Rc;

use app_kernel::{TunnelCardProjection, TunnelId, TunnelKind, TunnelStatus};
use app_kit::EnvironmentTokens;
use rune::{Color, El, TextStyle, Tx, col, el, row, text};

use crate::{PortForwardAction, PortForwardState, TunnelFormField, format_bytes_compact};

type ActionCallback<S> = Rc<dyn Fn(&mut S, PortForwardAction, &mut Tx)>;

pub const PORT_FORWARD_PANEL_KEY: &str = "vard-port-forward-panel";
pub const PORT_FORWARD_HEADER_KEY: &str = "vard-port-forward-header";
pub const PORT_FORWARD_ADD_BTN_KEY: &str = "vard-port-forward-add-btn";
pub const PORT_FORWARD_FILTER_BTN_KEY: &str = "vard-port-forward-filter-btn";
pub const PORT_FORWARD_LIST_KEY: &str = "vard-port-forward-list";
pub const PORT_FORWARD_FORM_KEY: &str = "vard-port-forward-form";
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

pub fn tunnel_traffic_key(id: TunnelId) -> String {
    format!("vard-tunnel-traffic-{}", id.0)
}

/// Builds the Port Forward panel containing the header toolbar, optional inline `+ Tunnel` form,
/// and live Tunnel cards.
pub fn build_port_forward_panel<S: 'static>(
    state: &PortForwardState,
    tokens: &EnvironmentTokens,
    on_action: impl Fn(&mut S, PortForwardAction, &mut Tx) + 'static,
) -> El {
    let on_action: ActionCallback<S> = Rc::new(on_action);

    let header = build_header(state, tokens, Rc::clone(&on_action));

    let mut panel = col()
        .key(PORT_FORWARD_PANEL_KEY)
        .w_full()
        .px(8.0)
        .py(6.0)
        .gap(6.0)
        .radius(6.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.45))
        .clip_soft(6.0)
        .child(header);

    if state.is_form_open() {
        panel = panel.child(build_tunnel_form(state, tokens, Rc::clone(&on_action)));
    }

    let cards = state.cards();
    let mut list = col()
        .key(PORT_FORWARD_LIST_KEY)
        .w_full()
        .gap(5.0)
        .clip_soft(4.0);

    if cards.is_empty() {
        list = list.child(
            el().key("vard-tunnel-empty")
                .w_full()
                .px(8.0)
                .py(8.0)
                .radius(5.0)
                .fill(tokens.surface_bg)
                .child(
                    text("No tunnels configured yet. Click + Tunnel to add a -L, -R, or -D rule.")
                        .font(TextStyle::new(11.0, 400.0))
                        .color(tokens.status_fg)
                        .single_line(),
                ),
        );
    } else {
        for card in &cards {
            list = list.child(build_tunnel_card(card, tokens, Rc::clone(&on_action)));
        }
    }

    panel.child(list)
}

fn build_header<S: 'static>(
    state: &PortForwardState,
    tokens: &EnvironmentTokens,
    on_action: ActionCallback<S>,
) -> El {
    let active = state.active_tunnel_count();
    let total = state.total_tunnel_count();
    let filter_only = state.filter_focused_host_only();

    let on_filter = Rc::clone(&on_action);
    let filter_btn = el()
        .key(PORT_FORWARD_FILTER_BTN_KEY)
        .role("button")
        .label("Filter by Focused Host")
        .px(7.0)
        .py(3.0)
        .radius(4.0)
        .fill(if filter_only {
            tokens.badge_bg
        } else {
            tokens.surface_bg
        })
        .border(1.0, tokens.accent_border.alpha(0.45))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_filter(s, PortForwardAction::ToggleHostFilter, tx);
        })
        .child(
            text(if filter_only {
                "Host: Focused"
            } else {
                "Host: All"
            })
            .font(TextStyle::new(10.5, 600.0).mono())
            .color(if filter_only {
                tokens.badge_fg
            } else {
                tokens.status_fg
            })
            .single_line(),
        );

    let on_add = Rc::clone(&on_action);
    let add_btn = el()
        .key(PORT_FORWARD_ADD_BTN_KEY)
        .role("button")
        .label("Add Tunnel")
        .px(8.0)
        .py(3.0)
        .radius(4.0)
        .fill(tokens.badge_bg)
        .border(1.0, tokens.accent_border.alpha(0.6))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_add(s, PortForwardAction::OpenCreateForm, tx);
        })
        .child(
            text("+ Tunnel")
                .font(TextStyle::new(10.5, 700.0).mono())
                .color(tokens.badge_fg)
                .single_line(),
        );

    row()
        .key(PORT_FORWARD_HEADER_KEY)
        .w_full()
        .h(24.0)
        .gap(8.0)
        .items_center()
        .child(
            text("Port Forwarding")
                .font(TextStyle::new(11.5, 700.0))
                .color(tokens.terminal_fg)
                .single_line(),
        )
        .child(
            el().px(6.0)
                .py(2.0)
                .radius(4.0)
                .fill(tokens.surface_bg)
                .child(
                    text(format!("{active}/{total} active"))
                        .font(TextStyle::new(10.0, 600.0).mono())
                        .color(tokens.status_fg)
                        .single_line(),
                ),
        )
        .child(el().grow(1.0).min_w(0.0))
        .child(filter_btn)
        .child(add_btn)
}

fn build_tunnel_card<S: 'static>(
    card: &TunnelCardProjection,
    tokens: &EnvironmentTokens,
    on_action: ActionCallback<S>,
) -> El {
    let tid = card.spec.id;
    let (kind_bg, kind_fg) = kind_badge_colors(card.spec.kind);
    let (status_bg, status_fg) = status_badge_colors(&card.status, tokens);
    let is_on = card.status.is_running_or_starting();

    let kind_badge = el()
        .key(tunnel_kind_badge_key(tid))
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(kind_bg)
        .child(
            text(card.spec.kind.flag())
                .font(TextStyle::new(10.0, 700.0).mono())
                .color(kind_fg)
                .single_line(),
        );

    let status_badge = el()
        .key(tunnel_status_badge_key(tid))
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(status_bg)
        .child(
            text(card.status.short_label())
                .font(TextStyle::new(10.0, 700.0).mono())
                .color(status_fg)
                .single_line(),
        );

    let on_toggle = Rc::clone(&on_action);
    let toggle_btn = el()
        .key(tunnel_toggle_btn_key(tid))
        .role("button")
        .label(if is_on { "Stop Tunnel" } else { "Start Tunnel" })
        .px(8.0)
        .py(3.0)
        .radius(4.0)
        .fill(if is_on {
            Color::srgb(0x14532D)
        } else {
            tokens.header_bg
        })
        .border(1.0, tokens.accent_border.alpha(0.5))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_toggle(s, PortForwardAction::ToggleTunnel(tid), tx);
        })
        .child(
            text(if is_on { "Stop" } else { "Start" })
                .font(TextStyle::new(10.5, 600.0).mono())
                .color(if is_on {
                    Color::srgb(0x86EFAC)
                } else {
                    tokens.terminal_fg
                })
                .single_line(),
        );

    let on_edit = Rc::clone(&on_action);
    let edit_btn = el()
        .key(tunnel_edit_btn_key(tid))
        .role("button")
        .label("Edit Tunnel")
        .px(6.0)
        .py(3.0)
        .radius(4.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.35))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_edit(s, PortForwardAction::OpenEditForm(tid), tx);
        })
        .child(
            text("Edit")
                .font(TextStyle::new(10.0, 600.0).mono())
                .color(tokens.status_fg)
                .single_line(),
        );

    let on_delete = Rc::clone(&on_action);
    let delete_btn = el()
        .key(tunnel_delete_btn_key(tid))
        .role("button")
        .label("Delete Tunnel")
        .px(6.0)
        .py(3.0)
        .radius(4.0)
        .fill(tokens.header_bg)
        .border(1.0, Color::srgb(0x7F1D1D))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_delete(s, PortForwardAction::DeleteTunnel(tid), tx);
        })
        .child(
            text("Del")
                .font(TextStyle::new(10.0, 600.0).mono())
                .color(Color::srgb(0xFCA5A5))
                .single_line(),
        );

    let endpoint = card.spec.endpoint_summary(card.effective_bind_port);
    let traffic_text = format!(
        "TX {} · RX {} · {} conn",
        format_bytes_compact(card.traffic.bytes_tx),
        format_bytes_compact(card.traffic.bytes_rx),
        card.traffic.active_connections,
    );

    let top_row = row()
        .w_full()
        .gap(6.0)
        .items_center()
        .child(kind_badge)
        .child(
            text(card.spec.name.clone())
                .font(TextStyle::new(11.5, 600.0))
                .color(tokens.terminal_fg)
                .single_line(),
        )
        .child(
            text(format!("@ {}", card.host_label))
                .font(TextStyle::new(10.5, 500.0).mono())
                .color(tokens.status_fg)
                .single_line(),
        )
        .child(status_badge)
        .child(el().grow(1.0).min_w(0.0))
        .child(toggle_btn)
        .child(edit_btn)
        .child(delete_btn);

    let detail_row = row()
        .w_full()
        .gap(10.0)
        .items_center()
        .child(
            el().w(0.0).grow(1.0).min_w(0.0).clip_soft(0.0).child(
                text(endpoint)
                    .font(TextStyle::new(10.5, 500.0).mono())
                    .color(tokens.terminal_fg)
                    .single_line(),
            ),
        )
        .child(
            el().key(tunnel_traffic_key(tid)).child(
                text(traffic_text)
                    .font(TextStyle::new(10.0, 500.0).mono())
                    .color(tokens.status_fg)
                    .single_line(),
            ),
        );

    let mut card_col = col()
        .key(tunnel_card_key(tid))
        .w_full()
        .px(8.0)
        .py(6.0)
        .gap(4.0)
        .radius(5.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.accent_border.alpha(0.3))
        .clip_soft(5.0)
        .child(top_row)
        .child(detail_row);

    if let TunnelStatus::Error(ref reason) = card.status {
        card_col = card_col.child(
            text(format!("Error: {reason}"))
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(Color::srgb(0xFCA5A5))
                .single_line(),
        );
    }

    card_col
}

fn build_tunnel_form<S: 'static>(
    state: &PortForwardState,
    tokens: &EnvironmentTokens,
    on_action: ActionCallback<S>,
) -> El {
    let ed = state.editor();
    let title = if ed.editing_id.is_some() {
        "Edit Tunnel"
    } else {
        "New Tunnel"
    };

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
    let auto_btn = el()
        .key("vard-tunnel-form-autostart")
        .role("button")
        .label("Toggle Auto-Start")
        .px(6.0)
        .py(3.0)
        .radius(4.0)
        .fill(if ed.auto_start {
            tokens.badge_bg
        } else {
            tokens.header_bg
        })
        .border(1.0, tokens.accent_border.alpha(0.4))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_auto(s, PortForwardAction::ToggleFormAutoStart, tx);
        })
        .child(
            text(if ed.auto_start {
                "Auto: ON"
            } else {
                "Auto: OFF"
            })
            .font(TextStyle::new(10.0, 600.0).mono())
            .color(if ed.auto_start {
                tokens.badge_fg
            } else {
                tokens.status_fg
            })
            .single_line(),
        );

    let on_save = Rc::clone(&on_action);
    let save_btn = el()
        .key(PORT_FORWARD_FORM_SAVE_BTN_KEY)
        .role("button")
        .label("Save Tunnel")
        .px(8.0)
        .py(3.0)
        .radius(4.0)
        .fill(Color::srgb(0x14532D))
        .border(1.0, Color::srgb(0x22C55E))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_save(s, PortForwardAction::SubmitForm, tx);
        })
        .child(
            text("Save")
                .font(TextStyle::new(10.5, 700.0).mono())
                .color(Color::srgb(0x86EFAC))
                .single_line(),
        );

    let on_cancel = Rc::clone(&on_action);
    let cancel_btn = el()
        .key(PORT_FORWARD_FORM_CANCEL_BTN_KEY)
        .role("button")
        .label("Cancel Tunnel Form")
        .px(7.0)
        .py(3.0)
        .radius(4.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.35))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_cancel(s, PortForwardAction::CancelForm, tx);
        })
        .child(
            text("Cancel")
                .font(TextStyle::new(10.5, 600.0).mono())
                .color(tokens.status_fg)
                .single_line(),
        );

    let mut fields = row()
        .w_full()
        .gap(6.0)
        .items_center()
        .child(form_field_box(
            "Name",
            &ed.name,
            TunnelFormField::Name,
            ed.active_field == TunnelFormField::Name,
            tokens,
            Rc::clone(&on_action),
        ))
        .child(form_field_box(
            "Bind Addr",
            &ed.bind_addr,
            TunnelFormField::BindAddr,
            ed.active_field == TunnelFormField::BindAddr,
            tokens,
            Rc::clone(&on_action),
        ))
        .child(form_field_box(
            "Bind Port",
            &ed.bind_port,
            TunnelFormField::BindPort,
            ed.active_field == TunnelFormField::BindPort,
            tokens,
            Rc::clone(&on_action),
        ));

    if ed.kind.requires_target() {
        fields = fields
            .child(form_field_box(
                "Target Host",
                &ed.target_host,
                TunnelFormField::TargetHost,
                ed.active_field == TunnelFormField::TargetHost,
                tokens,
                Rc::clone(&on_action),
            ))
            .child(form_field_box(
                "Target Port",
                &ed.target_port,
                TunnelFormField::TargetPort,
                ed.active_field == TunnelFormField::TargetPort,
                tokens,
                Rc::clone(&on_action),
            ));
    }

    let mut form = col()
        .key(PORT_FORWARD_FORM_KEY)
        .w_full()
        .px(8.0)
        .py(6.0)
        .gap(6.0)
        .radius(5.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.accent_border.alpha(0.55))
        .clip_soft(5.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    text(title)
                        .font(TextStyle::new(11.0, 700.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                )
                .child(kind_pills)
                .child(el().grow(1.0).min_w(0.0))
                .child(auto_btn)
                .child(save_btn)
                .child(cancel_btn),
        )
        .child(fields);

    if let Some(ref err) = ed.validation_error {
        form = form.child(
            text(err.clone())
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(Color::srgb(0xFCA5A5))
                .single_line(),
        );
    }

    form
}

fn kind_pill<S: 'static>(
    kind: TunnelKind,
    selected: bool,
    tokens: &EnvironmentTokens,
    on_action: ActionCallback<S>,
) -> El {
    let (bg, fg) = if selected {
        kind_badge_colors(kind)
    } else {
        (tokens.header_bg, tokens.status_fg)
    };
    el().key(format!("vard-tunnel-form-kind-{}", kind.flag()))
        .role("button")
        .label(format!("Select {} {}", kind.flag(), kind.short_label()))
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(bg)
        .border(
            1.0,
            tokens.accent_border.alpha(if selected { 0.7 } else { 0.3 }),
        )
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_action(s, PortForwardAction::SetFormKind(kind), tx);
        })
        .child(
            text(format!("{} {}", kind.flag(), kind.short_label()))
                .font(TextStyle::new(10.0, 600.0).mono())
                .color(fg)
                .single_line(),
        )
}

fn form_field_box<S: 'static>(
    label: &'static str,
    value: &str,
    field: TunnelFormField,
    active: bool,
    tokens: &EnvironmentTokens,
    on_action: ActionCallback<S>,
) -> El {
    let display = if value.is_empty() {
        format!("{label}...")
    } else {
        value.to_owned()
    };
    el().key(format!("vard-tunnel-field-{label}"))
        .role("button")
        .label(format!("Edit {label}"))
        .w(0.0)
        .grow(1.0)
        .min_w(0.0)
        .px(6.0)
        .py(4.0)
        .radius(4.0)
        .fill(tokens.header_bg)
        .border(
            1.0,
            if active {
                tokens.accent_border
            } else {
                tokens.accent_border.alpha(0.3)
            },
        )
        .clip_soft(4.0)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_action(s, PortForwardAction::FocusFormField(field), tx);
        })
        .child(
            text(format!("{label}: {display}"))
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(if value.is_empty() {
                    tokens.status_fg
                } else {
                    tokens.terminal_fg
                })
                .single_line(),
        )
}

fn kind_badge_colors(kind: TunnelKind) -> (Color, Color) {
    match kind {
        TunnelKind::Local => (Color::srgb(0x1E3A8A), Color::srgb(0x93C5FD)),
        TunnelKind::Remote => (Color::srgb(0x581C87), Color::srgb(0xD8B4FE)),
        TunnelKind::Dynamic => (Color::srgb(0x134E4A), Color::srgb(0x5EEAD4)),
    }
}

fn status_badge_colors(status: &TunnelStatus, tokens: &EnvironmentTokens) -> (Color, Color) {
    match status {
        TunnelStatus::Active => (Color::srgb(0x14532D), Color::srgb(0x86EFAC)),
        TunnelStatus::Starting => (Color::srgb(0x78350F), Color::srgb(0xFDE68A)),
        TunnelStatus::Stopped => (tokens.header_bg, tokens.status_fg),
        TunnelStatus::Error(_) => (Color::srgb(0x7F1D1D), Color::srgb(0xFCA5A5)),
    }
}
