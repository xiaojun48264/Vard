//! Rune / `rune-kit` UI builder for `feature-snippets`.
//!
//! Uses real `rune_kit::TextInput`, `rune_kit::TextArea` (with native `rune::Mark::Pill` chips and
//! `.on_pill_press` / `.on_key_preview` Tab cycling), Vault CRUD editor, and multi-**Pane**
//! broadcast target selector highlighting `Environment::Prod` badges (`ADR-0003`, `ADR-0004`).

use std::rc::Rc;

use app_kernel::{Environment, PaneId, SnippetId};
use app_kit::EnvironmentTokens;
use rune::{Color, El, Key, KeyEvent, ScrollSpec, TextStyle, Tx, col, el, row, text};
use rune_kit::{TextArea, TextInput};

use crate::{SnippetEditorField, SnippetsAction, SnippetsState};

pub const SNIPPETS_PANEL_KEY: &str = "vard-snippets-panel";
pub const SNIPPETS_NEW_BTN_KEY: &str = "vard-snippets-new-btn";
pub const SNIPPETS_CLOSE_BTN_KEY: &str = "vard-snippets-close-btn";
pub const SNIPPETS_LIST_KEY: &str = "vard-snippets-list";
pub const SNIPPETS_PREVIEW_AREA_KEY: &str = "vard-snippets-preview-area";
pub const SNIPPETS_VAR_PILLS_ROW_KEY: &str = "vard-snippets-var-pills-row";
pub const SNIPPETS_VAR_INPUT_KEY: &str = "vard-snippets-var-input";
pub const SNIPPETS_TARGETS_ROW_KEY: &str = "vard-snippets-targets-row";
pub const SNIPPETS_SELECT_ALL_BTN_KEY: &str = "vard-snippets-select-all-btn";
pub const SNIPPETS_CLEAR_TARGETS_BTN_KEY: &str = "vard-snippets-clear-targets-btn";
pub const SNIPPETS_NEWLINE_TOGGLE_BTN_KEY: &str = "vard-snippets-newline-toggle-btn";
pub const SNIPPETS_SEND_SINGLE_BTN_KEY: &str = "vard-snippets-send-single-btn";
pub const SNIPPETS_BROADCAST_BTN_KEY: &str = "vard-snippets-broadcast-btn";
pub const SNIPPETS_EDITOR_PANEL_KEY: &str = "vard-snippets-editor-panel";
pub const SNIPPETS_EDITOR_NAME_INPUT_KEY: &str = "vard-snippets-editor-name-input";
pub const SNIPPETS_EDITOR_TAGS_INPUT_KEY: &str = "vard-snippets-editor-tags-input";
pub const SNIPPETS_EDITOR_BODY_AREA_KEY: &str = "vard-snippets-editor-body-area";
pub const SNIPPETS_EDITOR_SAVE_BTN_KEY: &str = "vard-snippets-editor-save-btn";
pub const SNIPPETS_EDITOR_CANCEL_BTN_KEY: &str = "vard-snippets-editor-cancel-btn";

pub fn snippet_row_key(id: SnippetId) -> String {
    format!("vard-snippet-row-{}", id.0)
}

pub fn snippet_edit_btn_key(id: SnippetId) -> String {
    format!("vard-snippet-edit-{}", id.0)
}

pub fn snippet_delete_btn_key(id: SnippetId) -> String {
    format!("vard-snippet-del-{}", id.0)
}

pub fn snippet_var_pill_key(name: &str) -> String {
    format!("vard-snippet-var-pill-{name}")
}

pub fn snippet_target_pane_key(pane_id: PaneId) -> String {
    format!("vard-snippet-target-pane-{}", pane_id.0)
}

pub fn snippet_target_prod_badge_key(pane_id: PaneId) -> String {
    format!("vard-snippet-target-prod-{}", pane_id.0)
}

type ActionCallback<S> = Rc<dyn Fn(&mut S, SnippetsAction, &mut Tx)>;
type StateMutCallback<S> = Rc<dyn Fn(&mut S) -> &mut SnippetsState>;

fn chip_button(
    key: impl Into<String>,
    label: impl Into<String>,
    bg: Color,
    fg: Color,
    border: Color,
) -> El {
    let label_str = label.into();
    el().key(key.into())
        .role("button")
        .label(label_str.clone())
        .px(7.0)
        .py(3.5)
        .radius(4.0)
        .fill(bg)
        .border(1.0, border)
        .child(
            text(label_str)
                .font(TextStyle::new(10.5, 600.0).mono())
                .color(fg),
        )
}

fn env_badge(pane_id: PaneId, env: Environment) -> El {
    match env {
        Environment::Prod => el()
            .key(snippet_target_prod_badge_key(pane_id))
            .px(4.5)
            .py(1.0)
            .radius(3.0)
            .fill(Color::srgb(0x991B1B))
            .border(1.0, Color::srgb(0xEF4444))
            .child(
                text("PROD")
                    .font(TextStyle::new(9.0, 700.0).mono())
                    .color(Color::srgb(0xFEE2E2)),
            ),
        Environment::Staging => el()
            .px(4.5)
            .py(1.0)
            .radius(3.0)
            .fill(Color::srgb(0x5C3D0A))
            .child(
                text("STG")
                    .font(TextStyle::new(9.0, 700.0).mono())
                    .color(Color::srgb(0xFDE68A)),
            ),
        Environment::Dev => el()
            .px(4.5)
            .py(1.0)
            .radius(3.0)
            .fill(Color::srgb(0x1E3A5F))
            .child(
                text("DEV")
                    .font(TextStyle::new(9.0, 700.0).mono())
                    .color(Color::srgb(0x93C5FD)),
            ),
    }
}

/// Builds the collapsible Snippets panel with Vault CRUD, `Mark::Pill` variable chips (`Tab`
/// navigable), and multi-**Pane** broadcast target controls.
pub fn build_snippets_panel<S: 'static>(
    state: &S,
    tokens: &EnvironmentTokens,
    get: impl Fn(&S) -> &SnippetsState + 'static,
    get_mut: impl Fn(&mut S) -> &mut SnippetsState + 'static,
    on_action: impl Fn(&mut S, SnippetsAction, &mut Tx) + 'static,
) -> El {
    let get_mut: StateMutCallback<S> = Rc::new(get_mut);
    let on_action: ActionCallback<S> = Rc::new(on_action);
    let snippets = get(state);

    let on_new = Rc::clone(&on_action);
    let new_btn = chip_button(
        SNIPPETS_NEW_BTN_KEY,
        "+ New",
        tokens.surface_bg,
        tokens.terminal_fg,
        tokens.accent_border.alpha(0.5),
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        on_new(s, SnippetsAction::OpenNewEditor, tx);
    });

    let on_close = Rc::clone(&on_action);
    let close_btn = chip_button(
        SNIPPETS_CLOSE_BTN_KEY,
        "×",
        tokens.surface_bg,
        tokens.status_fg,
        tokens.accent_border.alpha(0.35),
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        on_close(s, SnippetsAction::ClosePanel, tx);
    });

    let header = row()
        .w_full()
        .items_center()
        .gap(6.0)
        .child(
            el().w(0.0).grow(1.0).min_w(0.0).clip_soft(0.0).child(
                text(format!("SNIPPETS ({})", snippets.snippets().len()))
                    .font(TextStyle::new(11.0, 700.0).mono())
                    .color(tokens.terminal_fg),
            ),
        )
        .child(new_btn)
        .child(close_btn);

    let body = if snippets.is_editor_open() {
        build_editor_body(snippets, tokens, Rc::clone(&get_mut), Rc::clone(&on_action))
    } else {
        build_runner_body(snippets, tokens, Rc::clone(&get_mut), Rc::clone(&on_action))
    };

    col()
        .key(SNIPPETS_PANEL_KEY)
        .w(340.0)
        .h_full()
        .min_h(0.0)
        .px(8.0)
        .py(8.0)
        .gap(8.0)
        .radius(6.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.45))
        .clip_soft(6.0)
        .child(header)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .gap(8.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

fn build_editor_body<S: 'static>(
    snippets: &SnippetsState,
    tokens: &EnvironmentTokens,
    get_mut: Rc<dyn Fn(&mut S) -> &mut SnippetsState>,
    on_action: ActionCallback<S>,
) -> El {
    let title = if snippets.editing_snippet_id().is_some() {
        "Edit Snippet (Vault)"
    } else {
        "New Snippet (Vault)"
    };

    let gm_name = Rc::clone(&get_mut);
    let act_name_focus = Rc::clone(&on_action);
    let name_input = el().key(SNIPPETS_EDITOR_NAME_INPUT_KEY).w_full().child(
        TextInput::new(snippets.editor_name_edit())
            .label("Snippet Name")
            .placeholder("Snippet name (e.g. Tail Service Logs)")
            .width(None)
            .on_edit(move |s: &mut S| gm_name(s).editor_name_edit_mut())
            .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                if focused {
                    act_name_focus(
                        s,
                        SnippetsAction::FocusEditorField(SnippetEditorField::Name),
                        tx,
                    );
                }
                act_name_focus(s, SnippetsAction::SetInputFocused(focused), tx);
            })
            .build(&tokens.kit),
    );

    let gm_tags = Rc::clone(&get_mut);
    let act_tags_focus = Rc::clone(&on_action);
    let tags_input = el().key(SNIPPETS_EDITOR_TAGS_INPUT_KEY).w_full().child(
        TextInput::new(snippets.editor_tags_edit())
            .label("Snippet Tags")
            .placeholder("ops, logs (comma-separated)")
            .width(None)
            .on_edit(move |s: &mut S| gm_tags(s).editor_tags_edit_mut())
            .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                if focused {
                    act_tags_focus(
                        s,
                        SnippetsAction::FocusEditorField(SnippetEditorField::Tags),
                        tx,
                    );
                }
                act_tags_focus(s, SnippetsAction::SetInputFocused(focused), tx);
            })
            .build(&tokens.kit),
    );

    let gm_body = Rc::clone(&get_mut);
    let act_body_focus = Rc::clone(&on_action);
    let body_area = el().key(SNIPPETS_EDITOR_BODY_AREA_KEY).w_full().child(
        TextArea::new(snippets.editor_body_edit())
            .label("Snippet Command Body")
            .placeholder("journalctl -u {{service}} -n {{lines=50}}")
            .width(None)
            .rows(3)
            .max_height(110.0)
            .return_inserts_newline(true)
            .on_edit(move |s: &mut S| gm_body(s).editor_body_edit_mut())
            .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                if focused {
                    act_body_focus(
                        s,
                        SnippetsAction::FocusEditorField(SnippetEditorField::Body),
                        tx,
                    );
                }
                act_body_focus(s, SnippetsAction::SetInputFocused(focused), tx);
            })
            .build(&tokens.kit),
    );

    let act_save = Rc::clone(&on_action);
    let save_btn = chip_button(
        SNIPPETS_EDITOR_SAVE_BTN_KEY,
        "Save to Vault",
        tokens.badge_bg,
        tokens.badge_fg,
        tokens.accent_border,
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        act_save(s, SnippetsAction::SaveEditor, tx);
    });

    let act_cancel = Rc::clone(&on_action);
    let cancel_btn = chip_button(
        SNIPPETS_EDITOR_CANCEL_BTN_KEY,
        "Cancel",
        tokens.surface_bg,
        tokens.status_fg,
        tokens.accent_border.alpha(0.35),
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        act_cancel(s, SnippetsAction::CloseEditor, tx);
    });

    let mut editor = col()
        .key(SNIPPETS_EDITOR_PANEL_KEY)
        .w_full()
        .gap(6.0)
        .child(
            text(title)
                .font(TextStyle::new(11.0, 700.0).mono())
                .color(tokens.terminal_fg),
        )
        .child(
            text("Name")
                .font(TextStyle::new(10.0, 600.0).mono())
                .color(tokens.status_fg),
        )
        .child(name_input)
        .child(
            text("Tags")
                .font(TextStyle::new(10.0, 600.0).mono())
                .color(tokens.status_fg),
        )
        .child(tags_input)
        .child(
            text("Command Template ({{var}} or {{var=default}})")
                .font(TextStyle::new(10.0, 600.0).mono())
                .color(tokens.status_fg),
        )
        .child(body_area);

    if let Some(err) = snippets.editor_error() {
        editor = editor.child(
            el().w_full()
                .px(6.0)
                .py(4.0)
                .radius(4.0)
                .fill(Color::srgb(0x450A0A))
                .border(1.0, Color::srgb(0xEF4444))
                .child(
                    text(err.to_owned())
                        .font(TextStyle::new(10.5, 600.0).mono())
                        .color(Color::srgb(0xFECACA)),
                ),
        );
    }

    editor.child(
        row()
            .w_full()
            .gap(6.0)
            .items_center()
            .child(save_btn)
            .child(cancel_btn),
    )
}

fn build_runner_body<S: 'static>(
    snippets: &SnippetsState,
    tokens: &EnvironmentTokens,
    get_mut: Rc<dyn Fn(&mut S) -> &mut SnippetsState>,
    on_action: ActionCallback<S>,
) -> El {
    // 1. Saved Snippets list
    let mut list_col = col()
        .key(SNIPPETS_LIST_KEY)
        .w_full()
        .gap(4.0)
        .max_h(118.0)
        .scroll(ScrollSpec::default());

    if snippets.snippets().is_empty() {
        list_col = list_col.child(
            el().w_full()
                .px(8.0)
                .py(8.0)
                .radius(4.0)
                .fill(tokens.surface_bg)
                .child(
                    text("No Snippets in Vault. Click `+ New` to create one.")
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.status_fg),
                ),
        );
    } else {
        for item in snippets.snippets() {
            let sid = item.id;
            let selected = snippets.selected_snippet_id() == Some(sid);
            let act_sel = Rc::clone(&on_action);
            let act_edit = Rc::clone(&on_action);
            let act_del = Rc::clone(&on_action);

            let select_area = el()
                .key(snippet_row_key(sid))
                .role("button")
                .label(item.name.clone())
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .clip_soft(0.0)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    tx.instant();
                    act_sel(s, SnippetsAction::SelectSnippet(sid), tx);
                })
                .child(
                    text(item.name.clone())
                        .font(TextStyle::new(11.0, if selected { 700.0 } else { 500.0 }).mono())
                        .color(if selected {
                            tokens.terminal_fg
                        } else {
                            tokens.status_fg
                        })
                        .truncate(),
                );

            let edit_btn = chip_button(
                snippet_edit_btn_key(sid),
                "Edit",
                tokens.header_bg,
                tokens.status_fg,
                tokens.accent_border.alpha(0.3),
            )
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                act_edit(s, SnippetsAction::OpenEditEditor(sid), tx);
            });

            let del_btn = chip_button(
                snippet_delete_btn_key(sid),
                "Del",
                tokens.header_bg,
                Color::srgb(0xFCA5A5),
                Color::srgb(0x991B1B).alpha(0.6),
            )
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                act_del(s, SnippetsAction::DeleteSnippet(sid), tx);
            });

            list_col = list_col.child(
                row()
                    .w_full()
                    .px(6.0)
                    .py(4.0)
                    .gap(4.0)
                    .items_center()
                    .radius(4.0)
                    .fill(if selected {
                        tokens.accent_border.alpha(0.2)
                    } else {
                        tokens.surface_bg
                    })
                    .border(
                        1.0,
                        if selected {
                            tokens.accent_border
                        } else {
                            tokens.accent_border.alpha(0.2)
                        },
                    )
                    .child(select_area)
                    .child(edit_btn)
                    .child(del_btn),
            );
        }
    }

    // 2. Command preview with native `Mark::Pill` chips inside `rune_kit::TextArea`
    let gm_preview = Rc::clone(&get_mut);
    let act_pill_press = Rc::clone(&on_action);
    let preview_area = el().key(SNIPPETS_PREVIEW_AREA_KEY).w_full().child(
        TextArea::new(snippets.preview_text_edit())
            .label("Snippet Preview")
            .placeholder("Select a Snippet to preview {{var}} pills...")
            .width(None)
            .rows(2)
            .max_height(82.0)
            .read_only(true)
            .on_edit(move |s: &mut S| gm_preview(s).preview_text_edit_mut())
            .on_pill_press(move |s: &mut S, pill_id: &str, _, tx: &mut Tx| {
                tx.instant();
                act_pill_press(s, SnippetsAction::FocusVariable(pill_id.to_owned()), tx);
                true
            })
            .build(&tokens.kit),
    );

    // 3. Tab-navigable variable pill chips + active variable `rune_kit::TextInput`
    let mut pills_row = row()
        .key(SNIPPETS_VAR_PILLS_ROW_KEY)
        .w_full()
        .gap(4.0)
        .flex_wrap()
        .items_center();

    let vars = snippets.distinct_variable_names();
    if vars.is_empty() {
        pills_row = pills_row.child(
            text("No {{var}} placeholders")
                .font(TextStyle::new(10.0, 500.0).mono())
                .color(tokens.status_fg),
        );
    } else {
        for (idx, var_name) in vars.iter().enumerate() {
            let active = snippets.active_variable_index() == Some(idx);
            let val = snippets.variable_value(var_name);
            let label = if val.is_empty() {
                format!("{{{{{var_name}}}}}")
            } else {
                format!("{var_name}={val}")
            };
            let act_focus = Rc::clone(&on_action);
            let pill = chip_button(
                snippet_var_pill_key(var_name),
                label,
                if active {
                    tokens.badge_bg
                } else {
                    tokens.surface_bg
                },
                if active {
                    tokens.badge_fg
                } else {
                    tokens.terminal_fg
                },
                if active {
                    tokens.accent_border
                } else {
                    tokens.accent_border.alpha(0.35)
                },
            )
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                act_focus(s, SnippetsAction::FocusVariableIndex(idx), tx);
            });
            pills_row = pills_row.child(pill);
        }
    }

    let active_var_placeholder = snippets
        .active_variable_name()
        .map(|name| format!("Value for {{{{{name}}}}} (Tab: next pill)..."))
        .unwrap_or_else(|| "Select a Snippet with {{var}} placeholders...".to_owned());

    let gm_var = Rc::clone(&get_mut);
    let act_var_change = Rc::clone(&on_action);
    let act_var_key = Rc::clone(&on_action);
    let act_var_focus = Rc::clone(&on_action);
    let var_input = el().key(SNIPPETS_VAR_INPUT_KEY).w_full().child(
        TextInput::new(snippets.var_value_edit())
            .label("Active Variable Value")
            .placeholder(active_var_placeholder)
            .width(None)
            .on_edit(move |s: &mut S| gm_var(s).var_value_edit_mut())
            .on_change(move |s: &mut S, tx: &mut Tx| {
                act_var_change(s, SnippetsAction::SyncVarValueEdit, tx);
            })
            .on_key_preview(move |s: &mut S, ev: &KeyEvent, tx: &mut Tx| match ev.key {
                Key::Tab => {
                    tx.instant();
                    act_var_key(
                        s,
                        SnippetsAction::CycleVariable {
                            reverse: ev.mods.shift,
                        },
                        tx,
                    );
                    true
                }
                Key::Escape => {
                    tx.instant();
                    act_var_key(s, SnippetsAction::SetInputFocused(false), tx);
                    true
                }
                _ => false,
            })
            .on_focus_change(move |s: &mut S, focused: bool, tx: &mut Tx| {
                act_var_focus(s, SnippetsAction::SetInputFocused(focused), tx);
            })
            .build(&tokens.kit),
    );

    // 4. Target Panes multi-select (highlighting `prod` Environment badges)
    let act_all = Rc::clone(&on_action);
    let all_btn = chip_button(
        SNIPPETS_SELECT_ALL_BTN_KEY,
        "All",
        tokens.surface_bg,
        tokens.terminal_fg,
        tokens.accent_border.alpha(0.35),
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        act_all(s, SnippetsAction::SelectAllTargetPanes, tx);
    });

    let act_clear = Rc::clone(&on_action);
    let clear_btn = chip_button(
        SNIPPETS_CLEAR_TARGETS_BTN_KEY,
        "Clear",
        tokens.surface_bg,
        tokens.status_fg,
        tokens.accent_border.alpha(0.35),
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        act_clear(s, SnippetsAction::ClearTargetPanes, tx);
    });

    let targets_header = row()
        .w_full()
        .items_center()
        .gap(4.0)
        .child(
            text(format!(
                "TARGETS ({}/{})",
                snippets.selected_target_panes().len(),
                snippets.panes().len()
            ))
            .font(TextStyle::new(10.0, 700.0).mono())
            .color(tokens.status_fg)
            .grow(1.0),
        )
        .child(all_btn)
        .child(clear_btn);

    let mut targets_row = row()
        .key(SNIPPETS_TARGETS_ROW_KEY)
        .w_full()
        .gap(4.0)
        .flex_wrap()
        .items_center();

    let mut selected_has_prod = false;
    for pane in snippets.panes() {
        let pid = pane.pane_id;
        let selected = snippets.is_target_pane_selected(pid);
        if selected && pane.environment == Environment::Prod {
            selected_has_prod = true;
        }
        let is_prod = pane.environment == Environment::Prod;
        let act_toggle = Rc::clone(&on_action);

        let bg = if selected && is_prod {
            Color::srgb(0x450A0A)
        } else if selected {
            tokens.accent_border.alpha(0.24)
        } else {
            tokens.surface_bg
        };
        let border = if is_prod {
            Color::srgb(0xEF4444).alpha(if selected { 0.95 } else { 0.5 })
        } else if selected {
            tokens.accent_border
        } else {
            tokens.accent_border.alpha(0.3)
        };

        let prefix = if selected { "✓" } else { "○" };
        let pane_chip = row()
            .key(snippet_target_pane_key(pid))
            .role("button")
            .label(format!("Target Pane {} ({})", pid.0, pane.host_label))
            .px(6.0)
            .py(3.5)
            .gap(4.0)
            .items_center()
            .radius(4.0)
            .fill(bg)
            .border(1.0, border)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                act_toggle(s, SnippetsAction::ToggleTargetPane(pid), tx);
            })
            .child(
                text(format!("{prefix} {} #{}", pane.host_label, pid.0))
                    .font(TextStyle::new(10.0, 600.0).mono())
                    .color(tokens.terminal_fg),
            )
            .child(env_badge(pid, pane.environment));

        targets_row = targets_row.child(pane_chip);
    }

    // 5. Explicit human-triggered dispatch actions (never auto-executed, Red Line #6)
    let act_nl = Rc::clone(&on_action);
    let nl_on = snippets.append_newline();
    let newline_btn = chip_button(
        SNIPPETS_NEWLINE_TOGGLE_BTN_KEY,
        if nl_on { "↵ ON" } else { "↵ OFF" },
        tokens.surface_bg,
        if nl_on {
            tokens.terminal_fg
        } else {
            tokens.status_fg
        },
        tokens.accent_border.alpha(0.35),
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        act_nl(s, SnippetsAction::ToggleAppendNewline, tx);
    });

    let act_single = Rc::clone(&on_action);
    let send_single_btn = chip_button(
        SNIPPETS_SEND_SINGLE_BTN_KEY,
        "Send Focused",
        tokens.surface_bg,
        tokens.terminal_fg,
        tokens.accent_border.alpha(0.55),
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        act_single(s, SnippetsAction::DispatchSingle, tx);
    });

    let selected_count = snippets.selected_target_panes().len();
    let act_broadcast = Rc::clone(&on_action);
    let broadcast_label = if selected_has_prod {
        format!("Broadcast ({selected_count} · PROD)")
    } else {
        format!("Broadcast ({selected_count})")
    };
    let broadcast_btn = chip_button(
        SNIPPETS_BROADCAST_BTN_KEY,
        broadcast_label,
        if selected_has_prod {
            Color::srgb(0x7F1D1D)
        } else {
            tokens.badge_bg
        },
        if selected_has_prod {
            Color::srgb(0xFEE2E2)
        } else {
            tokens.badge_fg
        },
        if selected_has_prod {
            Color::srgb(0xEF4444)
        } else {
            tokens.accent_border
        },
    )
    .on_press(move |s: &mut S, tx: &mut Tx| {
        tx.instant();
        act_broadcast(s, SnippetsAction::DispatchBroadcast, tx);
    });

    let actions_row = row()
        .w_full()
        .gap(4.0)
        .flex_wrap()
        .items_center()
        .child(newline_btn)
        .child(send_single_btn)
        .child(broadcast_btn);

    col()
        .w_full()
        .gap(6.0)
        .child(list_col)
        .child(preview_area)
        .child(pills_row)
        .child(var_input)
        .child(targets_header)
        .child(targets_row)
        .child(actions_row)
}
