//! Rune / `rune-kit` UI builder for `feature-snippets` tailored for the 372px unified right tool
//! drawer matching `ref_04c_drawer_snippets_dark.png`.
//!
//! Uses real `rune_kit::TextInput`, `rune_kit::TextArea` (with native `rune::Mark::Pill` chips and
//! `.on_pill_press` / `.on_key_preview` Tab cycling), Vault CRUD editor, and multi-**Pane**
//! broadcast target selector highlighting `Environment::Prod` badges (`ADR-0003`, `ADR-0004`).

use std::rc::Rc;

use app_kernel::{Environment, PaneId, SnippetId};
use app_kit::EnvironmentTokens;
use rune::{Color, El, Key, KeyEvent, ScrollSpec, TextStyle, Tx, col, el, row, spacer, text};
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

fn looks_dangerous(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("rm -rf")
        || lower.contains("drop table")
        || lower.contains("reboot")
        || lower.contains("mkfs")
        || lower.contains("shutdown")
}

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
        .px(8.0)
        .py(4.0)
        .radius(5.0)
        .fill(bg)
        .border(1.0, border)
        .child(
            text(label_str)
                .font(TextStyle::new(10.5, 500.0).mono())
                .color(fg),
        )
}

fn env_badge(pane_id: PaneId, env: Environment, tokens: &EnvironmentTokens) -> El {
    let b = EnvironmentTokens::badge_for(env, tokens.dark);
    let mut badge = el().px(4.5).py(1.0).radius(3.0).fill(b.bg).child(
        text(b.label)
            .font(TextStyle::new(9.0, 600.0).mono())
            .color(b.fg),
    );
    if env == Environment::Prod {
        badge = badge.key(snippet_target_prod_badge_key(pane_id));
    }
    badge
}

/// Builds the flush Snippets drawer view with Vault CRUD, `Mark::Pill` variable chips (`Tab`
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
    let new_btn = el()
        .key(SNIPPETS_NEW_BTN_KEY)
        .role("button")
        .label("New Snippet")
        .px(9.0)
        .py(4.0)
        .radius(5.0)
        .fill(tokens.active_bg)
        .border(1.0, tokens.border_strong)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            on_new(s, SnippetsAction::OpenNewEditor, tx);
        })
        .child(
            text(if snippets.is_editor_open() {
                "收起表单"
            } else {
                "+ 新建片段"
            })
            .font(TextStyle::new(11.0, 500.0))
            .color(tokens.terminal_fg),
        );

    let on_close = Rc::clone(&on_action);
    let close_btn = el()
        .key(SNIPPETS_CLOSE_BTN_KEY)
        .role("button")
        .label("Close Snippets")
        .size(22.0, 22.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            on_close(s, SnippetsAction::ClosePanel, tx);
        })
        .child(
            text("×")
                .font(TextStyle::new(12.0, 500.0))
                .color(tokens.fg_muted),
        );

    let header = row()
        .key("vard-snippets-header")
        .w_full()
        .px(10.0)
        .py(8.0)
        .items_center()
        .gap(6.0)
        .child(
            text(format!(
                "Vault 同步 · {} 个片段 · {{{{var}}}}",
                snippets.snippets().len()
            ))
            .font(TextStyle::new(11.0, 400.0))
            .color(tokens.fg_muted)
            .truncate()
            .grow(1.0)
            .shrink(),
        )
        .child(new_btn);
    let _ = close_btn;

    let (body, footer_opt) = if snippets.is_editor_open() {
        (
            build_editor_body(snippets, tokens, Rc::clone(&get_mut), Rc::clone(&on_action)),
            None,
        )
    } else {
        let (runner, footer) =
            build_runner_body(snippets, tokens, Rc::clone(&get_mut), Rc::clone(&on_action));
        (runner, Some(footer))
    };

    let mut panel = col()
        .key(SNIPPETS_PANEL_KEY)
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(tokens.chrome_bg)
        .clip_soft(0.0)
        .child(header)
        .child(
            el().key("vard-snippets-div-top")
                .w_full()
                .h(1.0)
                .fill(tokens.border_hairline),
        )
        .child(
            col()
                .key("vard-snippets-scroll-body")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .px(10.0)
                .py(10.0)
                .gap(10.0)
                .scroll(ScrollSpec::default())
                .child(body),
        );

    if let Some(footer) = footer_opt {
        panel = panel
            .child(
                el().key("vard-snippets-div-bot")
                    .w_full()
                    .h(1.0)
                    .fill(tokens.border_hairline),
            )
            .child(footer.key("vard-snippets-footer"));
    }

    panel
}

fn build_editor_body<S: 'static>(
    snippets: &SnippetsState,
    tokens: &EnvironmentTokens,
    get_mut: Rc<dyn Fn(&mut S) -> &mut SnippetsState>,
    on_action: ActionCallback<S>,
) -> El {
    let title = if snippets.editing_snippet_id().is_some() {
        "编辑命令片段 (Vault)"
    } else {
        "新建命令片段 (Vault)"
    };

    let gm_name = Rc::clone(&get_mut);
    let act_name_focus = Rc::clone(&on_action);
    let name_input = el().key(SNIPPETS_EDITOR_NAME_INPUT_KEY).w_full().child(
        TextInput::new(snippets.editor_name_edit())
            .label("片段名称")
            .placeholder("片段名称（例如：实时查看服务日志）")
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
            .label("片段标签")
            .placeholder("ops, logs（逗号分隔）")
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
    let save_btn = el()
        .key(SNIPPETS_EDITOR_SAVE_BTN_KEY)
        .role("button")
        .label("Save to Vault")
        .px(12.0)
        .py(5.0)
        .radius(5.0)
        .fill(tokens.btn_primary_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            act_save(s, SnippetsAction::SaveEditor, tx);
        })
        .child(
            text("保存到 Vault")
                .font(TextStyle::new(11.0, 600.0))
                .color(tokens.btn_primary_fg),
        );

    let act_cancel = Rc::clone(&on_action);
    let cancel_btn = el()
        .key(SNIPPETS_EDITOR_CANCEL_BTN_KEY)
        .role("button")
        .label("取消")
        .px(10.0)
        .py(5.0)
        .radius(5.0)
        .fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            act_cancel(s, SnippetsAction::CloseEditor, tx);
        })
        .child(
            text("取消")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary),
        );

    let mut editor = col()
        .key(SNIPPETS_EDITOR_PANEL_KEY)
        .w_full()
        .p_box_surface(tokens)
        .gap(8.0)
        .child(
            text(title)
                .font(TextStyle::new(11.5, 600.0))
                .color(tokens.terminal_fg),
        )
        .child(
            text("名称")
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.fg_muted),
        )
        .child(name_input)
        .child(
            text("标签")
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.fg_muted),
        )
        .child(tags_input)
        .child(
            text("命令模板（支持 {{var}} 或 {{var=默认值}}）")
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.fg_muted),
        )
        .child(body_area);

    if let Some(err) = snippets.editor_error() {
        editor = editor.child(
            el().w_full()
                .px(8.0)
                .py(5.0)
                .radius(5.0)
                .fill(tokens.err_bg)
                .child(
                    text(err.to_owned())
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.err_fg),
                ),
        );
    }

    editor.child(
        row()
            .w_full()
            .gap(6.0)
            .items_center()
            .child(spacer())
            .child(cancel_btn)
            .child(save_btn),
    )
}

trait CardBoxExt {
    fn p_box_surface(self, tokens: &EnvironmentTokens) -> Self;
}

impl CardBoxExt for El {
    fn p_box_surface(self, tokens: &EnvironmentTokens) -> Self {
        self.px(10.0)
            .py(10.0)
            .radius(8.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_hairline)
    }
}

fn build_runner_body<S: 'static>(
    snippets: &SnippetsState,
    tokens: &EnvironmentTokens,
    get_mut: Rc<dyn Fn(&mut S) -> &mut SnippetsState>,
    on_action: ActionCallback<S>,
) -> (El, El) {
    // 1. Saved Snippets cards matching `ref_04c_drawer_snippets_dark.png`.
    let mut list_col = col().key(SNIPPETS_LIST_KEY).w_full().gap(5.0);

    if snippets.snippets().is_empty() {
        list_col = list_col.child(
            el().w_full().p_box_surface(tokens).child(
                text("暂无片段")
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_muted),
            ),
        );
    } else {
        for item in snippets.snippets() {
            let sid = item.id;
            let selected = snippets.selected_snippet_id() == Some(sid);
            let dangerous = looks_dangerous(&item.body);
            let act_sel = Rc::clone(&on_action);
            let act_edit = Rc::clone(&on_action);
            let act_del = Rc::clone(&on_action);

            let edit_btn = el()
                .key(snippet_edit_btn_key(sid))
                .role("button")
                .label(format!("Edit {}", item.name))
                .px(4.0)
                .py(1.5)
                .radius(3.0)
                .hover_fill(tokens.hover_bg)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    tx.instant();
                    act_edit(s, SnippetsAction::OpenEditEditor(sid), tx);
                })
                .child(
                    text("✎")
                        .font(TextStyle::new(10.0, 400.0))
                        .color(tokens.fg_muted),
                );

            let del_btn = el()
                .key(snippet_delete_btn_key(sid))
                .role("button")
                .label(format!("Delete {}", item.name))
                .px(4.0)
                .py(1.5)
                .radius(3.0)
                .hover_fill(tokens.err_bg)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    tx.instant();
                    act_del(s, SnippetsAction::DeleteSnippet(sid), tx);
                })
                .child(
                    text("✕")
                        .font(TextStyle::new(10.0, 500.0))
                        .color(tokens.fg_muted),
                );

            let mut top_row = row().w_full().gap(5.0).items_center().child(
                text(item.name.clone())
                    .font(TextStyle::new(12.0, 500.0))
                    .color(tokens.terminal_fg)
                    .truncate()
                    .grow(1.0)
                    .shrink(),
            );
            if dangerous {
                top_row = top_row.child(
                    el().px(5.0).py(1.5).radius(3.0).fill(tokens.err_bg).child(
                        text("高危")
                            .font(TextStyle::new(9.5, 600.0))
                            .color(tokens.err_fg),
                    ),
                );
            }
            top_row = top_row.child(edit_btn).child(del_btn);

            list_col = list_col.child(
                col()
                    .key(snippet_row_key(sid))
                    .role("button")
                    .label(item.name.clone())
                    .w_full()
                    .px(10.0)
                    .py(8.0)
                    .gap(3.0)
                    .radius(8.0)
                    .fill(if selected {
                        tokens.active_bg
                    } else {
                        tokens.surface_bg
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
                        tx.instant();
                        act_sel(s, SnippetsAction::SelectSnippet(sid), tx);
                    })
                    .child(top_row)
                    .child(
                        text(item.body.clone())
                            .font(TextStyle::new(11.0, 400.0).mono())
                            .color(tokens.fg_muted)
                            .truncate(),
                    ),
            );
        }
    }

    // 2. Mark::Pill Variable Chips + Value Input + Rendered Preview Card
    let dev_badge = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
    let mut pills_row = row()
        .key(SNIPPETS_VAR_PILLS_ROW_KEY)
        .w_full()
        .gap(5.0)
        .flex_wrap()
        .items_center();

    let vars = snippets.distinct_variable_names();
    if vars.is_empty() {
        pills_row = pills_row.child(
            text("无变量")
                .font(TextStyle::new(10.5, 400.0))
                .color(tokens.fg_muted),
        );
    } else {
        for (idx, var_name) in vars.iter().enumerate() {
            let active = snippets.active_variable_index() == Some(idx);
            let val = snippets.variable_value(var_name);
            let label = if val.is_empty() {
                format!("{{{{{var_name}}}}}")
            } else {
                format!("{{{{{var_name}}}}} = {val}")
            };
            let act_focus = Rc::clone(&on_action);
            let pill = chip_button(
                snippet_var_pill_key(var_name),
                label,
                dev_badge.bg,
                dev_badge.fg,
                if active {
                    dev_badge.dot
                } else {
                    Color::TRANSPARENT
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
        .map(|name| format!("输入 {{{{{name}}}}} 的值..."))
        .unwrap_or_else(|| "选择片段...".to_owned());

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

    let gm_preview = Rc::clone(&get_mut);
    let act_pill_press = Rc::clone(&on_action);
    let preview_area = el().key(SNIPPETS_PREVIEW_AREA_KEY).w_full().child(
        TextArea::new(snippets.preview_text_edit())
            .label("片段命令预览")
            .placeholder("命令预览...")
            .width(None)
            .rows(2)
            .max_height(78.0)
            .read_only(true)
            .on_edit(move |s: &mut S| gm_preview(s).preview_text_edit_mut())
            .on_pill_press(move |s: &mut S, pill_id: &str, _, tx: &mut Tx| {
                tx.instant();
                act_pill_press(s, SnippetsAction::FocusVariable(pill_id.to_owned()), tx);
                true
            })
            .build(&tokens.kit),
    );

    let vars_card = col()
        .w_full()
        .p_box_surface(tokens)
        .gap(7.0)
        .child(
            text("变量")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_muted),
        )
        .child(pills_row)
        .child(var_input)
        .child(preview_area);

    // 3. Target Panes Broadcast Card
    let act_all = Rc::clone(&on_action);
    let all_btn = el()
        .key(SNIPPETS_SELECT_ALL_BTN_KEY)
        .role("button")
        .label("Select All Panes")
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            act_all(s, SnippetsAction::SelectAllTargetPanes, tx);
        })
        .child(
            text("全选")
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.fg_secondary),
        );

    let act_clear = Rc::clone(&on_action);
    let clear_btn = el()
        .key(SNIPPETS_CLEAR_TARGETS_BTN_KEY)
        .role("button")
        .label("清空广播目标")
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .hover_fill(tokens.hover_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            act_clear(s, SnippetsAction::ClearTargetPanes, tx);
        })
        .child(
            text("清空")
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.fg_muted),
        );

    let targets_header = row()
        .w_full()
        .items_center()
        .gap(4.0)
        .child(
            text(format!(
                "广播目标窗格 ({}/{})",
                snippets.selected_target_panes().len(),
                snippets.panes().len()
            ))
            .font(TextStyle::new(11.0, 500.0))
            .color(tokens.fg_muted)
            .grow(1.0),
        )
        .child(all_btn)
        .child(clear_btn);

    let mut targets_row = row()
        .key(SNIPPETS_TARGETS_ROW_KEY)
        .w_full()
        .gap(6.0)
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
        let b = EnvironmentTokens::badge_for(pane.environment, tokens.dark);
        let act_toggle = Rc::clone(&on_action);

        let bg = if selected {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        };
        let border = if selected && is_prod {
            b.dot
        } else if selected {
            tokens.border_strong
        } else {
            tokens.border_hairline
        };

        let mut pane_chip = row()
            .key(snippet_target_pane_key(pid))
            .role("button")
            .label(format!("Target Pane {} ({})", pid.0, pane.host_label))
            .px(8.0)
            .py(4.5)
            .gap(6.0)
            .items_center()
            .radius(6.0)
            .fill(bg)
            .border(1.0, border)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                tx.instant();
                act_toggle(s, SnippetsAction::ToggleTargetPane(pid), tx);
            })
            .child(el().size(6.0, 6.0).radius(3.0).fill(b.dot))
            .child(
                text(pane.host_label.clone())
                    .font(TextStyle::new(11.0, 400.0).mono())
                    .color(tokens.terminal_fg),
            );
        if is_prod {
            pane_chip = pane_chip.child(env_badge(pid, pane.environment, tokens));
        }

        targets_row = targets_row.child(pane_chip);
    }

    let targets_card = col()
        .w_full()
        .p_box_surface(tokens)
        .gap(8.0)
        .child(targets_header)
        .child(targets_row);

    // 4. Pinned Bottom Action Bar (explicit human-triggered dispatch, Red Line #6)
    let act_nl = Rc::clone(&on_action);
    let nl_on = snippets.append_newline();
    let newline_btn = el()
        .key(SNIPPETS_NEWLINE_TOGGLE_BTN_KEY)
        .role("button")
        .label("Toggle Append Newline")
        .h(30.0)
        .px(7.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            act_nl(s, SnippetsAction::ToggleAppendNewline, tx);
        })
        .child(
            text(if nl_on { "↵" } else { "·" })
                .font(TextStyle::new(11.0, 600.0).mono())
                .color(if nl_on {
                    tokens.terminal_fg
                } else {
                    tokens.fg_muted
                }),
        );

    let act_single = Rc::clone(&on_action);
    let send_single_btn = el()
        .key(SNIPPETS_SEND_SINGLE_BTN_KEY)
        .role("button")
        .label("Send Focused")
        .w(0.0)
        .grow(1.0)
        .h(30.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.hover_bg)
        .border(1.0, tokens.border_hairline)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            act_single(s, SnippetsAction::DispatchSingle, tx);
        })
        .child(
            text("发送当前窗格")
                .font(TextStyle::new(11.5, 500.0))
                .color(tokens.terminal_fg),
        );

    let selected_count = snippets.selected_target_panes().len();
    let act_broadcast = Rc::clone(&on_action);
    let broadcast_label = if selected_has_prod {
        format!("广播发送 ({selected_count} · PROD)")
    } else {
        format!("广播发送 ({selected_count})")
    };
    let broadcast_btn = el()
        .key(SNIPPETS_BROADCAST_BTN_KEY)
        .role("button")
        .label(broadcast_label.clone())
        .w(0.0)
        .grow(1.2)
        .h(30.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.btn_primary_bg)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            tx.instant();
            act_broadcast(s, SnippetsAction::DispatchBroadcast, tx);
        })
        .child(
            text(broadcast_label)
                .font(TextStyle::new(11.5, 600.0))
                .color(tokens.btn_primary_fg),
        );

    let footer = row()
        .w_full()
        .px(10.0)
        .py(9.0)
        .gap(6.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .child(newline_btn)
        .child(send_single_btn)
        .child(broadcast_btn);

    let body = col()
        .w_full()
        .gap(10.0)
        .child(list_col)
        .child(vars_card)
        .child(targets_card);

    (body, footer)
}
