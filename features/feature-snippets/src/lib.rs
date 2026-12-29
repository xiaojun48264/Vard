//! Tier-2 Snippets feature crate: encrypted **Vault**-backed **Snippet** CRUD, `{{var}}`
//! variable pill placeholder parsing & `Tab` navigation, and multi-**Pane** broadcast dispatch
//! (`ADR-0002`, `ADR-0003`, `ADR-0004`).

#![forbid(unsafe_code)]

pub mod template;
pub mod view;

use std::collections::{BTreeMap, BTreeSet};

use app_kernel::{
    AppCommand, AppEvent, CommandBatchSource, PaneId, PaneSummary, SnippetDraft, SnippetId,
    SnippetSummary, SnippetsHost,
};
use bytes::Bytes;
use rune::TextEdit;
use vt_core::{TerminalKey, TerminalModifiers};

pub use template::{
    ParsedTemplate, PlaceholderSpan, TemplateVariable, build_pill_preview_edit, parse_template,
    render_parsed_template, render_template,
};
pub use view::{
    SNIPPETS_BROADCAST_BTN_KEY, SNIPPETS_CLEAR_TARGETS_BTN_KEY, SNIPPETS_CLOSE_BTN_KEY,
    SNIPPETS_EDITOR_BODY_AREA_KEY, SNIPPETS_EDITOR_CANCEL_BTN_KEY, SNIPPETS_EDITOR_NAME_INPUT_KEY,
    SNIPPETS_EDITOR_PANEL_KEY, SNIPPETS_EDITOR_SAVE_BTN_KEY, SNIPPETS_EDITOR_TAGS_INPUT_KEY,
    SNIPPETS_LIST_KEY, SNIPPETS_NEW_BTN_KEY, SNIPPETS_NEWLINE_TOGGLE_BTN_KEY, SNIPPETS_PANEL_KEY,
    SNIPPETS_PREVIEW_AREA_KEY, SNIPPETS_SELECT_ALL_BTN_KEY, SNIPPETS_SEND_SINGLE_BTN_KEY,
    SNIPPETS_TARGETS_ROW_KEY, SNIPPETS_VAR_INPUT_KEY, SNIPPETS_VAR_PILLS_ROW_KEY,
    build_snippets_panel, snippet_delete_btn_key, snippet_edit_btn_key, snippet_row_key,
    snippet_target_pane_key, snippet_target_prod_badge_key, snippet_var_pill_key,
};

/// Active field inside the **Snippet** CRUD editor form.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SnippetEditorField {
    #[default]
    Name,
    Tags,
    Body,
}

impl SnippetEditorField {
    fn next(self, reverse: bool) -> Self {
        match (self, reverse) {
            (Self::Name, false) | (Self::Body, true) => Self::Tags,
            (Self::Tags, false) | (Self::Name, true) => Self::Body,
            (Self::Body, false) | (Self::Tags, true) => Self::Name,
        }
    }
}

/// User-driven actions routed through `SnippetsState::react_action`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnippetsAction {
    TogglePanel,
    OpenPanel,
    ClosePanel,
    SetInputFocused(bool),
    SelectSnippet(SnippetId),
    FocusVariable(String),
    FocusVariableIndex(usize),
    CycleVariable { reverse: bool },
    SetVariableValue { name: String, value: String },
    SyncVarValueEdit,
    SetAppendNewline(bool),
    ToggleAppendNewline,
    ToggleTargetPane(PaneId),
    SelectAllTargetPanes,
    ClearTargetPanes,
    SelectFocusedTargetPane,
    DispatchSingle,
    DispatchBroadcast,
    OpenNewEditor,
    OpenNewEditorWithBody(String),
    OpenEditEditor(SnippetId),
    CloseEditor,
    FocusEditorField(SnippetEditorField),
    SaveEditor,
    SaveDraft(SnippetDraft),
    DeleteSnippet(SnippetId),
}

/// Private UI state slice owned by `feature-snippets` (`ADR-0003`).
#[derive(Debug)]
pub struct SnippetsState {
    panel_open: bool,
    input_focused: bool,
    snippets: Vec<SnippetSummary>,
    panes: Vec<PaneSummary>,
    focused_pane: Option<PaneId>,
    selected_snippet_id: Option<SnippetId>,
    selected_targets: BTreeSet<PaneId>,
    active_body: String,
    parsed: ParsedTemplate,
    var_values: BTreeMap<String, String>,
    active_var_index: Option<usize>,
    append_newline: bool,
    preview_edit: TextEdit,
    var_value_edit: TextEdit,
    // CRUD editor state
    editor_open: bool,
    editing_id: Option<SnippetId>,
    editor_field: SnippetEditorField,
    editor_name_edit: TextEdit,
    editor_tags_edit: TextEdit,
    editor_body_edit: TextEdit,
    editor_error: Option<String>,
    needs_derive: bool,
}

impl Default for SnippetsState {
    fn default() -> Self {
        Self::new()
    }
}

impl SnippetsState {
    pub fn new() -> Self {
        Self {
            panel_open: false,
            input_focused: false,
            snippets: Vec::new(),
            panes: Vec::new(),
            focused_pane: None,
            selected_snippet_id: None,
            selected_targets: BTreeSet::new(),
            active_body: String::new(),
            parsed: ParsedTemplate::default(),
            var_values: BTreeMap::new(),
            active_var_index: None,
            append_newline: true,
            preview_edit: TextEdit::new("").rich(),
            var_value_edit: TextEdit::new(""),
            editor_open: false,
            editing_id: None,
            editor_field: SnippetEditorField::Name,
            editor_name_edit: TextEdit::new(""),
            editor_tags_edit: TextEdit::new(""),
            editor_body_edit: TextEdit::new(""),
            editor_error: None,
            needs_derive: true,
        }
    }

    pub fn panel_open(&self) -> bool {
        self.panel_open
    }

    pub fn open_panel(&mut self) -> bool {
        let changed = !self.panel_open || !self.input_focused;
        self.panel_open = true;
        self.input_focused = true;
        self.needs_derive = true;
        changed
    }

    pub fn close_panel(&mut self) -> bool {
        let changed = self.panel_open || self.input_focused || self.editor_open;
        self.panel_open = false;
        self.input_focused = false;
        self.editor_open = false;
        self.editor_error = None;
        changed
    }

    pub fn toggle_panel(&mut self) -> bool {
        if self.panel_open {
            self.close_panel()
        } else {
            self.open_panel()
        }
    }

    pub fn set_input_focused(&mut self, focused: bool) -> bool {
        let effective = focused && self.panel_open;
        let changed = self.input_focused != effective;
        self.input_focused = effective;
        changed
    }

    /// Returns `true` while the Snippets panel or CRUD editor actively holds keyboard/paste/IME
    /// focus so input never leaks accidentally into a remote PTY, while allowing clicks back onto
    /// a terminal Pane to blur focus cleanly.
    pub fn captures_input(&self) -> bool {
        self.panel_open && self.input_focused
    }

    pub fn needs_derive(&self) -> bool {
        self.needs_derive
    }

    pub fn snippets(&self) -> &[SnippetSummary] {
        &self.snippets
    }

    pub fn panes(&self) -> &[PaneSummary] {
        &self.panes
    }

    pub fn focused_pane(&self) -> Option<PaneId> {
        self.focused_pane
    }

    pub fn selected_snippet_id(&self) -> Option<SnippetId> {
        self.selected_snippet_id
    }

    pub fn selected_snippet(&self) -> Option<&SnippetSummary> {
        let id = self.selected_snippet_id?;
        self.snippets.iter().find(|s| s.id == id)
    }

    pub fn selected_target_panes(&self) -> Vec<PaneId> {
        let mut ordered: Vec<PaneId> = self
            .panes
            .iter()
            .filter(|p| self.selected_targets.contains(&p.pane_id))
            .map(|p| p.pane_id)
            .collect();
        for &pid in &self.selected_targets {
            if !ordered.contains(&pid) {
                ordered.push(pid);
            }
        }
        ordered
    }

    pub fn is_target_pane_selected(&self, pane_id: PaneId) -> bool {
        self.selected_targets.contains(&pane_id)
    }

    pub fn is_editor_open(&self) -> bool {
        self.editor_open
    }

    pub fn editing_snippet_id(&self) -> Option<SnippetId> {
        self.editing_id
    }

    pub fn editor_field(&self) -> SnippetEditorField {
        self.editor_field
    }

    pub fn editor_error(&self) -> Option<&str> {
        self.editor_error.as_deref()
    }

    pub fn editor_name_edit(&self) -> &TextEdit {
        &self.editor_name_edit
    }

    pub fn editor_name_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.editor_name_edit
    }

    pub fn editor_tags_edit(&self) -> &TextEdit {
        &self.editor_tags_edit
    }

    pub fn editor_tags_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.editor_tags_edit
    }

    pub fn editor_body_edit(&self) -> &TextEdit {
        &self.editor_body_edit
    }

    pub fn editor_body_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.editor_body_edit
    }

    /// Loads an ad-hoc command body into the variable pill engine (primarily for unit tests).
    pub fn set_preview_body_for_test(&mut self, body: impl Into<String>) {
        self.load_active_body(body.into());
    }

    fn load_active_body(&mut self, body: String) {
        self.active_body = body;
        self.parsed = parse_template(&self.active_body);
        let mut next_values = BTreeMap::new();
        for var in &self.parsed.variables {
            if let Some(existing) = self.var_values.get(&var.name) {
                next_values.insert(var.name.clone(), existing.clone());
            } else if let Some(default) = &var.default_value {
                next_values.insert(var.name.clone(), default.clone());
            }
        }
        self.var_values = next_values;
        self.active_var_index = (!self.parsed.variables.is_empty()).then_some(0);
        self.sync_var_value_edit();
        self.rebuild_preview_edit();
    }

    pub fn distinct_variable_names(&self) -> Vec<&str> {
        self.parsed
            .variables
            .iter()
            .map(|v| v.name.as_str())
            .collect()
    }

    pub fn parsed_template(&self) -> &ParsedTemplate {
        &self.parsed
    }

    pub fn variable_value(&self, name: &str) -> &str {
        self.var_values
            .get(name)
            .map(String::as_str)
            .or_else(|| {
                self.parsed
                    .variables
                    .iter()
                    .find(|v| v.name == name)
                    .and_then(|v| v.default_value.as_deref())
            })
            .unwrap_or("")
    }

    pub fn active_variable_index(&self) -> Option<usize> {
        self.active_var_index
    }

    pub fn active_variable_name(&self) -> Option<&str> {
        let idx = self.active_var_index?;
        self.parsed.variables.get(idx).map(|v| v.name.as_str())
    }

    pub fn preview_text_edit(&self) -> &TextEdit {
        &self.preview_edit
    }

    pub fn preview_text_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.preview_edit
    }

    pub fn var_value_edit(&self) -> &TextEdit {
        &self.var_value_edit
    }

    pub fn var_value_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.var_value_edit
    }

    pub fn append_newline(&self) -> bool {
        self.append_newline
    }

    pub fn set_append_newline(&mut self, append: bool) {
        self.append_newline = append;
    }

    /// Updates the currently focused variable pill's value and refreshes the `Mark::Pill` preview.
    pub fn set_active_variable_value(&mut self, value: impl Into<String>) -> bool {
        let Some(var_name) = self.active_variable_name().map(str::to_owned) else {
            return false;
        };
        let value = value.into();
        self.set_variable_value_inner(&var_name, value)
    }

    fn set_variable_value_inner(&mut self, var_name: &str, value: String) -> bool {
        let changed = self.var_values.get(var_name) != Some(&value)
            || (self.active_variable_name() == Some(var_name) && self.var_value_edit.text != value);
        self.var_values.insert(var_name.to_owned(), value.clone());
        if self.active_variable_name() == Some(var_name) && self.var_value_edit.text != value {
            self.var_value_edit.replace_text(&value);
        }
        self.rebuild_preview_edit();
        changed
    }

    /// Synchronizes `var_values` and `preview_edit` after direct Rune `TextInput` edits on
    /// [`Self::var_value_edit_mut`].
    pub fn sync_from_var_value_edit(&mut self) -> bool {
        let Some(var_name) = self.active_variable_name().map(str::to_owned) else {
            return false;
        };
        let text = self.var_value_edit.text.clone();
        self.set_variable_value_inner(&var_name, text)
    }

    /// Focuses a specific variable pill by name.
    pub fn focus_variable_by_name(&mut self, name: &str) -> bool {
        let Some(idx) = self.parsed.variables.iter().position(|v| v.name == name) else {
            return false;
        };
        self.focus_variable_index(idx)
    }

    /// Focuses a specific variable pill by distinct variable index.
    pub fn focus_variable_index(&mut self, idx: usize) -> bool {
        if idx >= self.parsed.variables.len() {
            return false;
        }
        let changed = self.active_var_index != Some(idx);
        self.active_var_index = Some(idx);
        self.sync_var_value_edit();
        self.rebuild_preview_edit();
        changed
    }

    /// Cycles active variable pill focus forward (`reverse = false`, `Tab`) or backward
    /// (`reverse = true`, `Shift+Tab`), wrapping across distinct placeholders.
    pub fn cycle_variable_pill(&mut self, reverse: bool) -> bool {
        let count = self.parsed.variables.len();
        if count == 0 {
            return false;
        }
        let next = match self.active_var_index {
            None => 0,
            Some(cur) if reverse => (cur + count - 1) % count,
            Some(cur) => (cur + 1) % count,
        };
        self.active_var_index = Some(next);
        self.sync_var_value_edit();
        self.rebuild_preview_edit();
        true
    }

    /// Renders the final command string (appending `\n` when `append_newline` is enabled).
    pub fn render_command_payload(&self) -> String {
        let mut rendered =
            render_parsed_template(&self.active_body, &self.parsed, &self.var_values);
        if self.append_newline && !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered
    }

    /// Phase 2 (`Derive`): refreshes read-only Vault **Snippet** and open **Pane** projections.
    pub fn derive(&mut self, host: &dyn SnippetsHost) -> bool {
        self.needs_derive = false;
        let mut changed = false;

        let latest_snippets = host.snippet_summaries();
        if self.snippets != latest_snippets {
            self.snippets = latest_snippets;
            changed = true;
        }

        let latest_panes = host.snippet_pane_summaries();
        if self.panes != latest_panes {
            self.panes = latest_panes;
            changed = true;
        }

        let latest_focused = host.snippet_focused_pane();
        if self.focused_pane != latest_focused {
            self.focused_pane = latest_focused;
            changed = true;
        }

        // Prune any closed Panes from broadcast target selection cleanly.
        let live_ids: BTreeSet<PaneId> = self.panes.iter().map(|p| p.pane_id).collect();
        let before_targets = self.selected_targets.len();
        self.selected_targets.retain(|id| live_ids.contains(id));
        if self.selected_targets.len() != before_targets {
            changed = true;
        }

        // Keep selected snippet and parsed template in sync with Vault summaries.
        let active_summary = self
            .selected_snippet_id
            .and_then(|id| self.snippets.iter().find(|s| s.id == id))
            .or_else(|| self.snippets.first())
            .cloned();

        match active_summary {
            Some(summary) => {
                if self.selected_snippet_id != Some(summary.id) || self.active_body != summary.body
                {
                    if self.selected_snippet_id != Some(summary.id) {
                        self.var_values.clear();
                    }
                    self.selected_snippet_id = Some(summary.id);
                    self.load_active_body(summary.body);
                    changed = true;
                }
            }
            None => {
                if self.selected_snippet_id.is_some() {
                    self.selected_snippet_id = None;
                    self.var_values.clear();
                    self.load_active_body(String::new());
                    changed = true;
                }
            }
        }

        changed
    }

    /// Phase 3 (`React`): handles explicit UI actions through `&mut dyn SnippetsHost`.
    pub fn react_action(&mut self, action: SnippetsAction, host: &mut dyn SnippetsHost) -> bool {
        match action {
            SnippetsAction::TogglePanel => self.toggle_panel(),
            SnippetsAction::OpenPanel => self.open_panel(),
            SnippetsAction::ClosePanel => self.close_panel(),
            SnippetsAction::SetInputFocused(focused) => self.set_input_focused(focused),
            SnippetsAction::SelectSnippet(id) => {
                let Some(summary) = self.snippets.iter().find(|s| s.id == id).cloned() else {
                    return false;
                };
                let changed =
                    self.selected_snippet_id != Some(id) || self.active_body != summary.body;
                self.selected_snippet_id = Some(id);
                self.var_values.clear();
                self.load_active_body(summary.body);
                self.editor_open = false;
                self.editor_error = None;
                changed
            }
            SnippetsAction::FocusVariable(name) => {
                self.input_focused = self.panel_open;
                self.focus_variable_by_name(&name)
            }
            SnippetsAction::FocusVariableIndex(idx) => {
                self.input_focused = self.panel_open;
                self.focus_variable_index(idx)
            }
            SnippetsAction::CycleVariable { reverse } => self.cycle_variable_pill(reverse),
            SnippetsAction::SetVariableValue { name, value } => {
                self.set_variable_value_inner(&name, value)
            }
            SnippetsAction::SyncVarValueEdit => self.sync_from_var_value_edit(),
            SnippetsAction::SetAppendNewline(append) => {
                let changed = self.append_newline != append;
                self.append_newline = append;
                changed
            }
            SnippetsAction::ToggleAppendNewline => {
                self.append_newline = !self.append_newline;
                true
            }
            SnippetsAction::ToggleTargetPane(pane_id) => {
                if !self.selected_targets.remove(&pane_id) {
                    self.selected_targets.insert(pane_id);
                }
                true
            }
            SnippetsAction::SelectAllTargetPanes => {
                let next: BTreeSet<PaneId> = self.panes.iter().map(|p| p.pane_id).collect();
                let changed = self.selected_targets != next;
                self.selected_targets = next;
                changed
            }
            SnippetsAction::ClearTargetPanes => {
                let changed = !self.selected_targets.is_empty();
                self.selected_targets.clear();
                changed
            }
            SnippetsAction::SelectFocusedTargetPane => {
                let Some(focused) = host.snippet_focused_pane().or(self.focused_pane) else {
                    return false;
                };
                let mut next = BTreeSet::new();
                next.insert(focused);
                let changed = self.selected_targets != next;
                self.selected_targets = next;
                changed
            }
            SnippetsAction::DispatchSingle => {
                let payload = self.render_command_payload();
                if payload.is_empty() {
                    return false;
                }
                let Some(target) = host.snippet_focused_pane().or(self.focused_pane) else {
                    return false;
                };
                host.queue_snippet_command(AppCommand::SendCommandBatch {
                    targets: vec![target],
                    payload: Bytes::from(payload),
                    source: CommandBatchSource::SnippetSingle,
                });
                true
            }
            SnippetsAction::DispatchBroadcast => {
                let payload = self.render_command_payload();
                if payload.is_empty() {
                    return false;
                }
                let targets = self.selected_target_panes();
                if targets.is_empty() {
                    return false;
                }
                host.queue_snippet_command(AppCommand::SendCommandBatch {
                    targets,
                    payload: Bytes::from(payload),
                    source: CommandBatchSource::SnippetBroadcast,
                });
                true
            }
            SnippetsAction::OpenNewEditor => {
                self.editor_open = true;
                self.input_focused = true;
                self.editing_id = None;
                self.editor_field = SnippetEditorField::Name;
                self.editor_name_edit.replace_text("");
                self.editor_tags_edit.replace_text("");
                self.editor_body_edit.replace_text("");
                self.editor_error = None;
                true
            }
            SnippetsAction::OpenNewEditorWithBody(body) => {
                self.panel_open = true;
                self.editor_open = true;
                self.input_focused = true;
                self.editing_id = None;
                self.editor_field = SnippetEditorField::Name;
                self.editor_name_edit.replace_text("");
                self.editor_tags_edit.replace_text("");
                self.editor_body_edit.replace_text(&body);
                self.editor_error = None;
                true
            }
            SnippetsAction::OpenEditEditor(id) => {
                let Some(summary) = self.snippets.iter().find(|s| s.id == id).cloned() else {
                    return false;
                };
                self.editor_open = true;
                self.input_focused = true;
                self.editing_id = Some(summary.id);
                self.editor_field = SnippetEditorField::Name;
                self.editor_name_edit.replace_text(&summary.name);
                self.editor_tags_edit.replace_text(summary.tags.join(", "));
                self.editor_body_edit.replace_text(&summary.body);
                self.editor_error = None;
                true
            }
            SnippetsAction::CloseEditor => {
                let changed = self.editor_open || self.editor_error.is_some();
                self.editor_open = false;
                self.editor_error = None;
                changed
            }
            SnippetsAction::FocusEditorField(field) => {
                let changed = self.editor_field != field || !self.input_focused;
                self.editor_field = field;
                self.input_focused = self.panel_open;
                changed
            }
            SnippetsAction::SaveEditor => {
                let draft = self.build_editor_draft();
                self.save_draft(draft, host)
            }
            SnippetsAction::SaveDraft(draft) => self.save_draft(draft, host),
            SnippetsAction::DeleteSnippet(id) => match host.delete_snippet(id) {
                Ok(true) => {
                    host.mark_vault_dirty();
                    host.emit_snippet_event(AppEvent::SnippetDeleted { snippet_id: id });
                    if self.editing_id == Some(id) {
                        self.editor_open = false;
                        self.editing_id = None;
                    }
                    if self.selected_snippet_id == Some(id) {
                        self.selected_snippet_id = None;
                    }
                    self.needs_derive = true;
                    self.derive(host);
                    true
                }
                Ok(false) => false,
                Err(err) => {
                    self.editor_error = Some(err);
                    true
                }
            },
        }
    }

    /// Phase 3 (`React`): handles keyboard events while Snippets captures focus so nothing leaks
    /// accidentally to the terminal PTY.
    pub fn react_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        _host: &mut dyn SnippetsHost,
    ) -> bool {
        if !self.captures_input() {
            return false;
        }

        if self.editor_open {
            match key {
                TerminalKey::Escape => {
                    self.editor_open = false;
                    self.editor_error = None;
                }
                TerminalKey::Tab => {
                    self.editor_field = self.editor_field.next(mods.shift);
                }
                TerminalKey::Backspace => {
                    let edit = self.active_editor_edit_mut();
                    let mut text = edit.text.clone();
                    text.pop();
                    edit.replace_text(&text);
                }
                TerminalKey::Enter => {
                    if self.editor_field == SnippetEditorField::Body {
                        let mut text = self.editor_body_edit.text.clone();
                        text.push('\n');
                        self.editor_body_edit.replace_text(&text);
                    } else {
                        self.editor_field = self.editor_field.next(false);
                    }
                }
                TerminalKey::Text(s) if !mods.ctrl && !mods.alt && !mods.super_key => {
                    self.append_text_to_active_editor_field(s);
                }
                _ => {}
            }
            return true;
        }

        match key {
            TerminalKey::Escape => {
                self.input_focused = false;
            }
            TerminalKey::Tab => {
                let _ = self.cycle_variable_pill(mods.shift);
            }
            TerminalKey::Backspace => {
                if let Some(var_name) = self.active_variable_name().map(str::to_owned) {
                    let mut val = self.variable_value(&var_name).to_owned();
                    val.pop();
                    self.set_variable_value_inner(&var_name, val);
                }
            }
            TerminalKey::Text(s) if !mods.ctrl && !mods.alt && !mods.super_key => {
                self.append_text_to_active_variable(s);
            }
            _ => {}
        }
        true
    }

    pub fn react_paste(&mut self, text: &str, _host: &mut dyn SnippetsHost) -> bool {
        if !self.captures_input() {
            return false;
        }
        if self.editor_open {
            self.append_text_to_active_editor_field(text);
            return true;
        }
        self.append_text_to_active_variable(text);
        true
    }

    pub fn react_ime_commit(&mut self, text: &str, host: &mut dyn SnippetsHost) -> bool {
        self.react_paste(text, host)
    }

    fn build_editor_draft(&self) -> SnippetDraft {
        let tags: Vec<String> = self
            .editor_tags_edit
            .text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let group_id = self
            .editing_id
            .and_then(|id| self.snippets.iter().find(|s| s.id == id))
            .and_then(|s| s.group_id);
        SnippetDraft {
            id: self.editing_id,
            name: self.editor_name_edit.text.clone(),
            body: self.editor_body_edit.text.clone(),
            tags,
            group_id,
        }
    }

    fn save_draft(&mut self, draft: SnippetDraft, host: &mut dyn SnippetsHost) -> bool {
        if draft.name.trim().is_empty() {
            self.editor_error = Some("片段名称不能为空".to_owned());
            return true;
        }
        if draft.body.trim().is_empty() {
            self.editor_error = Some("片段命令内容不能为空".to_owned());
            return true;
        }
        match host.upsert_snippet(draft) {
            Ok(snippet_id) => {
                host.mark_vault_dirty();
                host.emit_snippet_event(AppEvent::SnippetSaved { snippet_id });
                self.selected_snippet_id = Some(snippet_id);
                self.editor_open = false;
                self.editing_id = None;
                self.editor_error = None;
                self.needs_derive = true;
                self.derive(host);
                true
            }
            Err(err) => {
                self.editor_error = Some(err);
                true
            }
        }
    }

    fn active_editor_edit_mut(&mut self) -> &mut TextEdit {
        match self.editor_field {
            SnippetEditorField::Name => &mut self.editor_name_edit,
            SnippetEditorField::Tags => &mut self.editor_tags_edit,
            SnippetEditorField::Body => &mut self.editor_body_edit,
        }
    }

    fn append_text_to_active_editor_field(&mut self, input: &str) {
        let allow_newline = self.editor_field == SnippetEditorField::Body;
        let filtered: String = input
            .chars()
            .filter(|c| !c.is_control() || (allow_newline && *c == '\n'))
            .collect();
        if filtered.is_empty() {
            return;
        }
        let edit = self.active_editor_edit_mut();
        let mut next = edit.text.clone();
        next.push_str(&filtered);
        edit.replace_text(&next);
    }

    fn append_text_to_active_variable(&mut self, input: &str) {
        let Some(var_name) = self.active_variable_name().map(str::to_owned) else {
            return;
        };
        let filtered: String = input.chars().filter(|c| !c.is_control()).collect();
        if filtered.is_empty() {
            return;
        }
        let mut next = self.variable_value(&var_name).to_owned();
        next.push_str(&filtered);
        self.set_variable_value_inner(&var_name, next);
    }

    fn sync_var_value_edit(&mut self) {
        let value = self
            .active_var_index
            .and_then(|idx| self.parsed.variables.get(idx))
            .map(|var| {
                self.var_values
                    .get(&var.name)
                    .map(String::as_str)
                    .or(var.default_value.as_deref())
                    .unwrap_or("")
            })
            .unwrap_or("");
        if self.var_value_edit.text != value {
            self.var_value_edit.replace_text(value);
        }
    }

    fn rebuild_preview_edit(&mut self) {
        self.preview_edit =
            build_pill_preview_edit(&self.active_body, &self.parsed, &self.var_values);
    }
}
