//! Tier-2 Host Explorer feature crate: virtualized multi-level **Host** tree (`Sidebar`),
//! encrypted **Vault** CRUD via `&mut dyn VaultHost`, and `Cmd/Ctrl+K` Quick Connect fuzzy
//! search with `#prod` / `@jump` pill filtering (`ADR-0002`, `ADR-0003`).

#![forbid(unsafe_code)]

mod editor;
mod search;
mod tree;
mod view;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use app_kernel::{
    AppCommand, AppEvent, Environment, GroupId, HostAuthMode, HostDraft, HostExplorerHost,
    HostGroupSummary, HostId, HostProxyMode, HostSummary, OpenHostTarget,
    PluginCommandContribution, VaultHost, WorkspacePresetId, WorkspacePresetSummary,
};
use rune::TextEdit;
use rune_kit::shell::PaneState;
use vt_core::{TerminalKey, TerminalModifiers};

pub use editor::{GroupEditorState, HostEditorState, TotpPreviewState};
pub use search::{compute_quick_connect_entries, compute_quick_connect_matches, fuzzy_score};
pub use view::{
    HOST_EDITOR_ADVANCED_BODY_KEY, HOST_EDITOR_ADVANCED_TOGGLE_KEY, HOST_EDITOR_AUTH_AGENT_BTN_KEY,
    HOST_EDITOR_AUTH_FIDO2_BTN_KEY, HOST_EDITOR_AUTH_INDICATOR_KEY,
    HOST_EDITOR_AUTH_PASSWORD_BTN_KEY, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY,
    HOST_EDITOR_AUTH_PROMPT_BTN_KEY, HOST_EDITOR_AUTH_ROW_KEY, HOST_EDITOR_AUTO_EXPECT_TOGGLE_KEY,
    HOST_EDITOR_AUTO_TMUX_FIELD_KEY, HOST_EDITOR_CERT_BADGE_KEY, HOST_EDITOR_CERT_CLEAR_BTN_KEY,
    HOST_EDITOR_CERT_FIELD_KEY, HOST_EDITOR_CERT_PATH_DISPLAY_KEY, HOST_EDITOR_CERT_PICKER_BTN_KEY,
    HOST_EDITOR_ENV_INDICATOR_KEY, HOST_EDITOR_ENV_ROW_KEY, HOST_EDITOR_EXPORT_TOGGLE_KEY,
    HOST_EDITOR_FIDO2_APP_FIELD_KEY, HOST_EDITOR_FIDO2_PIN_TOGGLE_KEY,
    HOST_EDITOR_FORWARD_AGENT_TOGGLE_KEY, HOST_EDITOR_GROUP_COMBOBOX_KEY,
    HOST_EDITOR_GROUP_ROW_KEY, HOST_EDITOR_IDENTITY_FIELD_KEY, HOST_EDITOR_KEY_CLEAR_BTN_KEY,
    HOST_EDITOR_KEY_PATH_DISPLAY_KEY, HOST_EDITOR_KEY_PICKER_BTN_KEY, HOST_EDITOR_PANEL_KEY,
    HOST_EDITOR_PROXY_CMD_FIELD_KEY, HOST_EDITOR_PROXY_DIRECT_BTN_KEY,
    HOST_EDITOR_PROXY_HOST_FIELD_KEY, HOST_EDITOR_PROXY_HTTP_BTN_KEY,
    HOST_EDITOR_PROXY_PASS_CLEAR_BTN_KEY, HOST_EDITOR_PROXY_PASS_FIELD_KEY,
    HOST_EDITOR_PROXY_PORT_FIELD_KEY, HOST_EDITOR_PROXY_PROXYCMD_BTN_KEY,
    HOST_EDITOR_PROXY_ROW_KEY, HOST_EDITOR_PROXY_SOCKS5_BTN_KEY, HOST_EDITOR_PROXY_USER_FIELD_KEY,
    HOST_EDITOR_STRICT_DANGER_TOGGLE_KEY, HOST_EDITOR_TOTP_CLEAR_BTN_KEY,
    HOST_EDITOR_TOTP_ERROR_KEY, HOST_EDITOR_TOTP_FIELD_KEY, HOST_EDITOR_TOTP_PREVIEW_KEY,
    HOST_GROUP_EDITOR_PANEL_KEY, HOST_SIDEBAR_FILTER_INPUT_KEY, HOST_SIDEBAR_NEW_GROUP_BTN_KEY,
    HOST_SIDEBAR_NEW_HOST_BTN_KEY, HOST_SIDEBAR_QUICK_CONNECT_BTN_KEY, HOST_SIDEBAR_ROOT_KEY,
    HOST_SIDEBAR_VARD_CONF_BTN_KEY, HostSidebarCallbacks, HostTreeContextTarget,
    QUICK_CONNECT_LIST_KEY, QUICK_CONNECT_OVERLAY_KEY, QUICK_CONNECT_PANEL_KEY,
    QUICK_CONNECT_PILL_DEV_KEY, QUICK_CONNECT_PILL_JUMP_KEY, QUICK_CONNECT_PILL_PROD_KEY,
    QUICK_CONNECT_PILL_STAGING_KEY, QUICK_CONNECT_QUERY_KEY, SIDEBAR_ROW_HEIGHT,
    WORKSPACE_PRESET_SAVE_BTN_KEY, WORKSPACE_PRESETS_SECTION_KEY, build_host_editor_overlay,
    build_host_sidebar, build_host_sidebar_with_callbacks, build_quick_connect_overlay,
    host_group_delete_btn_key, host_tree_row_key, quick_connect_command_item_id,
    quick_connect_item_id, quick_connect_preset_item_id, workspace_preset_delete_btn_key,
    workspace_preset_row_key,
};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TreeSectionKind {
    SshConfigReadOnly,
    PluginProvider {
        provider_id: String,
        provider_name: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ExplorerTreeRow {
    Group {
        group_id: GroupId,
        name: String,
        depth: u8,
        collapsed: bool,
        host_count: usize,
    },
    Section {
        kind: TreeSectionKind,
        title: String,
        collapsed: bool,
        host_count: usize,
    },
    Host {
        host: HostSummary,
        depth: u8,
        selected: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FilterPill {
    Prod,
    Staging,
    Dev,
    JumpChain,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickConnectMatch {
    pub host: HostSummary,
    pub group_path: Option<String>,
    pub score: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickConnectCommandMatch {
    pub command: PluginCommandContribution,
    pub score: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickConnectPresetMatch {
    pub preset: WorkspacePresetSummary,
    pub score: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum QuickConnectEntry {
    Host(QuickConnectMatch),
    PluginCommand(QuickConnectCommandMatch),
    WorkspacePreset(QuickConnectPresetMatch),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HostEditorField {
    #[default]
    Alias,
    Label,
    Hostname,
    Port,
    User,
    JumpChain,
    Tags,
    Password,
    Passphrase,
    TotpSecret,
    AutoTmuxSession,
    ProxyHost,
    ProxyPort,
    ProxyUsername,
    ProxyPassword,
    ProxyCommand,
    Fido2Application,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostExplorerAction {
    ToggleGroup(GroupId),
    ToggleSection(TreeSectionKind),
    SelectHost(HostId),
    ActivateHost {
        host_id: HostId,
        target: OpenHostTarget,
    },
    OpenQuickConnect,
    CloseQuickConnect,
    SetQuickConnectQuery(String),
    ToggleFilterPill(FilterPill),
    SetQuickConnectActive(usize),
    ChooseQuickConnectHost {
        host_id: HostId,
        target: OpenHostTarget,
    },
    ChooseQuickConnectPluginCommand {
        plugin_id: String,
        command_id: String,
    },
    LaunchWorkspacePreset(WorkspacePresetId),
    DeleteWorkspacePreset(WorkspacePresetId),
    ChooseQuickConnectItemId(String),
    OpenNewHostEditor {
        group_id: Option<GroupId>,
    },
    OpenEditHostEditor(HostId),
    CloseHostEditor,
    FocusEditorField(HostEditorField),
    SetEditorEnvironment(Environment),
    SetEditorAuthMode(HostAuthMode),
    SetEditorGroup(Option<GroupId>),
    SetEditorIdentityFile(Option<String>),
    SetEditorCertificateFile(Option<String>),
    ToggleEditorExportToSshConfig,
    ToggleEditorAdvanced,
    ClearEditorTotpSecret,
    ToggleEditorForwardAgent,
    ToggleEditorStrictDangerGuard,
    ToggleEditorAutoExpect,
    ToggleEditorTmuxControlMode,
    SetEditorProxyMode(HostProxyMode),
    ClearEditorProxyPassword,
    ToggleEditorFido2RequirePin,
    SaveHostEditor,
    SaveHostDraft(Box<HostDraft>),
    DeleteHost(HostId),
    RefreshHostProviders,
    PromoteProviderHostToVault(HostId),
    CreateGroup {
        name: String,
        parent_id: Option<GroupId>,
    },
    DeleteGroup(GroupId),
    OpenNewGroupEditor {
        parent_id: Option<GroupId>,
    },
    CloseGroupEditor,
    SaveGroupEditor,
    SyncSidebarFilter,
    SyncQuickConnectQuery,
    SyncEditorFromEdits,
    SyncGroupEditorFromEdit,
}

/// Private UI state slice owned exclusively by `feature-host-explorer` (`ADR-0003`).
#[derive(Debug)]
pub struct HostExplorerState {
    pub sidebar_pane: PaneState,
    hosts: Vec<HostSummary>,
    groups: Vec<HostGroupSummary>,
    workspace_presets: Vec<WorkspacePresetSummary>,
    managed_export_enabled: bool,
    default_ssh_key_dir: Option<PathBuf>,
    collapsed_groups: HashSet<GroupId>,
    collapsed_sections: HashSet<TreeSectionKind>,
    selected_host_id: Option<HostId>,
    sidebar_filter_edit: TextEdit,
    last_sidebar_filter: String,
    tree_rows: Vec<ExplorerTreeRow>,
    quick_connect_open: bool,
    quick_connect_query: String,
    quick_connect_edit: TextEdit,
    active_pills: Vec<FilterPill>,
    quick_connect_active: usize,
    quick_connect_matches: Vec<QuickConnectMatch>,
    plugin_commands: Vec<PluginCommandContribution>,
    quick_connect_command_matches: Vec<QuickConnectCommandMatch>,
    quick_connect_entries: Vec<QuickConnectEntry>,
    editor: HostEditorState,
    group_editor: GroupEditorState,
    last_feedback: Option<String>,
    derive_dirty: bool,
}

impl Default for HostExplorerState {
    fn default() -> Self {
        Self::new()
    }
}

impl HostExplorerState {
    pub fn new() -> Self {
        Self {
            sidebar_pane: PaneState::new(232.0).range(180.0, 360.0),
            hosts: Vec::new(),
            groups: Vec::new(),
            workspace_presets: Vec::new(),
            managed_export_enabled: false,
            default_ssh_key_dir: None,
            collapsed_groups: HashSet::new(),
            collapsed_sections: HashSet::new(),
            selected_host_id: None,
            sidebar_filter_edit: TextEdit::default(),
            last_sidebar_filter: String::new(),
            tree_rows: Vec::new(),
            quick_connect_open: false,
            quick_connect_query: String::new(),
            quick_connect_edit: TextEdit::default(),
            active_pills: Vec::new(),
            quick_connect_active: 0,
            quick_connect_matches: Vec::new(),
            plugin_commands: Vec::new(),
            quick_connect_command_matches: Vec::new(),
            quick_connect_entries: Vec::new(),
            editor: HostEditorState::default(),
            group_editor: GroupEditorState::default(),
            last_feedback: None,
            derive_dirty: true,
        }
    }

    /// Phase 2 (`Derive`): refreshes merged **Host** / group projections from `VaultHost`,
    /// flattens the virtualized multi-level tree, and computes `Cmd/Ctrl+K` fuzzy matches.
    pub fn derive(&mut self, host: &dyn VaultHost) -> bool {
        let latest_hosts = host.host_summaries();
        let latest_groups = host.group_summaries();
        let latest_presets: Vec<WorkspacePresetSummary> = host
            .workspace_presets()
            .into_iter()
            .map(|p| p.summary())
            .collect();
        let latest_export = host.vault_status().managed_export_enabled;
        let latest_key_dir = host.default_ssh_key_dir();
        let filter_changed = self.sidebar_filter_edit.text != self.last_sidebar_filter;

        let mut totp_preview_changed = false;
        if self.editor.open {
            if !self.editor.totp_secret.trim().is_empty() {
                let now_unix_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let latest_live =
                    app_kernel::totp_preview_at(&self.editor.totp_secret, now_unix_secs).ok();
                if latest_live != self.editor.live_totp_preview {
                    self.editor.live_totp_preview = latest_live;
                    totp_preview_changed = true;
                }
            } else {
                if self.editor.live_totp_preview.is_some() {
                    self.editor.live_totp_preview = None;
                    totp_preview_changed = true;
                }
                if self.editor.has_saved_totp
                    && !self.editor.clear_totp_secret
                    && let Some(host_id) = self.editor.editing_host_id
                {
                    let latest_preview = host.totp_preview_for_host(host_id);
                    if latest_preview != self.editor.saved_totp_preview {
                        self.editor.saved_totp_preview = latest_preview;
                        totp_preview_changed = true;
                    }
                }
            }
        }

        let source_changed = latest_hosts != self.hosts
            || latest_groups != self.groups
            || latest_presets != self.workspace_presets
            || latest_export != self.managed_export_enabled
            || latest_key_dir != self.default_ssh_key_dir
            || filter_changed
            || totp_preview_changed;

        if !source_changed && !self.derive_dirty {
            return false;
        }

        self.hosts = latest_hosts;
        self.groups = latest_groups;
        self.workspace_presets = latest_presets;
        self.managed_export_enabled = latest_export;
        self.default_ssh_key_dir = latest_key_dir;
        self.last_sidebar_filter = self.sidebar_filter_edit.text.clone();
        self.derive_dirty = false;

        let next_tree = tree::build_tree_rows(
            &self.groups,
            &self.hosts,
            &self.collapsed_groups,
            &self.collapsed_sections,
            self.selected_host_id,
            &self.last_sidebar_filter,
        );
        let group_paths = tree::build_group_paths(&self.groups);
        let (next_matches, next_command_matches, mut next_entries) =
            search::compute_quick_connect_entries(
                &self.hosts,
                &group_paths,
                &self.plugin_commands,
                &self.quick_connect_query,
                &self.active_pills,
            );
        if !self.workspace_presets.is_empty() {
            let preset_matches = search::compute_quick_connect_preset_matches(
                &self.workspace_presets,
                &self.quick_connect_query,
                &self.active_pills,
            );
            for pm in preset_matches {
                next_entries.push(QuickConnectEntry::WorkspacePreset(pm));
            }
        }

        let clamped_active = if next_entries.is_empty() {
            0
        } else {
            self.quick_connect_active.min(next_entries.len() - 1)
        };

        let changed = source_changed
            || next_tree != self.tree_rows
            || next_matches != self.quick_connect_matches
            || next_command_matches != self.quick_connect_command_matches
            || next_entries != self.quick_connect_entries
            || clamped_active != self.quick_connect_active;

        self.tree_rows = next_tree;
        self.quick_connect_matches = next_matches;
        self.quick_connect_command_matches = next_command_matches;
        self.quick_connect_entries = next_entries;
        self.quick_connect_active = clamped_active;

        changed
    }

    pub fn workspace_presets(&self) -> &[WorkspacePresetSummary] {
        &self.workspace_presets
    }

    /// Opens the `Cmd/Ctrl+K` Quick Connect modal (resets query and active selection).
    pub fn open_quick_connect(&mut self) -> bool {
        self.editor.close();
        self.group_editor.close();
        self.quick_connect_open = true;
        self.quick_connect_query.clear();
        self.quick_connect_edit.replace_text("");
        self.active_pills.clear();
        self.quick_connect_active = 0;
        self.derive_dirty = true;
        true
    }

    pub fn sidebar_filter_edit(&self) -> &TextEdit {
        &self.sidebar_filter_edit
    }

    pub fn sidebar_filter_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.sidebar_filter_edit
    }

    pub fn sidebar_filter_query(&self) -> &str {
        &self.sidebar_filter_edit.text
    }

    pub fn quick_connect_edit(&self) -> &TextEdit {
        &self.quick_connect_edit
    }

    pub fn quick_connect_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.quick_connect_edit
    }

    pub fn editor_mut(&mut self) -> &mut HostEditorState {
        &mut self.editor
    }

    pub fn group_editor_mut(&mut self) -> &mut GroupEditorState {
        &mut self.group_editor
    }

    pub fn close_quick_connect(&mut self) -> bool {
        if !self.quick_connect_open {
            return false;
        }
        self.quick_connect_open = false;
        true
    }

    pub fn needs_derive(&self) -> bool {
        self.derive_dirty
    }

    pub fn is_quick_connect_open(&self) -> bool {
        self.quick_connect_open
    }

    pub fn is_editor_open(&self) -> bool {
        self.editor.open
    }

    pub fn is_group_editor_open(&self) -> bool {
        self.group_editor.open
    }

    /// Returns `true` whenever a Host Explorer modal (`Cmd/Ctrl+K`, Host Editor, or Group Editor)
    /// is open and must trap keyboard/paste/IME input away from the focused terminal PTY.
    pub fn is_modal_open(&self) -> bool {
        self.quick_connect_open || self.editor.open || self.group_editor.open
    }

    pub fn tree_rows(&self) -> &[ExplorerTreeRow] {
        &self.tree_rows
    }

    pub fn groups(&self) -> &[HostGroupSummary] {
        &self.groups
    }

    pub fn host_count(&self) -> usize {
        self.hosts.len()
    }

    /// Replaces read-only `Cmd/Ctrl+K` command contributions projected from trusted external
    /// plugins (`app-kernel` seam; zero horizontal Tier-2 dependencies).
    pub fn set_plugin_commands(&mut self, commands: Vec<PluginCommandContribution>) -> bool {
        if self.plugin_commands == commands {
            return false;
        }
        self.plugin_commands = commands;
        self.derive_dirty = true;
        true
    }

    pub fn plugin_commands(&self) -> &[PluginCommandContribution] {
        &self.plugin_commands
    }

    pub fn quick_connect_matches(&self) -> &[QuickConnectMatch] {
        &self.quick_connect_matches
    }

    pub fn quick_connect_command_matches(&self) -> &[QuickConnectCommandMatch] {
        &self.quick_connect_command_matches
    }

    pub fn quick_connect_entries(&self) -> &[QuickConnectEntry] {
        &self.quick_connect_entries
    }

    pub fn quick_connect_query(&self) -> &str {
        &self.quick_connect_query
    }

    pub fn quick_connect_active_index(&self) -> usize {
        self.quick_connect_active
    }

    pub fn active_pills(&self) -> &[FilterPill] {
        &self.active_pills
    }

    pub fn selected_host_id(&self) -> Option<HostId> {
        self.selected_host_id
    }

    pub fn editor(&self) -> &HostEditorState {
        &self.editor
    }

    pub fn group_editor(&self) -> &GroupEditorState {
        &self.group_editor
    }

    pub fn last_feedback(&self) -> Option<&str> {
        self.last_feedback.as_deref()
    }

    pub fn default_ssh_key_dir(&self) -> Option<&Path> {
        self.default_ssh_key_dir.as_deref()
    }

    /// Phase 3 (`React`): handles all sidebar, Quick Connect, and Host Editor UI actions via
    /// `&mut dyn HostExplorerHost`.
    pub fn react_action(
        &mut self,
        action: HostExplorerAction,
        host: &mut dyn HostExplorerHost,
    ) -> bool {
        match action {
            HostExplorerAction::ToggleGroup(group_id) => {
                if !self.collapsed_groups.remove(&group_id) {
                    self.collapsed_groups.insert(group_id);
                }
                self.derive_dirty = true;
                true
            }
            HostExplorerAction::ToggleSection(kind) => {
                if !self.collapsed_sections.remove(&kind) {
                    self.collapsed_sections.insert(kind);
                }
                self.derive_dirty = true;
                true
            }
            HostExplorerAction::SelectHost(host_id) => {
                if self.selected_host_id != Some(host_id) {
                    self.selected_host_id = Some(host_id);
                    self.derive_dirty = true;
                }
                host.push_command(AppCommand::FocusHostPane { host_id });
                true
            }
            HostExplorerAction::ActivateHost { host_id, target } => {
                self.selected_host_id = Some(host_id);
                self.derive_dirty = true;
                host.push_command(AppCommand::OpenHostPane { host_id, target });
                true
            }
            HostExplorerAction::OpenQuickConnect => self.open_quick_connect(),
            HostExplorerAction::CloseQuickConnect => self.close_quick_connect(),
            HostExplorerAction::SetQuickConnectQuery(query) => {
                if self.quick_connect_query == query {
                    return false;
                }
                self.quick_connect_query = query;
                self.quick_connect_edit
                    .replace_text(&self.quick_connect_query);
                self.quick_connect_active = 0;
                self.derive_dirty = true;
                true
            }
            HostExplorerAction::ToggleFilterPill(pill) => {
                if let Some(pos) = self.active_pills.iter().position(|p| *p == pill) {
                    self.active_pills.remove(pos);
                } else {
                    self.active_pills.push(pill);
                }
                self.quick_connect_active = 0;
                self.derive_dirty = true;
                true
            }
            HostExplorerAction::SetQuickConnectActive(index) => {
                if self.quick_connect_entries.is_empty() {
                    return false;
                }
                let next = index.min(self.quick_connect_entries.len() - 1);
                if self.quick_connect_active == next {
                    return false;
                }
                self.quick_connect_active = next;
                true
            }
            HostExplorerAction::ChooseQuickConnectHost { host_id, target } => {
                self.selected_host_id = Some(host_id);
                self.quick_connect_open = false;
                self.derive_dirty = true;
                host.push_command(AppCommand::OpenHostPane { host_id, target });
                true
            }
            HostExplorerAction::ChooseQuickConnectPluginCommand {
                plugin_id,
                command_id,
            } => {
                let Some(cmd) = self
                    .plugin_commands
                    .iter()
                    .find(|c| c.plugin_id == plugin_id && c.command_id == command_id)
                    .cloned()
                else {
                    return false;
                };
                self.quick_connect_open = false;
                host.push_command(AppCommand::ExecutePluginSafeAction {
                    pane_id: None,
                    plugin_id: cmd.plugin_id,
                    action: cmd.action,
                });
                true
            }
            HostExplorerAction::LaunchWorkspacePreset(preset_id) => {
                self.quick_connect_open = false;
                self.derive_dirty = true;
                host.push_command(AppCommand::LaunchWorkspacePreset { preset_id });
                true
            }
            HostExplorerAction::DeleteWorkspacePreset(preset_id) => {
                self.derive_dirty = true;
                host.push_command(AppCommand::RequestDeleteWorkspacePreset { preset_id });
                true
            }
            HostExplorerAction::ChooseQuickConnectItemId(item_id) => {
                if let Some(preset_id) = item_id
                    .strip_prefix("qc-preset-")
                    .and_then(|rest| rest.parse::<u64>().ok())
                    .map(WorkspacePresetId)
                {
                    self.quick_connect_open = false;
                    self.derive_dirty = true;
                    host.push_command(AppCommand::LaunchWorkspacePreset { preset_id });
                    return true;
                }
                if let Some(host_id) = item_id
                    .strip_prefix("qc-host-")
                    .and_then(|rest| rest.parse::<u64>().ok())
                    .map(HostId)
                {
                    self.selected_host_id = Some(host_id);
                    self.quick_connect_open = false;
                    self.derive_dirty = true;
                    host.push_command(AppCommand::OpenHostPane {
                        host_id,
                        target: OpenHostTarget::NewTab,
                    });
                    return true;
                }
                let Some(cmd) = self
                    .plugin_commands
                    .iter()
                    .find(|c| quick_connect_command_item_id(&c.plugin_id, &c.command_id) == item_id)
                    .cloned()
                else {
                    return false;
                };
                self.quick_connect_open = false;
                host.push_command(AppCommand::ExecutePluginSafeAction {
                    pane_id: None,
                    plugin_id: cmd.plugin_id,
                    action: cmd.action,
                });
                true
            }
            HostExplorerAction::OpenNewHostEditor { group_id } => {
                self.quick_connect_open = false;
                self.group_editor.close();
                self.editor.open_new(group_id);
                true
            }
            HostExplorerAction::OpenEditHostEditor(host_id) => {
                self.quick_connect_open = false;
                self.group_editor.close();
                let summary = self.hosts.iter().find(|h| h.host_id == host_id).cloned();
                if let Some(summary) = summary {
                    self.editor.open_existing(&summary);
                    if self.editor.has_saved_totp
                        && let Some(editing_id) = self.editor.editing_host_id
                    {
                        self.editor.saved_totp_preview = host.totp_preview_for_host(editing_id);
                    }
                    true
                } else {
                    false
                }
            }
            HostExplorerAction::CloseHostEditor => {
                if !self.editor.open {
                    return false;
                }
                self.editor.close();
                true
            }
            HostExplorerAction::FocusEditorField(field) => {
                if !self.editor.open || self.editor.active_field == field {
                    return false;
                }
                self.editor.active_field = field;
                true
            }
            HostExplorerAction::SetEditorEnvironment(env) => {
                if !self.editor.open || self.editor.environment == env {
                    return false;
                }
                self.editor.environment = env;
                true
            }
            HostExplorerAction::SetEditorAuthMode(mode) => {
                if !self.editor.open || self.editor.auth_mode == mode {
                    return false;
                }
                self.editor.auth_mode = mode;
                self.editor.validation_error = None;
                true
            }
            HostExplorerAction::SetEditorGroup(group_id) => {
                if !self.editor.open || self.editor.group_id == group_id {
                    return false;
                }
                self.editor.group_id = group_id;
                true
            }
            HostExplorerAction::SetEditorIdentityFile(path) => {
                if !self.editor.open {
                    return false;
                }
                let next = path.unwrap_or_default();
                if self.editor.identity_file == next {
                    return false;
                }
                self.editor.identity_file = next;
                self.editor.certificate_preview = None;
                self.editor.validation_error = None;
                true
            }
            HostExplorerAction::SetEditorCertificateFile(path) => {
                if !self.editor.open {
                    return false;
                }
                let next = path.unwrap_or_default();
                if self.editor.certificate_file == next {
                    return false;
                }
                self.editor.certificate_file = next;
                self.editor.certificate_preview = None;
                self.editor.validation_error = None;
                true
            }
            HostExplorerAction::ToggleEditorExportToSshConfig => {
                if !self.editor.open {
                    return false;
                }
                self.editor.export_to_ssh_config = !self.editor.export_to_ssh_config;
                true
            }
            HostExplorerAction::ToggleEditorAdvanced => {
                if !self.editor.open {
                    return false;
                }
                self.editor.advanced_expanded = !self.editor.advanced_expanded;
                if self.editor.advanced_expanded
                    && self.editor.has_saved_totp
                    && !self.editor.clear_totp_secret
                    && let Some(editing_id) = self.editor.editing_host_id
                {
                    self.editor.saved_totp_preview = host.totp_preview_for_host(editing_id);
                }
                true
            }
            HostExplorerAction::ClearEditorTotpSecret => {
                if !self.editor.open {
                    return false;
                }
                self.editor.clear_totp()
            }
            HostExplorerAction::ToggleEditorForwardAgent => {
                if !self.editor.open {
                    return false;
                }
                self.editor.forward_agent = !self.editor.forward_agent;
                true
            }
            HostExplorerAction::ToggleEditorStrictDangerGuard => {
                if !self.editor.open {
                    return false;
                }
                self.editor.strict_danger_guard = !self.editor.strict_danger_guard;
                true
            }
            HostExplorerAction::ToggleEditorAutoExpect => {
                if !self.editor.open {
                    return false;
                }
                self.editor.auto_expect = !self.editor.auto_expect;
                true
            }
            HostExplorerAction::ToggleEditorTmuxControlMode => {
                if !self.editor.open {
                    return false;
                }
                self.editor.tmux_control_mode = !self.editor.tmux_control_mode;
                true
            }
            HostExplorerAction::SetEditorProxyMode(mode) => {
                if !self.editor.open || self.editor.proxy_mode == mode {
                    return false;
                }
                self.editor.proxy_mode = mode;
                if matches!(mode, HostProxyMode::HttpConnect | HostProxyMode::Socks5)
                    && self.editor.proxy_port.trim().is_empty()
                {
                    let default_port = if mode == HostProxyMode::HttpConnect {
                        "8080"
                    } else {
                        "1080"
                    };
                    self.editor.proxy_port = default_port.to_owned();
                    self.editor.proxy_port_edit.replace_text(default_port);
                }
                self.editor.validation_error = None;
                true
            }
            HostExplorerAction::ClearEditorProxyPassword => {
                if !self.editor.open {
                    return false;
                }
                self.editor.clear_proxy_password()
            }
            HostExplorerAction::ToggleEditorFido2RequirePin => {
                if !self.editor.open {
                    return false;
                }
                self.editor.fido2_require_pin = !self.editor.fido2_require_pin;
                true
            }
            HostExplorerAction::SaveHostEditor => match self.editor.to_draft() {
                Ok(draft) => self.save_host_draft(draft, host),
                Err(err) => {
                    self.editor.validation_error = Some(err);
                    true
                }
            },
            HostExplorerAction::SaveHostDraft(draft) => self.save_host_draft(*draft, host),
            HostExplorerAction::DeleteHost(host_id) => {
                if self
                    .hosts
                    .iter()
                    .find(|h| h.host_id == host_id)
                    .is_some_and(|h| h.source.is_plugin_provider())
                {
                    self.last_feedback =
                        Some("只读主机源条目不可直接删除，可导入到 Vault".to_owned());
                    return true;
                }
                match host.delete_host(host_id) {
                    Ok(true) => {
                        host.mark_vault_dirty();
                        if host.vault_status().managed_export_enabled {
                            host.mark_vard_ssh_config_dirty();
                        }
                        if self.selected_host_id == Some(host_id) {
                            self.selected_host_id = None;
                        }
                        if self.editor.editing_host_id == Some(host_id) {
                            self.editor.close();
                        }
                        self.last_feedback = Some("主机已从凭据库移除".to_owned());
                        self.derive_dirty = true;
                        host.emit_event(AppEvent::HostDeleted { host_id });
                        true
                    }
                    Ok(false) => {
                        self.last_feedback = Some("只读的 ~/.ssh/config 条目不可删除".to_owned());
                        true
                    }
                    Err(err) => {
                        self.last_feedback = Some(err.clone());
                        if self.editor.open {
                            self.editor.validation_error = Some(err);
                        }
                        true
                    }
                }
            }
            HostExplorerAction::RefreshHostProviders => {
                host.push_command(AppCommand::RefreshHostProviders);
                self.last_feedback = Some("正在刷新主机源…".to_owned());
                true
            }
            HostExplorerAction::PromoteProviderHostToVault(host_id) => {
                host.push_command(AppCommand::PromoteProviderHostToVault { host_id });
                self.derive_dirty = true;
                true
            }
            HostExplorerAction::CreateGroup { name, parent_id } => {
                match host.create_group(name, parent_id) {
                    Ok(_) => {
                        host.mark_vault_dirty();
                        self.last_feedback = Some("分组已创建".to_owned());
                        self.derive_dirty = true;
                        true
                    }
                    Err(err) => {
                        self.last_feedback = Some(err);
                        true
                    }
                }
            }
            HostExplorerAction::DeleteGroup(group_id) => match host.delete_group(group_id) {
                Ok(true) => {
                    host.mark_vault_dirty();
                    self.collapsed_groups.remove(&group_id);
                    if self.editor.group_id == Some(group_id) {
                        self.editor.group_id = None;
                    }
                    self.last_feedback = Some("分组已删除".to_owned());
                    self.derive_dirty = true;
                    true
                }
                Ok(false) => false,
                Err(err) => {
                    self.last_feedback = Some(err);
                    true
                }
            },
            HostExplorerAction::OpenNewGroupEditor { parent_id } => {
                self.quick_connect_open = false;
                self.editor.close();
                self.group_editor.open_new(parent_id);
                true
            }
            HostExplorerAction::CloseGroupEditor => {
                if !self.group_editor.open {
                    return false;
                }
                self.group_editor.close();
                true
            }
            HostExplorerAction::SaveGroupEditor => self.save_group_editor(host),
            HostExplorerAction::SyncSidebarFilter => {
                self.derive_dirty = true;
                true
            }
            HostExplorerAction::SyncQuickConnectQuery => {
                let next = self.quick_connect_edit.text.clone();
                if self.quick_connect_query != next {
                    self.quick_connect_query = next;
                    self.quick_connect_active = 0;
                    self.derive_dirty = true;
                    true
                } else {
                    false
                }
            }
            HostExplorerAction::SyncEditorFromEdits => {
                self.editor.sync_strings_from_edits();
                true
            }
            HostExplorerAction::SyncGroupEditorFromEdit => {
                self.group_editor.sync_from_edit();
                true
            }
        }
    }

    fn save_group_editor(&mut self, host: &mut dyn HostExplorerHost) -> bool {
        let name = self.group_editor.name.trim().to_owned();
        if name.is_empty() {
            self.group_editor.validation_error = Some("请输入分组名称".to_owned());
            return true;
        }
        let parent_id = self.group_editor.parent_id;
        match host.create_group(name, parent_id) {
            Ok(_) => {
                host.mark_vault_dirty();
                self.group_editor.close();
                self.last_feedback = Some("Group created in Vault".to_owned());
                self.derive_dirty = true;
                true
            }
            Err(err) => {
                self.group_editor.validation_error = Some(err.clone());
                self.last_feedback = Some(err);
                true
            }
        }
    }

    fn save_host_draft(&mut self, draft: HostDraft, host: &mut dyn HostExplorerHost) -> bool {
        let should_export =
            draft.export_to_ssh_config && host.vault_status().managed_export_enabled;
        match host.upsert_host(draft) {
            Ok(host_id) => {
                host.mark_vault_dirty();
                if should_export {
                    host.mark_vard_ssh_config_dirty();
                }
                self.selected_host_id = Some(host_id);
                self.editor.close();
                self.last_feedback = Some("主机已保存至加密凭据库".to_owned());
                self.derive_dirty = true;
                host.emit_event(AppEvent::HostSaved { host_id });
                true
            }
            Err(err) => {
                self.last_feedback = Some(err.clone());
                if self.editor.open {
                    self.editor.validation_error = Some(err);
                }
                true
            }
        }
    }

    /// Phase 3 (`React`): traps keyboard input when Quick Connect (`Cmd/Ctrl+K`), Host Editor,
    /// or Group Editor modal is open so zero keystrokes leak to the terminal PTY.
    pub fn react_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn HostExplorerHost,
    ) -> bool {
        if self.quick_connect_open {
            return self.react_quick_connect_key(key, mods, host);
        }
        if self.editor.open {
            return self.react_editor_key(key, mods, host);
        }
        if self.group_editor.open {
            return self.react_group_editor_key(key, mods, host);
        }
        false
    }

    pub fn react_paste(&mut self, text: &str, _host: &mut dyn HostExplorerHost) -> bool {
        if self.quick_connect_open {
            let mut pushed = false;
            for ch in text.chars() {
                if !ch.is_control() {
                    self.quick_connect_query.push(ch);
                    pushed = true;
                }
            }
            if pushed {
                self.quick_connect_edit
                    .replace_text(&self.quick_connect_query);
                self.quick_connect_active = 0;
                self.derive_dirty = true;
            }
            return true;
        }
        if self.editor.open {
            self.editor.push_text(text);
            return true;
        }
        if self.group_editor.open {
            self.group_editor.push_text(text);
            return true;
        }
        false
    }

    pub fn react_ime_commit(&mut self, text: &str, host: &mut dyn HostExplorerHost) -> bool {
        self.react_paste(text, host)
    }

    fn react_quick_connect_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn HostExplorerHost,
    ) -> bool {
        // Cmd/Ctrl+K while open toggles the Quick Connect modal closed.
        if (mods.ctrl || mods.super_key)
            && !mods.alt
            && matches!(key, TerminalKey::Text(s) if s.eq_ignore_ascii_case("k"))
        {
            self.quick_connect_open = false;
            return true;
        }

        // Ctrl+N / Ctrl+P navigation in addition to Up / Down.
        if mods.ctrl && !mods.alt && !mods.super_key {
            if matches!(key, TerminalKey::Text(s) if s.eq_ignore_ascii_case("n")) {
                self.move_quick_connect_selection(1);
                return true;
            }
            if matches!(key, TerminalKey::Text(s) if s.eq_ignore_ascii_case("p")) {
                self.move_quick_connect_selection(-1);
                return true;
            }
            // Trap all other Ctrl chords while modal is open so nothing leaks to PTY.
            return true;
        }

        match key {
            TerminalKey::Escape => {
                self.quick_connect_open = false;
                true
            }
            TerminalKey::Down => {
                self.move_quick_connect_selection(1);
                true
            }
            TerminalKey::Up => {
                self.move_quick_connect_selection(-1);
                true
            }
            TerminalKey::Home => {
                self.quick_connect_active = 0;
                true
            }
            TerminalKey::End => {
                if !self.quick_connect_entries.is_empty() {
                    self.quick_connect_active = self.quick_connect_entries.len() - 1;
                }
                true
            }
            TerminalKey::Backspace => {
                if self.quick_connect_query.pop().is_some() || self.active_pills.pop().is_some() {
                    self.quick_connect_edit
                        .replace_text(&self.quick_connect_query);
                    self.quick_connect_active = 0;
                    self.derive_dirty = true;
                }
                true
            }
            TerminalKey::Enter => {
                // Strictly consume the entries already computed in Phase 2 (`Derive`):
                // never invoke `derive(host)` inside Phase 3 (`React`).
                match self
                    .quick_connect_entries
                    .get(self.quick_connect_active)
                    .cloned()
                {
                    Some(QuickConnectEntry::Host(selected)) => {
                        let host_id = selected.host.host_id;
                        let target = if mods.shift {
                            OpenHostTarget::CurrentTabSplit
                        } else {
                            OpenHostTarget::NewTab
                        };
                        self.selected_host_id = Some(host_id);
                        self.quick_connect_open = false;
                        self.derive_dirty = true;
                        host.push_command(AppCommand::OpenHostPane { host_id, target });
                    }
                    Some(QuickConnectEntry::PluginCommand(selected)) => {
                        self.quick_connect_open = false;
                        host.push_command(AppCommand::ExecutePluginSafeAction {
                            pane_id: None,
                            plugin_id: selected.command.plugin_id,
                            action: selected.command.action,
                        });
                    }
                    Some(QuickConnectEntry::WorkspacePreset(selected)) => {
                        self.quick_connect_open = false;
                        self.derive_dirty = true;
                        host.push_command(AppCommand::LaunchWorkspacePreset {
                            preset_id: selected.preset.id,
                        });
                    }
                    None => {}
                }
                true
            }
            TerminalKey::Text(s) if !mods.alt && !mods.super_key => {
                let mut pushed = false;
                for ch in s.chars() {
                    if !ch.is_control() {
                        self.quick_connect_query.push(ch);
                        pushed = true;
                    }
                }
                if pushed {
                    self.quick_connect_active = 0;
                    self.derive_dirty = true;
                }
                true
            }
            _ => true,
        }
    }

    fn move_quick_connect_selection(&mut self, delta: isize) {
        let len = self.quick_connect_entries.len();
        if len == 0 {
            self.quick_connect_active = 0;
            return;
        }
        let next = (self.quick_connect_active as isize + delta).rem_euclid(len as isize) as usize;
        self.quick_connect_active = next;
    }

    fn react_editor_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn HostExplorerHost,
    ) -> bool {
        match key {
            TerminalKey::Escape => {
                if self.editor.group_combobox.is_open() {
                    self.editor.group_combobox.close();
                } else {
                    self.editor.close();
                }
                true
            }
            TerminalKey::Tab => {
                self.editor.step_field(mods.shift);
                true
            }
            TerminalKey::Backspace => {
                self.editor.backspace();
                true
            }
            TerminalKey::Enter => match self.editor.to_draft() {
                Ok(draft) => self.save_host_draft(draft, host),
                Err(err) => {
                    self.editor.validation_error = Some(err);
                    true
                }
            },
            TerminalKey::Text(s) if !mods.ctrl && !mods.alt && !mods.super_key => {
                self.editor.push_text(s);
                true
            }
            _ => true,
        }
    }

    fn react_group_editor_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn HostExplorerHost,
    ) -> bool {
        match key {
            TerminalKey::Escape => {
                self.group_editor.close();
                true
            }
            TerminalKey::Backspace => {
                self.group_editor.backspace();
                true
            }
            TerminalKey::Enter => self.save_group_editor(host),
            TerminalKey::Text(s) if !mods.ctrl && !mods.alt && !mods.super_key => {
                self.group_editor.push_text(s);
                true
            }
            _ => true,
        }
    }
}
