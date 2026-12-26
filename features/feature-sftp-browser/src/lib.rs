//! Tier-2 SFTP browser feature crate (zero horizontal Cargo dependencies, `#![forbid(unsafe_code)]`,
//! narrow `&mut dyn SftpHost` seam per ADR-0003).

#![forbid(unsafe_code)]

mod view;

use std::cmp::Ordering;
use std::fmt;
use std::path::{Path, PathBuf};

use app_kernel::{
    AppCommand, AppEvent, HostId, PaneId, SftpConnectionStatus, SftpEditConflict, SftpEditId,
    SftpEditStatus, SftpEntry, SftpEntryKind, SftpEvent, SftpHost, SftpTargetContext,
    SftpTransferId, SftpTransferItem, TabId, join_remote_path, normalize_remote_path,
    parent_remote_path, sanitize_local_filename,
};
use rune::TextEdit;
use rune_kit::diff::{DiffMode, DiffState, FileDiff};
use rune_kit::{SortDir, TableState};
use vt_core::{TerminalKey, TerminalModifiers};

pub use view::{
    SFTP_DELETE_BTN_KEY, SFTP_DIFF_CANCEL_BTN_KEY, SFTP_DIFF_CLOSE_SESSION_BTN_KEY,
    SFTP_DIFF_CONFIRM_BTN_KEY, SFTP_DIFF_CONFLICT_BANNER_KEY, SFTP_DIFF_DIALOG_KEY,
    SFTP_DIFF_DIALOG_PANEL_KEY, SFTP_DIFF_FORCE_BTN_KEY, SFTP_DIFF_MODE_BTN_KEY,
    SFTP_DIFF_RELOAD_BTN_KEY, SFTP_DIFF_VIEW_KEY, SFTP_DOWNLOAD_BTN_KEY, SFTP_EDIT_BANNER_KEY,
    SFTP_EDIT_BTN_KEY, SFTP_FILE_TABLE_KEY, SFTP_FOLLOW_CWD_BTN_KEY, SFTP_MKDIR_BTN_KEY,
    SFTP_NAME_PROMPT_CANCEL_BTN_KEY, SFTP_NAME_PROMPT_CONFIRM_BTN_KEY, SFTP_NAME_PROMPT_INPUT_KEY,
    SFTP_NAME_PROMPT_KEY, SFTP_PANEL_KEY, SFTP_REFRESH_BTN_KEY, SFTP_RENAME_BTN_KEY,
    SFTP_SHOW_HIDDEN_BTN_KEY, SFTP_TRANSFER_QUEUE_KEY, SFTP_UP_BTN_KEY, SftpContextHandler,
    SftpContextTarget, build_sftp_diff_overlay, build_sftp_panel, build_sftp_panel_with_context,
};

/// Active inline name prompt kind in the SFTP browser panel (`+Dir` or `Rename`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SftpNamePromptKind {
    CreateDir { parent_path: String },
    Rename { old_path: String },
}

/// Inline keyboard-captured name prompt state for creating folders or renaming remote entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpNamePrompt {
    pub kind: SftpNamePromptKind,
    pub input: String,
}

/// UI projection of a single active isolated remote-file safe-edit session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpEditSessionUi {
    pub edit_id: SftpEditId,
    pub host_id: HostId,
    pub tab_id: Option<TabId>,
    pub pane_id: Option<PaneId>,
    pub remote_path: String,
    pub local_path: PathBuf,
    pub baseline_content: String,
    pub baseline_hash: String,
    pub baseline_mtime: Option<u64>,
    pub baseline_size: u64,
    pub local_content: String,
    pub local_hash: String,
    pub status: SftpEditStatus,
    pub conflict: Option<SftpEditConflict>,
    pub last_error: Option<String>,
}

/// Private Tier-2 UI state for the virtualized SFTP browser and concurrent transfer queue.
pub struct SftpBrowserState {
    pub panel_open: bool,
    follow_cwd: bool,
    active_pane_id: Option<PaneId>,
    active_host_id: Option<HostId>,
    active_host_label: String,
    active_connected: bool,
    current_path: String,
    observed_pane_cwd: Option<String>,
    status: SftpConnectionStatus,
    loading: bool,
    last_error: Option<String>,
    entries: Vec<SftpEntry>,
    visible_entries: Vec<SftpEntry>,
    show_hidden: bool,
    transfers: Vec<SftpTransferItem>,
    active_edits: Vec<SftpEditSessionUi>,
    active_diff_edit_id: Option<SftpEditId>,
    diff_state: DiffState,
    diff_mode: DiffMode,
    pub file_table: TableState,
    sort_col: String,
    sort_dir: SortDir,
    pub drop_hovered: bool,
    default_download_dir: PathBuf,
    mkdir_counter: u64,
    name_prompt: Option<SftpNamePrompt>,
    name_prompt_edit: TextEdit,
    name_prompt_focused: bool,
}

impl fmt::Debug for SftpBrowserState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpBrowserState")
            .field("panel_open", &self.panel_open)
            .field("follow_cwd", &self.follow_cwd)
            .field("active_pane_id", &self.active_pane_id)
            .field("active_host_id", &self.active_host_id)
            .field("active_host_label", &self.active_host_label)
            .field("current_path", &self.current_path)
            .field("status", &self.status)
            .field("loading", &self.loading)
            .field("entry_count", &self.entries.len())
            .field("transfer_count", &self.transfers.len())
            .field("active_edit_count", &self.active_edits.len())
            .field("active_diff_edit_id", &self.active_diff_edit_id)
            .finish()
    }
}

impl Default for SftpBrowserState {
    fn default() -> Self {
        Self::new()
    }
}

impl SftpBrowserState {
    pub fn new() -> Self {
        let mut file_table = TableState::new()
            .key(SFTP_FILE_TABLE_KEY)
            .multi_select(true);
        file_table.set_sort("name", SortDir::Ascending);

        let default_download_dir = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(|h| PathBuf::from(h).join("Downloads"))
            .unwrap_or_else(std::env::temp_dir);

        Self {
            panel_open: false,
            follow_cwd: true,
            active_pane_id: None,
            active_host_id: None,
            active_host_label: String::new(),
            active_connected: false,
            current_path: "/".to_owned(),
            observed_pane_cwd: None,
            status: SftpConnectionStatus::Disconnected,
            loading: false,
            last_error: None,
            entries: Vec::new(),
            visible_entries: Vec::new(),
            show_hidden: false,
            transfers: Vec::new(),
            active_edits: Vec::new(),
            active_diff_edit_id: None,
            diff_state: DiffState::default(),
            diff_mode: DiffMode::Unified,
            file_table,
            sort_col: "name".to_owned(),
            sort_dir: SortDir::Ascending,
            drop_hovered: false,
            default_download_dir,
            mkdir_counter: 0,
            name_prompt: None,
            name_prompt_edit: TextEdit::default(),
            name_prompt_focused: false,
        }
    }

    pub fn panel_open(&self) -> bool {
        self.panel_open
    }

    pub fn set_panel_open(&mut self, open: bool) {
        self.panel_open = open;
    }

    pub fn follow_cwd(&self) -> bool {
        self.follow_cwd
    }

    pub fn active_pane_id(&self) -> Option<PaneId> {
        self.active_pane_id
    }

    pub fn active_host_id(&self) -> Option<HostId> {
        self.active_host_id
    }

    pub fn active_host_label(&self) -> &str {
        &self.active_host_label
    }

    pub fn current_path(&self) -> &str {
        &self.current_path
    }

    pub fn status(&self) -> &SftpConnectionStatus {
        &self.status
    }

    pub fn is_loading(&self) -> bool {
        self.loading
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn entries(&self) -> &[SftpEntry] {
        &self.entries
    }

    /// Entries currently visible in the SFTP file table after applying the hidden-files filter.
    pub fn visible_entries(&self) -> &[SftpEntry] {
        &self.visible_entries
    }

    /// Whether dot-prefixed hidden files and folders (e.g. `.env`, `.ssh`) are displayed.
    pub fn show_hidden(&self) -> bool {
        self.show_hidden
    }

    pub fn set_show_hidden(&mut self, show: bool) -> bool {
        if self.show_hidden == show {
            return false;
        }
        self.show_hidden = show;
        self.rebuild_visible_entries();
        true
    }

    pub fn toggle_show_hidden(&mut self) -> bool {
        self.show_hidden = !self.show_hidden;
        self.rebuild_visible_entries();
        true
    }

    pub fn transfers(&self) -> &[SftpTransferItem] {
        &self.transfers
    }

    pub fn active_edit_sessions(&self) -> &[SftpEditSessionUi] {
        &self.active_edits
    }

    pub fn is_diff_modal_open(&self) -> bool {
        self.active_diff_session().is_some()
    }

    pub fn is_name_prompt_open(&self) -> bool {
        self.name_prompt.is_some()
    }

    pub fn is_name_prompt_focused(&self) -> bool {
        self.name_prompt_focused
    }

    pub fn set_name_prompt_focused(&mut self, focused: bool) {
        self.name_prompt_focused = focused && self.name_prompt.is_some();
    }

    /// Returns `true` only when the inline Rename / `+Dir` prompt is both open AND actively
    /// focused, so clicking back on the terminal restores terminal typing immediately.
    pub fn is_name_prompt_capturing(&self) -> bool {
        self.is_name_prompt_open() && self.name_prompt_focused
    }

    /// Returns `true` when the SFTP browser is actively capturing keyboard/paste/IME input
    /// (either via the pre-upload `DiffView` modal or an actively focused inline Rename / `+Dir`
    /// prompt).
    pub fn captures_input(&self) -> bool {
        self.is_diff_modal_open() || self.is_name_prompt_capturing()
    }

    pub fn name_prompt(&self) -> Option<&SftpNamePrompt> {
        self.name_prompt.as_ref()
    }

    pub fn name_prompt_edit(&self) -> &TextEdit {
        &self.name_prompt_edit
    }

    pub fn name_prompt_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.name_prompt_edit
    }

    pub fn sync_name_prompt_from_edit(&mut self) {
        let filtered: String = self
            .name_prompt_edit
            .text
            .chars()
            .filter(|ch| !ch.is_control() && *ch != '/' && *ch != '\\')
            .collect();
        if filtered != self.name_prompt_edit.text {
            self.name_prompt_edit.replace_text(&filtered);
        }
        if let Some(prompt) = self.name_prompt.as_mut() {
            prompt.input = filtered;
        }
    }

    /// Opens the inline folder-creation name prompt in the current directory.
    pub fn open_create_dir_prompt(&mut self) -> bool {
        if self.active_host_id.is_none() {
            return false;
        }
        self.name_prompt = Some(SftpNamePrompt {
            kind: SftpNamePromptKind::CreateDir {
                parent_path: self.current_path.clone(),
            },
            input: String::new(),
        });
        self.name_prompt_edit.replace_text("");
        self.name_prompt_focused = true;
        true
    }

    /// Opens the inline rename prompt for the entry matching `path` (used by right-click context
    /// menus so renaming works even when the row was not previously left-clicked).
    pub fn open_rename_prompt_for(&mut self, path: &str) -> bool {
        if self.active_host_id.is_none() {
            return false;
        }
        let Some(entry) = self.entries.iter().find(|e| e.path == path).cloned() else {
            return false;
        };
        self.name_prompt_edit.replace_text(&entry.name);
        self.name_prompt = Some(SftpNamePrompt {
            kind: SftpNamePromptKind::Rename {
                old_path: entry.path,
            },
            input: entry.name,
        });
        self.name_prompt_focused = true;
        true
    }

    /// Opens the inline rename prompt prefilled with the currently selected entry's name.
    pub fn open_rename_selected_prompt(&mut self) -> bool {
        if self.active_host_id.is_none() {
            return false;
        }
        let Some(entry) = self.selected_entry().cloned() else {
            return false;
        };
        self.name_prompt_edit.replace_text(&entry.name);
        self.name_prompt = Some(SftpNamePrompt {
            kind: SftpNamePromptKind::Rename {
                old_path: entry.path,
            },
            input: entry.name,
        });
        self.name_prompt_focused = true;
        true
    }

    /// Dismisses the active inline Rename / `+Dir` prompt without mutating remote files.
    pub fn cancel_name_prompt(&mut self) -> bool {
        self.name_prompt_focused = false;
        self.name_prompt_edit.replace_text("");
        self.name_prompt.take().is_some()
    }

    /// Validates and consumes the active inline name prompt, returning the resulting `AppCommand`
    /// if the entered name is valid and non-empty.
    pub fn take_name_prompt_command(&mut self) -> Option<AppCommand> {
        let host_id = self.active_host_id?;
        let prompt = self.name_prompt.as_ref()?;
        let trimmed = prompt.input.trim();
        if trimmed.is_empty() || trimmed.contains('/') || trimmed == "." || trimmed == ".." {
            return None;
        }
        let cmd = match &prompt.kind {
            SftpNamePromptKind::CreateDir { parent_path } => AppCommand::SftpCreateDir {
                host_id,
                parent_path: parent_path.clone(),
                name: trimmed.to_owned(),
            },
            SftpNamePromptKind::Rename { old_path } => {
                let old_norm = normalize_remote_path(old_path);
                let new_norm = join_remote_path(&parent_remote_path(&old_norm), trimmed);
                if old_norm == new_norm {
                    self.name_prompt = None;
                    self.name_prompt_focused = false;
                    return None;
                }
                AppCommand::SftpRename {
                    host_id,
                    old_path: old_norm,
                    new_path: new_norm,
                }
            }
        };
        self.name_prompt = None;
        self.name_prompt_focused = false;
        self.name_prompt_edit.replace_text("");
        Some(cmd)
    }

    /// Handles a key event while the inline Rename / `+Dir` prompt is active.
    pub fn react_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn SftpHost,
    ) -> bool {
        if !self.is_name_prompt_open() {
            return false;
        }
        if mods.ctrl || mods.alt || mods.super_key {
            return true;
        }
        match key {
            TerminalKey::Escape => {
                self.cancel_name_prompt();
                true
            }
            TerminalKey::Enter => {
                if let Some(cmd) = self.take_name_prompt_command() {
                    host.push_sftp_command(cmd);
                }
                true
            }
            TerminalKey::Backspace => {
                if let Some(prompt) = self.name_prompt.as_mut() {
                    prompt.input.pop();
                    self.name_prompt_edit.replace_text(&prompt.input);
                }
                true
            }
            TerminalKey::Text(s) => {
                self.append_prompt_text(s);
                true
            }
            _ => true,
        }
    }

    /// Handles pasted text while the inline Rename / `+Dir` prompt is active.
    pub fn react_paste(&mut self, text: &str) -> bool {
        if !self.is_name_prompt_open() {
            return false;
        }
        self.append_prompt_text(text);
        true
    }

    /// Handles IME commit text while the inline Rename / `+Dir` prompt is active.
    pub fn react_ime_commit(&mut self, text: &str) -> bool {
        if !self.is_name_prompt_open() {
            return false;
        }
        self.append_prompt_text(text);
        true
    }

    fn append_prompt_text(&mut self, text: &str) {
        if let Some(prompt) = self.name_prompt.as_mut() {
            for ch in text.chars() {
                if !ch.is_control() && ch != '/' && ch != '\\' {
                    prompt.input.push(ch);
                }
            }
            self.name_prompt_edit.replace_text(&prompt.input);
        }
    }

    pub fn active_diff_session(&self) -> Option<&SftpEditSessionUi> {
        let id = self.active_diff_edit_id?;
        self.active_edits.iter().find(|s| s.edit_id == id)
    }

    pub fn diff_state(&self) -> &DiffState {
        &self.diff_state
    }

    pub fn diff_state_mut(&mut self) -> &mut DiffState {
        &mut self.diff_state
    }

    pub fn diff_mode(&self) -> DiffMode {
        self.diff_mode
    }

    pub fn set_diff_mode(&mut self, mode: DiffMode) {
        self.diff_mode = mode;
        self.diff_state.set_mode(mode);
    }

    /// Marks an edit session as uploading when triggered directly via an `AppCommand` from the UI.
    pub fn note_edit_uploading(&mut self, edit_id: SftpEditId) {
        if let Some(sess) = self.active_edits.iter_mut().find(|s| s.edit_id == edit_id) {
            sess.status = SftpEditStatus::Uploading;
            sess.last_error = None;
        }
    }

    /// Inserts or replaces an edit session and opens its `DiffView` modal directly (for
    /// deterministic Rune headless UI tests).
    pub fn open_diff_session_for_test(&mut self, session: SftpEditSessionUi) {
        let edit_id = session.edit_id;
        if let Some(existing) = self.active_edits.iter_mut().find(|s| s.edit_id == edit_id) {
            *existing = session;
        } else {
            self.active_edits.push(session);
        }
        self.active_diff_edit_id = Some(edit_id);
        self.rebuild_diff_state();
    }

    pub fn default_download_dir(&self) -> &Path {
        &self.default_download_dir
    }

    pub fn set_default_download_dir(&mut self, dir: PathBuf) {
        self.default_download_dir = dir;
    }

    /// Computes a traversal-safe local download destination directly inside `default_download_dir`.
    pub fn download_path_for_entry(&self, entry: &SftpEntry) -> PathBuf {
        self.default_download_dir
            .join(sanitize_local_filename(&entry.name))
    }

    /// Computes a traversal-safe local download destination inside `default_download_dir` from a
    /// remote POSIX path (works for both files and directories).
    pub fn download_path_for_remote_path(&self, remote_path: &str) -> PathBuf {
        let normalized = normalize_remote_path(remote_path);
        let raw_name = normalized
            .rsplit('/')
            .find(|seg| !seg.is_empty())
            .unwrap_or("download");
        self.default_download_dir
            .join(sanitize_local_filename(raw_name))
    }

    /// Returns the first currently selected entry in the virtualized `TableState`, if any.
    pub fn selected_entry(&self) -> Option<&SftpEntry> {
        self.visible_entries
            .iter()
            .find(|entry| self.file_table.is_selected(&entry.path))
    }

    /// Records a user-initiated navigation path without re-emitting an `AppCommand`.
    pub fn note_navigated_path(&mut self, host_id: HostId, path: &str) {
        if self.active_host_id == Some(host_id) {
            self.current_path = normalize_remote_path(path);
            self.loading = true;
            self.last_error = None;
        }
    }

    /// Replaces the displayed entry list directly (primarily for deterministic UI/headless tests).
    pub fn set_entries_for_test(&mut self, entries: Vec<SftpEntry>) {
        self.entries = entries;
        self.apply_sort();
        self.status = SftpConnectionStatus::Ready;
        self.loading = false;
    }

    /// Appends or updates a transfer item directly (primarily for deterministic UI/headless tests).
    pub fn upsert_transfer_for_test(&mut self, item: SftpTransferItem) {
        self.upsert_transfer(item);
    }

    /// Phase 1 (`Ingest`): non-blockingly drains `SftpEvent`s from `host`.
    pub fn ingest(&mut self, host: &mut dyn SftpHost) -> bool {
        let mut changed = false;
        for event in host.drain_sftp_events() {
            match event {
                SftpEvent::Connected {
                    host_id,
                    initial_path,
                } => {
                    if self.active_host_id.is_none() || self.active_host_id == Some(host_id) {
                        self.active_host_id = Some(host_id);
                        self.status = SftpConnectionStatus::Ready;
                        if self.current_path.is_empty() {
                            self.current_path = normalize_remote_path(&initial_path);
                        }
                        self.last_error = None;
                        changed = true;
                    }
                }
                SftpEvent::DirectoryListed {
                    host_id,
                    path,
                    entries,
                } => {
                    if self.active_host_id.is_none() || self.active_host_id == Some(host_id) {
                        let normalized = normalize_remote_path(&path);
                        let entry_count = entries.len();
                        self.active_host_id = Some(host_id);
                        self.current_path = normalized.clone();
                        self.entries = entries;
                        self.apply_sort();
                        self.status = SftpConnectionStatus::Ready;
                        self.loading = false;
                        self.last_error = None;
                        host.emit_sftp_event(AppEvent::SftpDirectoryLoaded {
                            host_id,
                            path: normalized,
                            entry_count,
                        });
                        changed = true;
                    }
                }
                SftpEvent::MutationCompleted {
                    host_id,
                    refresh_path,
                } => {
                    if self.active_host_id == Some(host_id) {
                        let path = normalize_remote_path(&refresh_path);
                        self.loading = true;
                        host.push_sftp_command(AppCommand::SftpRefresh { host_id, path });
                        changed = true;
                    }
                }
                SftpEvent::TransferUpdated(item) => {
                    host.emit_sftp_event(AppEvent::SftpTransferProgressed {
                        transfer_id: item.id,
                        bytes_transferred: item.bytes_transferred,
                        total_bytes: item.total_bytes,
                        status: item.status.clone(),
                    });
                    self.upsert_transfer(item);
                    changed = true;
                }
                SftpEvent::EditSessionOpened {
                    edit_id,
                    host_id,
                    tab_id,
                    pane_id,
                    remote_path,
                    local_path,
                    baseline_content,
                    baseline_hash,
                    baseline_mtime,
                    baseline_size,
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    let session = SftpEditSessionUi {
                        edit_id,
                        host_id,
                        tab_id,
                        pane_id,
                        remote_path: normalized.clone(),
                        local_path: local_path.clone(),
                        baseline_content: baseline_content.clone(),
                        baseline_hash: baseline_hash.clone(),
                        baseline_mtime,
                        baseline_size,
                        local_content: baseline_content,
                        local_hash: baseline_hash,
                        status: SftpEditStatus::Editing,
                        conflict: None,
                        last_error: None,
                    };
                    if let Some(existing) =
                        self.active_edits.iter_mut().find(|s| s.edit_id == edit_id)
                    {
                        *existing = session;
                    } else {
                        self.active_edits.push(session);
                    }
                    host.emit_sftp_event(AppEvent::SftpEditOpened {
                        edit_id,
                        host_id,
                        remote_path: normalized,
                        local_path,
                    });
                    changed = true;
                }
                SftpEvent::EditLocalChanged {
                    edit_id,
                    host_id,
                    remote_path,
                    local_content,
                    local_hash,
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    if let Some(sess) = self.active_edits.iter_mut().find(|s| s.edit_id == edit_id)
                    {
                        sess.local_content = local_content;
                        sess.local_hash = local_hash;
                        sess.status = SftpEditStatus::Modified;
                        sess.conflict = None;
                        sess.last_error = None;
                        self.active_diff_edit_id = Some(edit_id);
                        self.rebuild_diff_state();
                        host.emit_sftp_event(AppEvent::SftpEditDiffReady {
                            edit_id,
                            host_id,
                            remote_path: normalized,
                        });
                        changed = true;
                    }
                }
                SftpEvent::EditUploadCompleted {
                    edit_id,
                    host_id,
                    remote_path,
                    new_baseline_content,
                    new_baseline_hash,
                    new_mtime,
                    new_size,
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    if let Some(sess) = self.active_edits.iter_mut().find(|s| s.edit_id == edit_id)
                    {
                        sess.baseline_content = new_baseline_content.clone();
                        sess.baseline_hash = new_baseline_hash.clone();
                        sess.baseline_mtime = new_mtime;
                        sess.baseline_size = new_size;
                        sess.local_content = new_baseline_content;
                        sess.local_hash = new_baseline_hash;
                        sess.status = SftpEditStatus::Editing;
                        sess.conflict = None;
                        sess.last_error = None;
                    }
                    if self.active_diff_edit_id == Some(edit_id) {
                        self.active_diff_edit_id = None;
                        self.diff_state = DiffState::default();
                    }
                    host.emit_sftp_event(AppEvent::SftpEditUploaded {
                        edit_id,
                        host_id,
                        remote_path: normalized,
                    });
                    changed = true;
                }
                SftpEvent::EditConflictDetected {
                    edit_id,
                    host_id,
                    remote_path,
                    conflict,
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    if let Some(sess) = self.active_edits.iter_mut().find(|s| s.edit_id == edit_id)
                    {
                        sess.local_content = conflict.local_content.clone();
                        sess.status = SftpEditStatus::Conflict;
                        sess.conflict = Some(conflict);
                        sess.last_error = None;
                        self.active_diff_edit_id = Some(edit_id);
                        self.rebuild_diff_state();
                        host.emit_sftp_event(AppEvent::SftpEditConflict {
                            edit_id,
                            host_id,
                            remote_path: normalized,
                        });
                        changed = true;
                    }
                }
                SftpEvent::EditReloadedFromRemote {
                    edit_id,
                    baseline_content,
                    baseline_hash,
                    baseline_mtime,
                    baseline_size,
                    ..
                } => {
                    if let Some(sess) = self.active_edits.iter_mut().find(|s| s.edit_id == edit_id)
                    {
                        sess.baseline_content = baseline_content.clone();
                        sess.baseline_hash = baseline_hash.clone();
                        sess.baseline_mtime = baseline_mtime;
                        sess.baseline_size = baseline_size;
                        sess.local_content = baseline_content;
                        sess.local_hash = baseline_hash;
                        sess.status = SftpEditStatus::Editing;
                        sess.conflict = None;
                        sess.last_error = None;
                        if self.active_diff_edit_id == Some(edit_id) {
                            self.active_diff_edit_id = None;
                            self.diff_state = DiffState::default();
                        }
                        changed = true;
                    }
                }
                SftpEvent::EditSessionClosed {
                    edit_id,
                    host_id,
                    remote_path,
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    self.active_edits.retain(|s| s.edit_id != edit_id);
                    if self.active_diff_edit_id == Some(edit_id) {
                        self.active_diff_edit_id = None;
                        self.diff_state = DiffState::default();
                    }
                    host.emit_sftp_event(AppEvent::SftpEditClosed {
                        edit_id,
                        host_id,
                        remote_path: normalized,
                    });
                    changed = true;
                }
                SftpEvent::EditError {
                    edit_id,
                    host_id,
                    message,
                    ..
                } => {
                    if let Some(id) = edit_id
                        && let Some(sess) = self.active_edits.iter_mut().find(|s| s.edit_id == id)
                    {
                        sess.last_error = Some(message.clone());
                        if sess.status == SftpEditStatus::Uploading {
                            sess.status = if sess.conflict.is_some() {
                                SftpEditStatus::Conflict
                            } else {
                                SftpEditStatus::Modified
                            };
                        }
                    }
                    self.last_error = Some(message.clone());
                    host.emit_sftp_event(AppEvent::SftpError { host_id, message });
                    changed = true;
                }
                SftpEvent::Error { host_id, message } => {
                    if self.active_host_id.is_none() || self.active_host_id == Some(host_id) {
                        self.loading = false;
                        self.last_error = Some(message.clone());
                        self.status = SftpConnectionStatus::Error(message.clone());
                        host.emit_sftp_event(AppEvent::SftpError { host_id, message });
                        changed = true;
                    }
                }
            }
        }
        changed
    }

    /// Phase 2 (`Derive`): synchronizes SFTP target **Host** and directory with the currently
    /// focused **Pane** and its OSC 7 `CwdChanged` state.
    pub fn derive_focused_pane(
        &mut self,
        ctx: Option<&SftpTargetContext>,
        host: &mut dyn SftpHost,
    ) -> bool {
        let Some(ctx) = ctx else {
            return false;
        };

        let normalized_cwd = ctx.cwd.as_deref().map(normalize_remote_path);
        let pane_changed =
            self.active_pane_id != Some(ctx.pane_id) || self.active_host_id != Some(ctx.host_id);

        if pane_changed {
            let host_changed = self.active_host_id != Some(ctx.host_id);
            self.active_pane_id = Some(ctx.pane_id);
            self.active_host_id = Some(ctx.host_id);
            self.active_host_label = ctx.host_label.clone();
            self.active_connected = ctx.connected;
            self.observed_pane_cwd = normalized_cwd.clone();

            let next_path = normalized_cwd.unwrap_or_else(|| "/".to_owned());
            self.current_path = next_path.clone();
            if host_changed {
                self.entries.clear();
                self.file_table.clear_selection();
                self.last_error = None;
                self.status = if ctx.connected {
                    SftpConnectionStatus::Connecting
                } else {
                    SftpConnectionStatus::Disconnected
                };
            }
            if ctx.connected {
                self.loading = true;
                host.push_sftp_command(AppCommand::SftpNavigate {
                    host_id: ctx.host_id,
                    path: next_path.clone(),
                });
                host.emit_sftp_event(AppEvent::SftpTargetChanged {
                    host_id: ctx.host_id,
                    path: next_path,
                    followed_cwd: false,
                });
            } else {
                self.loading = false;
                self.status = SftpConnectionStatus::Disconnected;
            }
            return true;
        }

        let mut changed = false;
        let just_connected = !self.active_connected && ctx.connected;
        self.active_connected = ctx.connected;
        if self.active_host_label != ctx.host_label {
            self.active_host_label = ctx.host_label.clone();
            changed = true;
        }

        let mut navigated = false;
        // Focused Pane remained the same: check for an OSC 7 CWD transition.
        if let Some(new_cwd) = normalized_cwd
            && self.observed_pane_cwd.as_deref() != Some(new_cwd.as_str())
        {
            self.observed_pane_cwd = Some(new_cwd.clone());
            if self.follow_cwd && self.current_path != new_cwd {
                self.current_path = new_cwd.clone();
                if ctx.connected {
                    self.loading = true;
                    host.push_sftp_command(AppCommand::SftpNavigate {
                        host_id: ctx.host_id,
                        path: new_cwd.clone(),
                    });
                    host.emit_sftp_event(AppEvent::SftpTargetChanged {
                        host_id: ctx.host_id,
                        path: new_cwd,
                        followed_cwd: true,
                    });
                    navigated = true;
                }
                changed = true;
            }
        }

        if just_connected && !navigated && self.panel_open {
            self.status = SftpConnectionStatus::Connecting;
            self.loading = true;
            host.push_sftp_command(AppCommand::SftpNavigate {
                host_id: ctx.host_id,
                path: self.current_path.clone(),
            });
            changed = true;
        } else if !ctx.connected && self.status != SftpConnectionStatus::Disconnected {
            self.status = SftpConnectionStatus::Disconnected;
            self.loading = false;
            changed = true;
        }

        changed
    }

    /// Toggles whether the SFTP browser panel is visible.
    pub fn react_toggle_panel(&mut self, host: &mut dyn SftpHost) -> bool {
        self.panel_open = !self.panel_open;
        if self.panel_open
            && self.active_connected
            && let Some(host_id) = self.active_host_id
        {
            self.loading = true;
            host.push_sftp_command(AppCommand::SftpRefresh {
                host_id,
                path: self.current_path.clone(),
            });
        }
        true
    }

    /// Enables or disables automatic OSC 7 directory following. Re-enabling immediately syncs to
    /// the focused **Pane**'s latest observed CWD if it differs from the current SFTP path.
    pub fn react_set_follow_cwd(&mut self, enabled: bool, host: &mut dyn SftpHost) -> bool {
        if self.follow_cwd == enabled {
            return false;
        }
        self.follow_cwd = enabled;
        if enabled
            && let (Some(host_id), Some(pane_cwd)) =
                (self.active_host_id, self.observed_pane_cwd.clone())
            && self.current_path != pane_cwd
        {
            self.current_path = pane_cwd.clone();
            self.loading = true;
            host.push_sftp_command(AppCommand::SftpNavigate {
                host_id,
                path: pane_cwd.clone(),
            });
            host.emit_sftp_event(AppEvent::SftpTargetChanged {
                host_id,
                path: pane_cwd,
                followed_cwd: true,
            });
        }
        true
    }

    pub fn react_navigate(&mut self, path: &str, host: &mut dyn SftpHost) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let normalized = normalize_remote_path(path);
        self.current_path = normalized.clone();
        self.loading = true;
        self.last_error = None;
        host.push_sftp_command(AppCommand::SftpNavigate {
            host_id,
            path: normalized.clone(),
        });
        host.emit_sftp_event(AppEvent::SftpTargetChanged {
            host_id,
            path: normalized,
            followed_cwd: false,
        });
        true
    }

    pub fn react_navigate_up(&mut self, host: &mut dyn SftpHost) -> bool {
        let parent = parent_remote_path(&self.current_path);
        if parent == self.current_path {
            return false;
        }
        self.react_navigate(&parent, host)
    }

    pub fn react_refresh(&mut self, host: &mut dyn SftpHost) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        self.loading = true;
        self.last_error = None;
        host.push_sftp_command(AppCommand::SftpRefresh {
            host_id,
            path: self.current_path.clone(),
        });
        true
    }

    pub fn react_open_entry(&mut self, entry_path: &str, host: &mut dyn SftpHost) -> bool {
        let Some(entry) = self.entries.iter().find(|e| e.path == entry_path).cloned() else {
            return false;
        };
        if entry.is_dir() {
            self.react_navigate(&entry.path, host)
        } else {
            self.react_download_entry(&entry.path, None, host)
        }
    }

    pub fn react_create_dir(&mut self, name: &str, host: &mut dyn SftpHost) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.contains('/') {
            return false;
        }
        host.push_sftp_command(AppCommand::SftpCreateDir {
            host_id,
            parent_path: self.current_path.clone(),
            name: trimmed.to_owned(),
        });
        true
    }

    pub fn next_default_folder_name(&mut self) -> String {
        self.mkdir_counter += 1;
        format!("new-folder-{}", self.mkdir_counter)
    }

    pub fn react_rename(
        &mut self,
        old_path: &str,
        new_name_or_path: &str,
        host: &mut dyn SftpHost,
    ) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let old_norm = normalize_remote_path(old_path);
        let trimmed = new_name_or_path.trim();
        if trimmed.is_empty() {
            return false;
        }
        let new_norm = if trimmed.starts_with('/') {
            normalize_remote_path(trimmed)
        } else {
            join_remote_path(&parent_remote_path(&old_norm), trimmed)
        };
        if old_norm == new_norm {
            return false;
        }
        host.push_sftp_command(AppCommand::SftpRename {
            host_id,
            old_path: old_norm,
            new_path: new_norm,
        });
        true
    }

    pub fn react_delete_selected(&mut self, host: &mut dyn SftpHost) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let Some(entry) = self.selected_entry().cloned() else {
            return false;
        };
        let is_dir = entry.is_dir();
        host.push_sftp_command(AppCommand::SftpRequestDelete {
            host_id,
            path: entry.path,
            is_dir,
        });
        true
    }

    pub fn react_drop_files(&mut self, local_paths: Vec<PathBuf>, host: &mut dyn SftpHost) -> bool {
        self.drop_hovered = false;
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        if local_paths.is_empty() {
            return false;
        }
        host.push_sftp_command(AppCommand::SftpUploadFiles {
            host_id,
            local_paths,
            remote_dir: self.current_path.clone(),
        });
        true
    }

    pub fn react_download_entry(
        &mut self,
        remote_path: &str,
        local_dir: Option<&Path>,
        host: &mut dyn SftpHost,
    ) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let normalized = normalize_remote_path(remote_path);
        let raw_name = normalized
            .rsplit('/')
            .find(|seg| !seg.is_empty())
            .unwrap_or("download");
        let file_name = sanitize_local_filename(raw_name);
        let base_dir = local_dir.unwrap_or(&self.default_download_dir);
        let local_path = base_dir.join(file_name);
        host.push_sftp_command(AppCommand::SftpDownloadFile {
            host_id,
            remote_path: normalized,
            local_path,
        });
        true
    }

    pub fn react_download_dir(
        &mut self,
        remote_path: &str,
        local_parent_dir: Option<&Path>,
        host: &mut dyn SftpHost,
    ) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let normalized = normalize_remote_path(remote_path);
        let raw_name = normalized
            .rsplit('/')
            .find(|seg| !seg.is_empty())
            .unwrap_or("download");
        let folder_name = sanitize_local_filename(raw_name);
        let base_dir = local_parent_dir.unwrap_or(&self.default_download_dir);
        let local_dir = base_dir.join(folder_name);
        host.push_sftp_command(AppCommand::SftpDownloadDir {
            host_id,
            remote_path: normalized,
            local_dir,
        });
        true
    }

    pub fn react_download_selected(&mut self, host: &mut dyn SftpHost) -> bool {
        let Some(entry) = self.selected_entry().cloned() else {
            return false;
        };
        if entry.is_dir() {
            self.react_download_dir(&entry.path, None, host)
        } else {
            self.react_download_entry(&entry.path, None, host)
        }
    }

    pub fn react_resume_transfer(
        &mut self,
        transfer_id: SftpTransferId,
        host: &mut dyn SftpHost,
    ) -> bool {
        host.push_sftp_command(AppCommand::SftpResumeTransfer { transfer_id });
        true
    }

    pub fn react_cancel_transfer(
        &mut self,
        transfer_id: SftpTransferId,
        host: &mut dyn SftpHost,
    ) -> bool {
        host.push_sftp_command(AppCommand::SftpCancelTransfer { transfer_id });
        true
    }

    /// Requests opening `remote_path` in an isolated local safe-edit session.
    pub fn react_open_remote_edit(&mut self, remote_path: &str, host: &mut dyn SftpHost) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let normalized = normalize_remote_path(remote_path);
        host.push_sftp_command(AppCommand::SftpOpenRemoteEdit {
            host_id,
            remote_path: normalized,
            tab_id: None,
            pane_id: self.active_pane_id,
        });
        true
    }

    /// Opens the currently selected non-directory file in an isolated local safe-edit session.
    pub fn react_edit_selected(&mut self, host: &mut dyn SftpHost) -> bool {
        let Some(entry) = self.selected_entry().cloned() else {
            return false;
        };
        if entry.is_dir() {
            return false;
        }
        self.react_open_remote_edit(&entry.path, host)
    }

    /// Confirms upload after reviewing local changes in `DiffView`. Refuses to send a normal
    /// upload while the session is in `Conflict` state so remote concurrent edits are never
    /// silently overwritten.
    pub fn react_confirm_edit_upload(
        &mut self,
        edit_id: SftpEditId,
        host: &mut dyn SftpHost,
    ) -> bool {
        let Some(sess) = self.active_edits.iter_mut().find(|s| s.edit_id == edit_id) else {
            return false;
        };
        if sess.status != SftpEditStatus::Modified || sess.conflict.is_some() {
            return false;
        }
        sess.status = SftpEditStatus::Uploading;
        sess.last_error = None;
        host.push_sftp_command(AppCommand::SftpConfirmEditUpload { edit_id });
        true
    }

    /// Explicitly confirms force-overwriting a conflicting remote file after inspecting the
    /// conflict diff.
    pub fn react_force_edit_upload(
        &mut self,
        edit_id: SftpEditId,
        host: &mut dyn SftpHost,
    ) -> bool {
        let Some(sess) = self.active_edits.iter_mut().find(|s| s.edit_id == edit_id) else {
            return false;
        };
        if sess.status != SftpEditStatus::Conflict {
            return false;
        }
        sess.status = SftpEditStatus::Uploading;
        sess.last_error = None;
        host.push_sftp_command(AppCommand::SftpForceEditUpload { edit_id });
        true
    }

    /// Discards local conflicting edits and reloads the latest remote content into the session.
    pub fn react_reload_edit_from_remote(
        &mut self,
        edit_id: SftpEditId,
        host: &mut dyn SftpHost,
    ) -> bool {
        if !self.active_edits.iter().any(|s| s.edit_id == edit_id) {
            return false;
        }
        host.push_sftp_command(AppCommand::SftpReloadEditFromRemote { edit_id });
        true
    }

    /// Dismisses the `DiffView` preview modal without uploading or deleting the active session.
    pub fn react_cancel_diff_preview(&mut self) -> bool {
        if self.active_diff_edit_id.is_none() {
            return false;
        }
        self.active_diff_edit_id = None;
        true
    }

    /// Re-opens the `DiffView` preview modal for an active edit session.
    pub fn react_reopen_diff_preview(&mut self, edit_id: SftpEditId) -> bool {
        if !self.active_edits.iter().any(|s| s.edit_id == edit_id) {
            return false;
        }
        self.active_diff_edit_id = Some(edit_id);
        self.rebuild_diff_state();
        true
    }

    /// Requests closing `edit_id` and deleting its private local temp directory.
    pub fn react_close_edit_session(
        &mut self,
        edit_id: SftpEditId,
        host: &mut dyn SftpHost,
    ) -> bool {
        if !self.active_edits.iter().any(|s| s.edit_id == edit_id) {
            return false;
        }
        if self.active_diff_edit_id == Some(edit_id) {
            self.active_diff_edit_id = None;
        }
        host.push_sftp_command(AppCommand::SftpCloseEditSession { edit_id });
        true
    }

    fn rebuild_diff_state(&mut self) {
        let Some(sess) = self.active_diff_session() else {
            self.diff_state = DiffState::default();
            return;
        };
        let file_diff = if sess.status == SftpEditStatus::Conflict
            && let Some(conflict) = &sess.conflict
        {
            FileDiff::from_texts(
                &sess.remote_path,
                &conflict.remote_content,
                &conflict.local_content,
            )
        } else {
            FileDiff::from_texts(
                &sess.remote_path,
                &sess.baseline_content,
                &sess.local_content,
            )
        };
        let mut diff_state = DiffState::new(vec![file_diff]);
        diff_state.set_mode(self.diff_mode);
        self.diff_state = diff_state;
    }

    pub fn react_sort(&mut self, col: &str, dir: SortDir) {
        self.sort_col = col.to_owned();
        self.sort_dir = dir;
        self.file_table.set_sort(col, dir);
        self.apply_sort();
    }

    fn apply_sort(&mut self) {
        let col = self.sort_col.as_str();
        let dir = self.sort_dir;
        self.entries.sort_by(|a, b| {
            // Keep directories grouped ahead of files regardless of sort column.
            let kind_ord = match (
                a.kind == SftpEntryKind::Directory,
                b.kind == SftpEntryKind::Directory,
            ) {
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                _ => Ordering::Equal,
            };
            if kind_ord != Ordering::Equal {
                return kind_ord;
            }
            let primary = match col {
                "size" => a.size.cmp(&b.size),
                "modified" => a.modified_epoch_secs.cmp(&b.modified_epoch_secs),
                _ => rune_kit::natural_cmp(&a.name, &b.name),
            };
            let directed = dir.apply(primary);
            if directed != Ordering::Equal {
                directed
            } else {
                rune_kit::natural_cmp(&a.name, &b.name)
            }
        });
        self.rebuild_visible_entries();
    }

    fn rebuild_visible_entries(&mut self) {
        self.visible_entries = if self.show_hidden {
            self.entries.clone()
        } else {
            self.entries
                .iter()
                .filter(|e| !e.name.starts_with('.'))
                .cloned()
                .collect()
        };
    }

    fn upsert_transfer(&mut self, item: SftpTransferItem) {
        if let Some(existing) = self.transfers.iter_mut().find(|t| t.id == item.id) {
            *existing = item;
        } else {
            self.transfers.push(item);
        }
    }
}
