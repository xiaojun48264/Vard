//! Tier-2 SFTP browser feature crate (zero horizontal Cargo dependencies, `#![forbid(unsafe_code)]`,
//! narrow `&mut dyn SftpHost` seam per ADR-0003).

#![forbid(unsafe_code)]

mod view;

use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};

use app_kernel::{
    AppCommand, AppEvent, HostId, PaneId, SFTP_SYNC_DIFF_MAX_BYTES, SftpConnectionStatus,
    SftpEditConflict, SftpEditId, SftpEditStatus, SftpEntry, SftpEntryKind, SftpEvent, SftpHost,
    SftpSyncAction, SftpSyncDirection, SftpSyncPlan, SftpSyncProgress, SftpSyncReport,
    SftpTargetContext, SftpTransferId, SftpTransferItem, TabId, join_remote_path,
    normalize_remote_path, parent_remote_path, resolve_symlink_target_path,
    sanitize_local_filename,
};
use rune::TextEdit;
use rune_kit::diff::{DiffMode, DiffState, FileDiff};
use rune_kit::{SortDir, TableState};
use vt_core::{TerminalKey, TerminalModifiers};

pub use view::{
    SFTP_ARCHIVE_BANNER_KEY, SFTP_ARCHIVE_CANCEL_BTN_KEY, SFTP_CD_TERMINAL_BTN_KEY,
    SFTP_CHMOD_CANCEL_BTN_KEY, SFTP_CHMOD_CONFIRM_BTN_KEY, SFTP_CHMOD_ERROR_KEY,
    SFTP_CHMOD_MODAL_KEY, SFTP_CHMOD_OCTAL_INPUT_KEY, SFTP_CHMOD_RECURSIVE_SWITCH_KEY,
    SFTP_COPY_PATH_BTN_KEY, SFTP_DELETE_BTN_KEY, SFTP_DIFF_CANCEL_BTN_KEY,
    SFTP_DIFF_CLOSE_SESSION_BTN_KEY, SFTP_DIFF_CONFIRM_BTN_KEY, SFTP_DIFF_CONFLICT_BANNER_KEY,
    SFTP_DIFF_DIALOG_KEY, SFTP_DIFF_DIALOG_PANEL_KEY, SFTP_DIFF_FORCE_BTN_KEY,
    SFTP_DIFF_MODE_BTN_KEY, SFTP_DIFF_RELOAD_BTN_KEY, SFTP_DIFF_VIEW_KEY, SFTP_DOWNLOAD_BTN_KEY,
    SFTP_DUAL_PANE_BTN_KEY, SFTP_EDIT_BANNER_KEY, SFTP_EDIT_BTN_KEY, SFTP_FILE_TABLE_KEY,
    SFTP_FILTER_BAR_KEY, SFTP_FILTER_CLEAR_BTN_KEY, SFTP_FILTER_INPUT_KEY, SFTP_FOLLOW_CWD_BTN_KEY,
    SFTP_MKDIR_BTN_KEY, SFTP_NAME_PROMPT_CANCEL_BTN_KEY, SFTP_NAME_PROMPT_CONFIRM_BTN_KEY,
    SFTP_NAME_PROMPT_INPUT_KEY, SFTP_NAME_PROMPT_KEY, SFTP_PANEL_KEY, SFTP_PATH_BAR_KEY,
    SFTP_PATH_CANCEL_BTN_KEY, SFTP_PATH_INPUT_KEY, SFTP_PEER_LOCAL_BTN_KEY, SFTP_PEER_PANE_KEY,
    SFTP_PEER_TRANSFER_IN_KEY, SFTP_PEER_TRANSFER_OUT_KEY, SFTP_PEER_UP_BTN_KEY,
    SFTP_PREVIEW_BODY_KEY, SFTP_PREVIEW_CLOSE_BTN_KEY, SFTP_PREVIEW_DIALOG_KEY,
    SFTP_PREVIEW_DIALOG_PANEL_KEY, SFTP_PREVIEW_ERROR_KEY, SFTP_REFRESH_BTN_KEY,
    SFTP_RENAME_BTN_KEY, SFTP_SHOW_HIDDEN_BTN_KEY, SFTP_SYNC_CANCEL_BTN_KEY,
    SFTP_SYNC_DELETE_CONFIRM_CANCEL_BTN_KEY, SFTP_SYNC_DELETE_CONFIRM_KEY,
    SFTP_SYNC_DELETE_CONFIRM_OK_BTN_KEY, SFTP_SYNC_DELETE_CONFIRM_PANEL_KEY,
    SFTP_SYNC_DELETE_SWITCH_KEY, SFTP_SYNC_DIALOG_KEY, SFTP_SYNC_DIALOG_PANEL_KEY,
    SFTP_SYNC_DIFF_VIEW_KEY, SFTP_SYNC_DRY_RUN_BTN_KEY, SFTP_SYNC_ERROR_KEY,
    SFTP_SYNC_EXECUTE_BTN_KEY, SFTP_SYNC_REPORT_KEY, SFTP_SYNC_SUMMARY_KEY,
    SFTP_TRANSFER_CLEAR_BTN_KEY, SFTP_TRANSFER_FOOTER_BTN_KEY, SFTP_TRANSFER_POPOVER_KEY,
    SFTP_TRANSFER_QUEUE_KEY, SFTP_UP_BTN_KEY, SftpContextHandler, SftpContextTarget,
    build_sftp_chmod_overlay, build_sftp_diff_overlay, build_sftp_panel,
    build_sftp_panel_with_context, build_sftp_preview_overlay,
    build_sftp_sync_delete_confirm_overlay, build_sftp_sync_overlay, build_transfer_footer_trigger,
    build_transfer_popover, sftp_chmod_bit_key, sftp_peer_host_btn_key, sftp_sync_delete_path_key,
    sftp_sync_entry_key,
};

/// Secondary pane target when dual-pane SFTP mode is enabled (Local <-> Remote or Host A <-> Host B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SftpPeerTarget {
    Local {
        path: PathBuf,
    },
    Remote {
        host_id: HostId,
        host_label: String,
        path: String,
    },
}

/// Active `chmod` POSIX permissions modal state (`click_outside = false`, `12px` radius).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpChmodModalState {
    pub host_id: HostId,
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    /// Full 12-bit POSIX mode (`0..=0o7777`, preserving setuid/setgid/sticky special bits).
    pub mode: u32,
    /// Editable 3- or 4-digit octal string synchronized with the 3×3 `r/w/x` checkboxes.
    pub octal_input: String,
    /// Whether to apply permissions recursively across subdirectories/files (`is_dir == true`).
    pub recursive: bool,
    /// Validation message when `octal_input` is not a valid 3- or 4-digit octal value.
    pub validation_error: Option<String>,
}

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

/// Read-only quick preview modal state for a small remote text/JSON/log/config file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpPreviewUi {
    pub host_id: HostId,
    pub remote_path: String,
    pub loading: bool,
    pub content: String,
    pub byte_len: u64,
    pub error: Option<String>,
}

/// Pre-flight bidirectional (`local <-> remote`) incremental sync preview state (with `prod` delete guard).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpSyncUi {
    pub host_id: HostId,
    pub host_label: String,
    pub is_prod: bool,
    pub direction: SftpSyncDirection,
    pub local_root: PathBuf,
    pub remote_root: String,
    pub plan: Option<SftpSyncPlan>,
    pub scanning: bool,
    pub include_delete: bool,
    /// Set only after the explicit second-step strong confirmation for `prod` deletion.
    pub delete_confirmed: bool,
    pub show_delete_confirm: bool,
    pub executing: bool,
    pub last_dry_run: bool,
    pub progress: Option<SftpSyncProgress>,
    pub report: Option<SftpSyncReport>,
    pub error: Option<String>,
    pub selected_relative_path: Option<String>,
    pub diff_relative_path: Option<String>,
    pub diff_loading: bool,
    pub diff_error: Option<String>,
}

/// Streaming remote archive download progress/status projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpArchiveUi {
    pub host_id: HostId,
    pub remote_path: String,
    pub local_path: PathBuf,
    pub bytes_transferred: u64,
    pub used_fallback: bool,
    pub completed: bool,
    pub error: Option<String>,
}

/// Effects computed during Phase 2 (`Derive`) and only dispatched to the host during Phase 3
/// (`React`), preserving `Ingest -> Derive -> React -> Persist` purity.
#[derive(Clone, Debug)]
enum PendingSftpEffect {
    Command(AppCommand),
    Event(AppEvent),
}

/// Maximum number of remote directory listings kept in the bounded in-memory stale-while-revalidate
/// cache for instant parent/child SFTP navigation (cleared on Vault lock).
const MAX_DIR_CACHE_ENTRIES: usize = 64;

/// Cached directory snapshot with precomputed natural-sort name ranks and `path -> index` lookup
/// so cache-hit navigation and incremental `FileTypesDetected` patches stay O(k) without
/// re-running expensive natural string comparisons.
#[derive(Clone)]
struct CachedDirEntries {
    entries: Vec<SftpEntry>,
    name_ranks: Vec<usize>,
    index_by_path: HashMap<String, usize>,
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
    name_ranks: Vec<usize>,
    entry_index_by_path: HashMap<String, usize>,
    visible_indices: Vec<usize>,
    dir_cache: HashMap<(HostId, String), CachedDirEntries>,
    dir_cache_order: VecDeque<(HostId, String)>,
    host_home_dirs: HashMap<HostId, String>,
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
    path_editing: bool,
    path_edit: TextEdit,
    path_edit_focused: bool,
    filter_query: String,
    filter_edit: TextEdit,
    filter_focused: bool,
    chmod_modal: Option<SftpChmodModalState>,
    chmod_octal_edit: TextEdit,
    chmod_octal_focused: bool,
    dual_pane: bool,
    peer_target: SftpPeerTarget,
    peer_entries: Vec<SftpEntry>,
    peer_index_by_path: HashMap<String, usize>,
    pub peer_table: TableState,
    peer_selected_path: Option<String>,
    peer_loading: bool,
    peer_error: Option<String>,
    available_hosts: Vec<(HostId, String)>,
    preview: Option<SftpPreviewUi>,
    sync: Option<SftpSyncUi>,
    sync_diff_state: DiffState,
    archive: Option<SftpArchiveUi>,
    pending_effects: VecDeque<PendingSftpEffect>,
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
        let peer_table = TableState::new().key("vard-sftp-peer-table");

        let default_download_dir = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(|h| PathBuf::from(h).join("Downloads"))
            .unwrap_or_else(std::env::temp_dir);

        Self {
            panel_open: false,
            follow_cwd: false,
            active_pane_id: None,
            active_host_id: None,
            active_host_label: String::new(),
            active_connected: false,
            current_path: ".".to_owned(),
            observed_pane_cwd: None,
            status: SftpConnectionStatus::Disconnected,
            loading: false,
            last_error: None,
            entries: Vec::new(),
            name_ranks: Vec::new(),
            entry_index_by_path: HashMap::new(),
            visible_indices: Vec::new(),
            dir_cache: HashMap::new(),
            dir_cache_order: VecDeque::new(),
            host_home_dirs: HashMap::new(),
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
            default_download_dir: default_download_dir.clone(),
            mkdir_counter: 0,
            name_prompt: None,
            name_prompt_edit: TextEdit::default(),
            name_prompt_focused: false,
            path_editing: false,
            path_edit: TextEdit::default(),
            path_edit_focused: false,
            filter_query: String::new(),
            filter_edit: TextEdit::default(),
            filter_focused: false,
            chmod_modal: None,
            chmod_octal_edit: TextEdit::default(),
            chmod_octal_focused: false,
            dual_pane: false,
            peer_target: SftpPeerTarget::Local {
                path: default_download_dir.clone(),
            },
            peer_entries: Vec::new(),
            peer_index_by_path: HashMap::new(),
            peer_table,
            peer_selected_path: None,
            peer_loading: false,
            peer_error: None,
            available_hosts: Vec::new(),
            preview: None,
            sync: None,
            sync_diff_state: DiffState::default(),
            archive: None,
            pending_effects: VecDeque::new(),
        }
    }

    fn queue_pending_command(&mut self, cmd: AppCommand) {
        self.pending_effects
            .push_back(PendingSftpEffect::Command(cmd));
    }

    fn queue_pending_event(&mut self, event: AppEvent) {
        self.pending_effects
            .push_back(PendingSftpEffect::Event(event));
    }

    /// Phase 3 (`React`): drains effects queued by Phase 2 (`Derive`) to the narrow `SftpHost`
    /// seam. This is the only place where derive-computed navigation commands/events are emitted.
    pub fn react_pending(&mut self, host: &mut dyn SftpHost) -> bool {
        let mut changed = false;
        while let Some(effect) = self.pending_effects.pop_front() {
            match effect {
                PendingSftpEffect::Command(cmd) => host.push_sftp_command(cmd),
                PendingSftpEffect::Event(event) => host.emit_sftp_event(event),
            }
            changed = true;
        }
        changed
    }

    pub fn dual_pane(&self) -> bool {
        self.dual_pane
    }

    pub fn peer_target(&self) -> &SftpPeerTarget {
        &self.peer_target
    }

    pub fn peer_entries(&self) -> &[SftpEntry] {
        &self.peer_entries
    }

    pub fn peer_selected_path(&self) -> Option<&str> {
        self.peer_selected_path.as_deref()
    }

    pub fn peer_loading(&self) -> bool {
        self.peer_loading
    }

    pub fn peer_error(&self) -> Option<&str> {
        self.peer_error.as_deref()
    }

    pub fn available_hosts(&self) -> &[(HostId, String)] {
        &self.available_hosts
    }

    pub fn set_available_hosts(&mut self, hosts: Vec<(HostId, String)>) -> bool {
        if self.available_hosts == hosts {
            return false;
        }
        self.available_hosts = hosts;
        true
    }

    pub fn set_peer_entries_for_test(&mut self, entries: Vec<SftpEntry>) {
        self.peer_entries = entries;
        self.rebuild_peer_index();
        self.peer_loading = false;
        self.peer_error = None;
    }

    fn rebuild_peer_index(&mut self) {
        self.peer_index_by_path.clear();
        self.peer_index_by_path.reserve(self.peer_entries.len());
        for (idx, entry) in self.peer_entries.iter().enumerate() {
            self.peer_index_by_path.insert(entry.path.clone(), idx);
        }
    }

    fn prune_stale_peer_selection(&mut self) {
        let still_present = self
            .peer_selected_path
            .as_deref()
            .is_some_and(|p| self.peer_index_by_path.contains_key(p));
        if !still_present {
            self.peer_selected_path = None;
            self.peer_table.clear_selection();
        }
    }

    /// Toggles optional dual-pane SFTP mode, returning the initial off-UI directory listing
    /// command when turning dual-pane on.
    pub fn toggle_dual_pane(&mut self) -> Option<AppCommand> {
        self.dual_pane = !self.dual_pane;
        if self.dual_pane {
            self.peer_refresh_command()
        } else {
            None
        }
    }

    /// Switches the secondary pane to Local filesystem browsing (`Local <-> Remote`).
    pub fn select_peer_local(&mut self, path: Option<PathBuf>) -> AppCommand {
        let next = path.unwrap_or_else(|| self.default_download_dir.clone());
        self.peer_target = SftpPeerTarget::Local { path: next.clone() };
        self.peer_entries.clear();
        self.peer_index_by_path.clear();
        self.peer_table.clear_selection();
        self.peer_selected_path = None;
        self.peer_loading = true;
        self.peer_error = None;
        AppCommand::SftpListLocalDir { path: next }
    }

    /// Switches the secondary pane to another remote **Host** (`Host A <-> Host B`).
    pub fn select_peer_remote(&mut self, host_id: HostId, host_label: String) -> AppCommand {
        let path = "/".to_owned();
        self.peer_target = SftpPeerTarget::Remote {
            host_id,
            host_label,
            path: path.clone(),
        };
        self.peer_entries.clear();
        self.peer_index_by_path.clear();
        self.peer_table.clear_selection();
        self.peer_selected_path = None;
        self.peer_loading = true;
        self.peer_error = None;
        AppCommand::SftpNavigate { host_id, path }
    }

    pub fn select_peer_entry(&mut self, path: String) {
        self.peer_table.select(&path);
        self.peer_selected_path = Some(path);
    }

    pub fn selected_peer_entry(&self) -> Option<&SftpEntry> {
        let selected = self.peer_selected_path.as_deref()?;
        if let Some(&idx) = self.peer_index_by_path.get(selected) {
            return self.peer_entries.get(idx);
        }
        self.peer_entries.iter().find(|e| e.path == selected)
    }

    pub fn peer_entry_by_path(&self, path: &str) -> Option<&SftpEntry> {
        if let Some(&idx) = self.peer_index_by_path.get(path) {
            return self.peer_entries.get(idx);
        }
        self.peer_entries.iter().find(|e| e.path == path)
    }

    pub fn peer_refresh_command(&mut self) -> Option<AppCommand> {
        self.peer_loading = true;
        self.peer_error = None;
        match &self.peer_target {
            SftpPeerTarget::Local { path } => {
                Some(AppCommand::SftpListLocalDir { path: path.clone() })
            }
            SftpPeerTarget::Remote { host_id, path, .. } => Some(AppCommand::SftpRefresh {
                host_id: *host_id,
                path: path.clone(),
            }),
        }
    }

    pub fn peer_navigate_up(&mut self) -> Option<AppCommand> {
        match &mut self.peer_target {
            SftpPeerTarget::Local { path } => {
                let parent = path.parent().map(Path::to_path_buf)?;
                *path = parent.clone();
                self.peer_selected_path = None;
                self.peer_table.clear_selection();
                self.peer_loading = true;
                self.peer_error = None;
                Some(AppCommand::SftpListLocalDir { path: parent })
            }
            SftpPeerTarget::Remote { host_id, path, .. } => {
                let parent = parent_remote_path(path);
                *path = parent.clone();
                self.peer_selected_path = None;
                self.peer_table.clear_selection();
                self.peer_loading = true;
                self.peer_error = None;
                Some(AppCommand::SftpNavigate {
                    host_id: *host_id,
                    path: parent,
                })
            }
        }
    }

    pub fn peer_open_entry(&mut self, entry: &SftpEntry) -> Option<AppCommand> {
        if !entry.is_dir() {
            self.select_peer_entry(entry.path.clone());
            return None;
        }
        match &mut self.peer_target {
            SftpPeerTarget::Local { path } => {
                let next = PathBuf::from(&entry.path);
                *path = next.clone();
                self.peer_selected_path = None;
                self.peer_table.clear_selection();
                self.peer_loading = true;
                self.peer_error = None;
                Some(AppCommand::SftpListLocalDir { path: next })
            }
            SftpPeerTarget::Remote { host_id, path, .. } => {
                let next = normalize_remote_path(&entry.path);
                *path = next.clone();
                self.peer_selected_path = None;
                self.peer_table.clear_selection();
                self.peer_loading = true;
                self.peer_error = None;
                Some(AppCommand::SftpNavigate {
                    host_id: *host_id,
                    path: next,
                })
            }
        }
    }

    /// Emits a transfer command from the primary remote pane to the secondary peer pane
    /// (Remote -> Local download, or Host A -> Host B bounded streaming transfer).
    pub fn transfer_primary_to_peer(&self) -> Option<AppCommand> {
        let source_host_id = self.active_host_id?;
        let entry = self.selected_entry()?;
        match &self.peer_target {
            SftpPeerTarget::Local { path } => {
                let local_target = path.join(sanitize_local_filename(&entry.name));
                if entry.is_dir() {
                    Some(AppCommand::SftpDownloadDir {
                        host_id: source_host_id,
                        remote_path: entry.path.clone(),
                        local_dir: local_target,
                    })
                } else {
                    Some(AppCommand::SftpDownloadFile {
                        host_id: source_host_id,
                        remote_path: entry.path.clone(),
                        local_path: local_target,
                    })
                }
            }
            SftpPeerTarget::Remote {
                host_id: dest_host_id,
                path: dest_dir,
                ..
            } => {
                if entry.is_dir() {
                    return None;
                }
                let safe_name = sanitize_local_filename(&entry.name);
                let dest_path = join_remote_path(dest_dir, &safe_name);
                Some(AppCommand::SftpTransferHostToHost {
                    source_host_id,
                    source_path: entry.path.clone(),
                    dest_host_id: *dest_host_id,
                    dest_path,
                })
            }
        }
    }

    /// Emits a transfer command from the secondary peer pane to the primary remote pane
    /// (Local -> Remote upload, or Host B -> Host A bounded streaming transfer).
    pub fn transfer_peer_to_primary(&self) -> Option<AppCommand> {
        let dest_host_id = self.active_host_id?;
        let entry = self.selected_peer_entry()?;
        match &self.peer_target {
            SftpPeerTarget::Local { .. } => Some(AppCommand::SftpUploadFiles {
                host_id: dest_host_id,
                local_paths: vec![PathBuf::from(&entry.path)],
                remote_dir: self.current_path.clone(),
            }),
            SftpPeerTarget::Remote {
                host_id: source_host_id,
                ..
            } => {
                if entry.is_dir() {
                    return None;
                }
                let safe_name = sanitize_local_filename(&entry.name);
                let dest_path = join_remote_path(&self.current_path, &safe_name);
                Some(AppCommand::SftpTransferHostToHost {
                    source_host_id: *source_host_id,
                    source_path: entry.path.clone(),
                    dest_host_id,
                    dest_path,
                })
            }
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

    /// Number of entries currently visible after hidden-file and inline search filters.
    pub fn visible_len(&self) -> usize {
        self.visible_indices.len()
    }

    /// Borrows the `idx`-th visible entry without cloning.
    pub fn visible_entry(&self, idx: usize) -> &SftpEntry {
        &self.entries[self.visible_indices[idx]]
    }

    /// Looks up an active entry by exact remote path in O(1).
    pub fn entry_by_path(&self, path: &str) -> Option<&SftpEntry> {
        let &idx = self.entry_index_by_path.get(path)?;
        self.entries.get(idx)
    }

    /// Borrowed slice-view of entries currently visible in the SFTP file table (zero entry clones).
    pub fn visible_entries(&self) -> Vec<&SftpEntry> {
        self.visible_indices
            .iter()
            .map(|&idx| &self.entries[idx])
            .collect()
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

    /// Returns transfers scoped strictly to the currently active SSH connection (`active_host_id`),
    /// including Host-to-Host transfers where `active_host_id` is either source or destination.
    pub fn active_transfers(&self) -> Vec<&SftpTransferItem> {
        let Some(active_host_id) = self.active_host_id else {
            return Vec::new();
        };
        self.transfers
            .iter()
            .filter(|item| {
                item.host_id == active_host_id || item.peer_host_id == Some(active_host_id)
            })
            .collect()
    }

    /// Returns `true` when the active SSH connection has at least one finished, failed, cancelled,
    /// or paused transfer that can be cleared without interrupting in-flight transfers.
    pub fn has_clearable_active_transfers(&self) -> bool {
        self.active_transfers()
            .into_iter()
            .any(|item| !item.status.is_active())
    }

    /// Clears all non-active (`Completed`, `Failed`, `Cancelled`, `Paused`) transfer entries
    /// belonging to `host_id` while preserving any currently `Queued` or `Running` transfers.
    pub fn clear_transfers_for_host(&mut self, host_id: HostId) -> usize {
        let before = self.transfers.len();
        self.transfers.retain(|item| {
            let matches_host = item.host_id == host_id || item.peer_host_id == Some(host_id);
            !(matches_host && !item.status.is_active())
        });
        before.saturating_sub(self.transfers.len())
    }

    /// Clears inactive transfers for the active SSH connection and notifies the SFTP runtime.
    pub fn react_clear_transfers(&mut self, host: &mut dyn SftpHost) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let removed = self.clear_transfers_for_host(host_id);
        host.push_sftp_command(AppCommand::SftpClearTransfers { host_id });
        removed > 0
    }

    pub fn active_edit_sessions(&self) -> &[SftpEditSessionUi] {
        &self.active_edits
    }

    pub fn is_diff_modal_open(&self) -> bool {
        self.active_diff_session().is_some()
    }

    pub fn is_chmod_modal_open(&self) -> bool {
        self.chmod_modal.is_some()
    }

    // ---- Quick file preview (bounded, read-only, off-UI) ----

    pub fn preview(&self) -> Option<&SftpPreviewUi> {
        self.preview.as_ref()
    }

    pub fn is_preview_modal_open(&self) -> bool {
        self.preview.is_some()
    }

    pub fn close_preview(&mut self) -> bool {
        self.preview.take().is_some()
    }

    /// Opens the read-only quick preview modal and returns the off-UI `SftpQuickPreview` command.
    pub fn react_quick_preview(&mut self, remote_path: &str) -> Option<AppCommand> {
        let host_id = self.active_host_id?;
        let normalized = normalize_remote_path(remote_path);
        self.preview = Some(SftpPreviewUi {
            host_id,
            remote_path: normalized.clone(),
            loading: true,
            content: String::new(),
            byte_len: 0,
            error: None,
        });
        Some(AppCommand::SftpQuickPreview {
            host_id,
            remote_path: normalized,
        })
    }

    // ---- Streaming remote archive download ----

    pub fn archive(&self) -> Option<&SftpArchiveUi> {
        self.archive.as_ref()
    }

    /// Starts a streaming `tar.gz` download for a remote directory into the default download dir.
    pub fn react_download_dir_archive(&mut self, remote_path: &str) -> Option<AppCommand> {
        let host_id = self.active_host_id?;
        let normalized = normalize_remote_path(remote_path);
        let raw_name = normalized
            .rsplit('/')
            .find(|seg| !seg.is_empty())
            .unwrap_or("archive");
        let local_path = self
            .default_download_dir
            .join(format!("{}.tar.gz", sanitize_local_filename(raw_name)));
        self.archive = Some(SftpArchiveUi {
            host_id,
            remote_path: normalized.clone(),
            local_path: local_path.clone(),
            bytes_transferred: 0,
            used_fallback: false,
            completed: false,
            error: None,
        });
        Some(AppCommand::SftpDownloadDirArchive {
            host_id,
            remote_path: normalized,
            local_archive_path: local_path,
        })
    }

    /// Requests cancellation of the active streaming archive download.
    pub fn react_cancel_archive_download(&mut self) -> Option<AppCommand> {
        let archive = self.archive.as_ref()?;
        if archive.completed {
            return None;
        }
        Some(AppCommand::SftpCancelArchiveDownload {
            host_id: archive.host_id,
            remote_path: archive.remote_path.clone(),
        })
    }

    // ---- Local -> remote incremental sync with prod delete guard ----

    pub fn sync_ui(&self) -> Option<&SftpSyncUi> {
        self.sync.as_ref()
    }

    pub fn is_sync_preview_open(&self) -> bool {
        self.sync.is_some()
    }

    pub fn is_sync_delete_confirm_open(&self) -> bool {
        self.sync
            .as_ref()
            .is_some_and(|sync| sync.show_delete_confirm)
    }

    pub fn sync_diff_state(&self) -> &DiffState {
        &self.sync_diff_state
    }

    pub fn sync_diff_state_mut(&mut self) -> &mut DiffState {
        &mut self.sync_diff_state
    }

    pub fn sync_diff_relative_path(&self) -> Option<&str> {
        self.sync
            .as_ref()
            .and_then(|s| s.diff_relative_path.as_deref())
    }

    /// Computes the traversal-safe local root paired with `remote_path` for incremental sync.
    pub fn sync_local_root_for_remote_dir(&self, remote_path: &str) -> PathBuf {
        let normalized = normalize_remote_path(remote_path);
        let raw_name = normalized
            .rsplit('/')
            .find(|seg| !seg.is_empty())
            .unwrap_or("sync");
        self.default_download_dir
            .join(sanitize_local_filename(raw_name))
    }

    /// Opens the pre-flight incremental sync preview and requests off-UI plan computation.
    ///
    /// Deletion of extraneous remote files always starts disabled (mandatory `prod` safety default).
    pub fn react_open_sync_preview(
        &mut self,
        remote_path: &str,
        host_label: &str,
        is_prod: bool,
    ) -> Option<AppCommand> {
        let host_id = self.active_host_id?;
        let normalized_remote = normalize_remote_path(remote_path);
        let local_root = self.sync_local_root_for_remote_dir(&normalized_remote);
        self.sync = Some(SftpSyncUi {
            host_id,
            host_label: host_label.to_owned(),
            is_prod,
            direction: SftpSyncDirection::LocalToRemote,
            local_root: local_root.clone(),
            remote_root: normalized_remote.clone(),
            plan: None,
            scanning: false,
            include_delete: false,
            delete_confirmed: false,
            show_delete_confirm: false,
            executing: false,
            last_dry_run: false,
            progress: None,
            report: None,
            error: None,
            selected_relative_path: None,
            diff_relative_path: None,
            diff_loading: false,
            diff_error: None,
        });
        self.sync_diff_state = DiffState::default();
        Some(AppCommand::SftpComputeSyncPlan {
            host_id,
            direction: SftpSyncDirection::LocalToRemote,
            local_root,
            remote_root: normalized_remote,
        })
    }

    /// Switches sync direction (`LocalToRemote` vs `RemoteToLocal`), revokes any prior delete
    /// confirmation, and triggers a fresh off-UI plan scan.
    pub fn react_sync_set_direction(&mut self, direction: SftpSyncDirection) -> Option<AppCommand> {
        let (host_id, local_root, remote_root) = {
            let sync = self.sync.as_mut()?;
            if sync.executing || sync.direction == direction {
                return None;
            }
            sync.direction = direction;
            sync.plan = None;
            sync.scanning = false;
            sync.include_delete = false;
            sync.delete_confirmed = false;
            sync.show_delete_confirm = false;
            sync.progress = None;
            sync.report = None;
            sync.error = None;
            sync.selected_relative_path = None;
            sync.diff_relative_path = None;
            sync.diff_loading = false;
            sync.diff_error = None;
            (
                sync.host_id,
                sync.local_root.clone(),
                sync.remote_root.clone(),
            )
        };
        self.sync_diff_state = DiffState::default();
        self.queue_pending_command(AppCommand::SftpRevokeSyncDelete { host_id });
        Some(AppCommand::SftpComputeSyncPlan {
            host_id,
            direction,
            local_root,
            remote_root,
        })
    }

    /// Updates the local directory root for incremental sync (from system folder picker) and
    /// rescans the sync plan off the UI thread.
    pub fn react_sync_set_local_root(&mut self, local_root: PathBuf) -> Option<AppCommand> {
        let (host_id, direction, remote_root) = {
            let sync = self.sync.as_mut()?;
            if sync.executing {
                return None;
            }
            sync.local_root = local_root.clone();
            sync.plan = None;
            sync.scanning = false;
            sync.include_delete = false;
            sync.delete_confirmed = false;
            sync.show_delete_confirm = false;
            sync.progress = None;
            sync.report = None;
            sync.error = None;
            sync.selected_relative_path = None;
            sync.diff_relative_path = None;
            sync.diff_loading = false;
            sync.diff_error = None;
            (sync.host_id, sync.direction, sync.remote_root.clone())
        };
        self.sync_diff_state = DiffState::default();
        self.queue_pending_command(AppCommand::SftpRevokeSyncDelete { host_id });
        Some(AppCommand::SftpComputeSyncPlan {
            host_id,
            direction,
            local_root,
            remote_root,
        })
    }

    /// Toggles `--delete` in the sync preview; in `prod` this only opens the strong confirm dialog
    /// until the user explicitly passes the second-step confirmation.
    pub fn react_sync_toggle_delete(&mut self) -> bool {
        let Some(sync) = self.sync.as_mut() else {
            return false;
        };
        if sync.is_prod && !sync.delete_confirmed {
            let Some(plan) = sync.plan.as_ref() else {
                return false;
            };
            if plan.delete_paths().is_empty() {
                sync.show_delete_confirm = false;
                sync.include_delete = false;
                sync.delete_confirmed = false;
                sync.error = Some("当前预览计划无可删除的多余文件，无需启用删除。".to_owned());
                return true;
            }
            sync.error = None;
            sync.show_delete_confirm = true;
            return true;
        }
        sync.include_delete = !sync.include_delete;
        let revoked = sync.is_prod && !sync.include_delete && sync.delete_confirmed;
        if sync.is_prod && !sync.include_delete {
            sync.delete_confirmed = false;
        }
        let host_id = if revoked { Some(sync.host_id) } else { None };
        if let Some(host_id) = host_id {
            self.queue_pending_command(AppCommand::SftpRevokeSyncDelete { host_id });
        }
        true
    }

    /// Explicit second-step confirmation enabling remote deletion in `prod`.
    ///
    /// Also queues an explicit runtime authorization command carrying the exact previewed delete
    /// paths; the desktop SFTP runtime independently re-validates prod environment, preview plan,
    /// and confirmation state before allowing any production deletion.
    pub fn confirm_sync_delete(&mut self) -> bool {
        let authorization = {
            let Some(sync) = self.sync.as_mut() else {
                return false;
            };
            if !sync.show_delete_confirm {
                return false;
            }
            let Some(delete_paths) = sync.plan.as_ref().map(SftpSyncPlan::delete_paths) else {
                return false;
            };
            if delete_paths.is_empty() {
                sync.show_delete_confirm = false;
                sync.include_delete = false;
                sync.delete_confirmed = false;
                sync.error = Some("当前预览计划无可删除的多余文件，无需启用删除。".to_owned());
                return false;
            }
            sync.delete_confirmed = true;
            sync.include_delete = true;
            sync.show_delete_confirm = false;
            Some((
                sync.host_id,
                sync.local_root.clone(),
                sync.remote_root.clone(),
                delete_paths,
            ))
        };
        if let Some((host_id, local_root, remote_root, delete_paths)) = authorization {
            self.queue_pending_command(AppCommand::SftpConfirmSyncDelete {
                host_id,
                local_root,
                remote_root,
                delete_paths,
            });
        }
        true
    }

    /// Cancels the second-step delete confirmation without enabling deletion.
    pub fn cancel_sync_delete(&mut self) -> bool {
        let (was_open, host_id, revoked) = {
            let Some(sync) = self.sync.as_mut() else {
                return false;
            };
            let was_open = sync.show_delete_confirm;
            let revoked = sync.delete_confirmed;
            sync.show_delete_confirm = false;
            sync.include_delete = false;
            sync.delete_confirmed = false;
            (was_open, sync.host_id, revoked)
        };
        if was_open || revoked {
            self.queue_pending_command(AppCommand::SftpRevokeSyncDelete { host_id });
        }
        was_open
    }

    /// Closes the sync preview dialog and clears transient diff state.
    pub fn close_sync_preview(&mut self) -> bool {
        let cancel_host = self
            .sync
            .as_ref()
            .filter(|sync| sync.scanning || sync.executing)
            .map(|sync| sync.host_id);
        let host_id = self.sync.as_ref().map(|sync| sync.host_id);
        let had = self.sync.take().is_some();
        if let Some(host_id) = cancel_host {
            self.queue_pending_command(AppCommand::SftpCancelSync { host_id });
        }
        if let Some(host_id) = host_id {
            self.queue_pending_command(AppCommand::SftpRevokeSyncDelete { host_id });
        }
        self.sync_diff_state = DiffState::default();
        had
    }

    /// Requests cancellation of an in-flight sync execution while keeping the dialog open.
    pub fn react_sync_cancel(&mut self) -> Option<AppCommand> {
        let sync = self.sync.as_ref()?;
        if !sync.executing {
            return None;
        }
        Some(AppCommand::SftpCancelSync {
            host_id: sync.host_id,
        })
    }

    /// Defense-in-depth effective delete authorization. For `prod`, remote deletion is only allowed
    /// after the second-step confirmation AND when the requested path list exactly matches the
    /// previewed plan's current delete paths.
    pub fn effective_sync_delete_authorization(
        &self,
        requested: bool,
        confirmed_delete_paths: Option<&[String]>,
    ) -> (bool, Option<Vec<String>>) {
        if !requested {
            return (false, None);
        }
        match self.sync.as_ref() {
            Some(sync) if !sync.is_prod => (true, None),
            Some(sync) if sync.delete_confirmed => {
                let preview_paths = sync
                    .plan
                    .as_ref()
                    .map(SftpSyncPlan::delete_paths)
                    .unwrap_or_default();
                match confirmed_delete_paths {
                    Some(paths) if paths == preview_paths.as_slice() => (true, Some(preview_paths)),
                    _ => (false, None),
                }
            }
            _ => (false, None),
        }
    }

    /// Defense-in-depth effective delete flag: `prod` can only delete after second-step confirm.
    pub fn effective_sync_include_delete(&self, requested: bool) -> bool {
        if !requested {
            return false;
        }
        match self.sync.as_ref() {
            Some(sync) => !sync.is_prod || sync.delete_confirmed,
            None => false,
        }
    }

    /// Requests execution (or dry-run preflight) of the current sync plan off the UI thread.
    pub fn react_sync_execute(&mut self, dry_run: bool) -> Option<AppCommand> {
        let (include_delete, confirmed_delete_paths) = {
            let sync = self.sync.as_ref()?;
            if sync.scanning || sync.executing || sync.plan.is_none() {
                return None;
            }
            let include = sync.include_delete && (!sync.is_prod || sync.delete_confirmed);
            let confirmed = if include && sync.is_prod {
                sync.plan.as_ref().map(SftpSyncPlan::delete_paths)
            } else {
                None
            };
            (include, confirmed)
        };
        let sync = self.sync.as_mut()?;
        sync.last_dry_run = dry_run;
        sync.progress = None;
        sync.error = None;
        Some(AppCommand::SftpExecuteSyncPlan {
            host_id: sync.host_id,
            direction: sync.direction,
            local_root: sync.local_root.clone(),
            remote_root: sync.remote_root.clone(),
            include_delete,
            confirmed_delete_paths,
            dry_run,
        })
    }

    /// Marks the active sync preview as scanning only after the desktop host accepted
    /// `AppCommand::SftpComputeSyncPlan` (avoids pre-tick stuck loading state when rejected).
    pub fn note_sync_scanning(&mut self, host_id: HostId) {
        if let Some(sync) = self.sync.as_mut()
            && sync.host_id == host_id
        {
            sync.scanning = true;
        }
    }

    /// Marks the active sync preview as executing only after the desktop host accepted
    /// `AppCommand::SftpExecuteSyncPlan` (avoids pre-tick stuck executing state when rejected).
    pub fn note_sync_executing(&mut self, host_id: HostId, dry_run: bool) {
        if let Some(sync) = self.sync.as_mut()
            && sync.host_id == host_id
        {
            sync.executing = true;
            sync.last_dry_run = dry_run;
        }
    }

    /// Marks the active sync diff panel as loading only after the desktop host accepted
    /// `AppCommand::SftpSyncDiff` (avoids pre-tick stuck loading state when rejected).
    pub fn note_sync_diff_loading(&mut self, host_id: HostId, relative_path: &str) {
        if let Some(sync) = self.sync.as_mut()
            && sync.host_id == host_id
            && sync.selected_relative_path.as_deref() == Some(relative_path)
        {
            sync.diff_loading = true;
            sync.diff_relative_path = Some(relative_path.to_owned());
        }
    }

    /// Selects a sync plan entry and requests off-UI local/remote text diff when previewable.
    pub fn select_sync_entry(&mut self, relative_path: &str) -> Option<AppCommand> {
        let (entry, host_id, local_root, remote_root) = {
            let sync = self.sync.as_ref()?;
            let plan = sync.plan.as_ref()?;
            let entry = plan
                .entries
                .iter()
                .find(|entry| entry.relative_path == relative_path)?
                .clone();
            (
                entry,
                sync.host_id,
                sync.local_root.clone(),
                sync.remote_root.clone(),
            )
        };
        self.sync_diff_state = DiffState::default();
        let sync = self.sync.as_mut()?;
        sync.selected_relative_path = Some(entry.relative_path.clone());
        sync.diff_relative_path = None;
        sync.diff_loading = false;
        sync.diff_error = None;

        if entry.action == SftpSyncAction::DeleteExtraneous {
            return None;
        }
        if entry.local_size.unwrap_or(0) > SFTP_SYNC_DIFF_MAX_BYTES as u64
            || entry.remote_size.unwrap_or(0) > SFTP_SYNC_DIFF_MAX_BYTES as u64
        {
            sync.diff_error = Some("文件超过差异预览大小上限".to_owned());
            return None;
        }
        Some(AppCommand::SftpSyncDiff {
            host_id,
            local_root,
            remote_root,
            relative_path: entry.relative_path,
        })
    }

    pub fn chmod_modal(&self) -> Option<&SftpChmodModalState> {
        self.chmod_modal.as_ref()
    }

    pub fn chmod_octal_edit(&self) -> &TextEdit {
        &self.chmod_octal_edit
    }

    pub fn chmod_octal_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.chmod_octal_edit
    }

    pub fn set_chmod_octal_focused(&mut self, focused: bool) {
        self.chmod_octal_focused = focused && self.chmod_modal.is_some();
    }

    /// Opens the POSIX permissions (`chmod`) modal for the entry matching `path`.
    pub fn open_chmod_modal_for(&mut self, path: &str) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let Some(entry) = self.entries.iter().find(|e| e.path == path).cloned() else {
            return false;
        };
        if entry.kind == SftpEntryKind::Symlink {
            return false;
        }
        let is_dir = entry.is_dir();
        let mode =
            entry
                .permissions
                .map(|p| p & 0o7777)
                .unwrap_or(if is_dir { 0o755 } else { 0o644 });
        let octal_input = format!("{mode:04o}");
        self.chmod_octal_edit.replace_text(&octal_input);
        self.chmod_modal = Some(SftpChmodModalState {
            host_id,
            path: entry.path,
            name: entry.name,
            is_dir,
            mode,
            octal_input,
            recursive: false,
            validation_error: None,
        });
        self.chmod_octal_focused = false;
        true
    }

    /// Toggles one of the 9 `r/w/x` permission bits (`0o001..=0o400`), preserving existing special
    /// mode bits (`0o7000`) and keeping the octal `TextInput` strictly synchronized.
    pub fn toggle_chmod_bit(&mut self, bit: u32) -> bool {
        let masked_bit = bit & 0o0777;
        if masked_bit == 0 {
            return false;
        }
        let Some(modal) = self.chmod_modal.as_mut() else {
            return false;
        };
        modal.mode ^= masked_bit;
        modal.octal_input = format!("{:04o}", modal.mode & 0o7777);
        modal.validation_error = None;
        self.chmod_octal_edit.replace_text(&modal.octal_input);
        true
    }

    /// Updates the octal text input and synchronizes the 3×3 `r/w/x` checkboxes when valid.
    pub fn set_chmod_octal_input(&mut self, raw: &str) -> bool {
        let Some(modal) = self.chmod_modal.as_mut() else {
            return false;
        };
        let cleaned: String = raw
            .chars()
            .filter(|ch| !ch.is_control() && !ch.is_whitespace())
            .take(6)
            .collect();
        if self.chmod_octal_edit.text != cleaned {
            self.chmod_octal_edit.replace_text(&cleaned);
        }
        modal.octal_input = cleaned;
        match parse_octal_mode(&modal.octal_input) {
            Some(mode) => {
                modal.mode = mode;
                modal.validation_error = None;
            }
            None => {
                modal.validation_error =
                    Some("请输入 3 或 4 位八进制权限值（0000–7777）".to_owned());
            }
        }
        true
    }

    pub fn sync_chmod_octal_from_edit(&mut self) {
        let text = self.chmod_octal_edit.text.clone();
        let _ = self.set_chmod_octal_input(&text);
    }

    /// Enables or disables recursive application (only permitted when targeting a directory).
    pub fn set_chmod_recursive(&mut self, recursive: bool) -> bool {
        let Some(modal) = self.chmod_modal.as_mut() else {
            return false;
        };
        if !modal.is_dir {
            modal.recursive = false;
            return false;
        }
        if modal.recursive == recursive {
            return false;
        }
        modal.recursive = recursive;
        true
    }

    /// Validates and consumes the active `chmod` modal, returning `AppCommand::SftpChmod`.
    pub fn confirm_chmod_modal(&mut self) -> Option<AppCommand> {
        let modal = self.chmod_modal.as_mut()?;
        let Some(mode) = parse_octal_mode(&modal.octal_input) else {
            modal.validation_error = Some("请输入 3 或 4 位八进制权限值（0000–7777）".to_owned());
            return None;
        };
        modal.mode = mode;
        modal.validation_error = None;
        let finished = self.chmod_modal.take()?;
        self.chmod_octal_focused = false;
        self.chmod_octal_edit.replace_text("");
        Some(AppCommand::SftpChmod {
            host_id: finished.host_id,
            path: finished.path,
            mode: finished.mode & 0o7777,
            recursive: finished.is_dir && finished.recursive,
        })
    }

    pub fn close_chmod_modal(&mut self) -> bool {
        self.chmod_octal_focused = false;
        self.chmod_octal_edit.replace_text("");
        self.chmod_modal.take().is_some()
    }

    // ---- Editable Breadcrumb Address Bar ----

    pub fn is_path_editing(&self) -> bool {
        self.path_editing
    }

    pub fn is_path_edit_focused(&self) -> bool {
        self.path_edit_focused
    }

    pub fn set_path_edit_focused(&mut self, focused: bool) {
        self.path_edit_focused = focused && self.path_editing;
    }

    pub fn is_path_edit_capturing(&self) -> bool {
        self.path_editing && self.path_edit_focused
    }

    pub fn path_edit(&self) -> &TextEdit {
        &self.path_edit
    }

    pub fn path_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.path_edit
    }

    pub fn begin_path_edit(&mut self) -> bool {
        if self.active_host_id.is_none() {
            return false;
        }
        self.path_editing = true;
        self.path_edit.replace_text(&self.current_path);
        self.path_edit_focused = true;
        self.name_prompt_focused = false;
        self.filter_focused = false;
        true
    }

    pub fn cancel_path_edit(&mut self) -> bool {
        let was_editing = self.path_editing;
        self.path_editing = false;
        self.path_edit_focused = false;
        was_editing
    }

    pub fn set_path_edit_text(&mut self, text: &str) {
        let cleaned: String = text.chars().filter(|ch| !ch.is_control()).collect();
        self.path_edit.replace_text(&cleaned);
    }

    pub fn sync_path_edit(&mut self) {
        let cleaned: String = self
            .path_edit
            .text
            .chars()
            .filter(|ch| !ch.is_control())
            .collect();
        if cleaned != self.path_edit.text {
            self.path_edit.replace_text(&cleaned);
        }
    }

    pub fn take_path_edit_command(&mut self) -> Option<AppCommand> {
        if !self.path_editing {
            return None;
        }
        let host_id = self.active_host_id?;
        self.sync_path_edit();
        let raw = self.path_edit.text.trim();
        let target = if raw.is_empty() || raw == "~" || raw == "." {
            ".".to_owned()
        } else if raw.starts_with("~/") {
            raw.to_owned()
        } else {
            normalize_remote_path(raw)
        };
        self.path_editing = false;
        self.path_edit_focused = false;
        Some(AppCommand::SftpNavigate {
            host_id,
            path: target,
        })
    }

    // ---- Inline Live Directory Filter ----

    pub fn filter_query(&self) -> &str {
        &self.filter_query
    }

    pub fn filter_edit(&self) -> &TextEdit {
        &self.filter_edit
    }

    pub fn filter_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.filter_edit
    }

    pub fn is_filter_focused(&self) -> bool {
        self.filter_focused
    }

    pub fn set_filter_focused(&mut self, focused: bool) {
        self.filter_focused = focused;
        if focused {
            self.name_prompt_focused = false;
            self.path_edit_focused = false;
        }
    }

    pub fn is_filter_capturing(&self) -> bool {
        self.filter_focused
    }

    pub fn set_filter_query(&mut self, query: impl Into<String>) -> bool {
        let cleaned: String = query.into().chars().filter(|ch| !ch.is_control()).collect();
        if self.filter_query == cleaned {
            if self.filter_edit.text != cleaned {
                self.filter_edit.replace_text(&cleaned);
            }
            return false;
        }
        self.filter_query = cleaned.clone();
        self.filter_edit.replace_text(&cleaned);
        self.rebuild_visible_entries();
        true
    }

    pub fn sync_filter_from_edit(&mut self) {
        let cleaned: String = self
            .filter_edit
            .text
            .chars()
            .filter(|ch| !ch.is_control())
            .collect();
        if cleaned != self.filter_edit.text {
            self.filter_edit.replace_text(&cleaned);
        }
        if self.filter_query != cleaned {
            self.filter_query = cleaned;
            self.rebuild_visible_entries();
        }
    }

    pub fn clear_filter(&mut self) -> bool {
        if self.filter_query.is_empty() && self.filter_edit.text.is_empty() {
            return false;
        }
        self.filter_query.clear();
        self.filter_edit.replace_text("");
        self.rebuild_visible_entries();
        true
    }

    // ---- Symlink Target Jump ----

    /// Computes the navigation directory for jumping to a symbolic link's target:
    /// - Resolves relative targets against `parent_remote_path(&entry.path)`
    /// - Navigates into the target directory if `symlink_target_is_dir == Some(true)`
    /// - Navigates to the target's parent directory if the target is a file or unresolved
    pub fn symlink_jump_destination(entry: &SftpEntry) -> Option<String> {
        if entry.kind != SftpEntryKind::Symlink {
            return None;
        }
        let target = entry.symlink_target.as_deref()?.trim();
        if target.is_empty() {
            return None;
        }
        let resolved = resolve_symlink_target_path(&entry.path, target);
        if entry.symlink_target_is_dir == Some(true) {
            Some(resolved)
        } else {
            Some(parent_remote_path(&resolved))
        }
    }

    pub fn react_jump_to_symlink_target(
        &mut self,
        entry: &SftpEntry,
        host: &mut dyn SftpHost,
    ) -> bool {
        let Some(dest) = Self::symlink_jump_destination(entry) else {
            return false;
        };
        self.react_navigate(&dest, host)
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

    /// Releases keyboard capture on all inline SFTP inputs (Rename/`+Dir`, editable address bar,
    /// and directory filter) when the user clicks back into a terminal viewport, without clearing
    /// any active directory filter text.
    pub fn blur_inline_inputs(&mut self) {
        self.name_prompt_focused = false;
        self.path_edit_focused = false;
        self.filter_focused = false;
    }

    /// Returns `true` only when the inline Rename / `+Dir` prompt is both open AND actively
    /// focused, so clicking back on the terminal restores terminal typing immediately.
    pub fn is_name_prompt_capturing(&self) -> bool {
        self.is_name_prompt_open() && self.name_prompt_focused
    }

    /// Returns `true` when any inline SFTP text field (`+Dir`/Rename, editable breadcrumb address
    /// bar, or live directory filter) currently owns keyboard focus.
    pub fn is_inline_input_capturing(&self) -> bool {
        self.is_name_prompt_capturing()
            || self.is_path_edit_capturing()
            || self.is_filter_capturing()
    }

    /// Returns `true` when the SFTP browser is actively capturing keyboard/paste/IME input
    /// (via `DiffView` modal, `chmod` modal, or an actively focused inline input).
    pub fn captures_input(&self) -> bool {
        self.is_diff_modal_open() || self.is_chmod_modal_open() || self.is_inline_input_capturing()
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

    /// Handles a key event while the `chmod` modal or an inline SFTP input is active.
    pub fn react_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn SftpHost,
    ) -> bool {
        if self.is_chmod_modal_open() {
            if mods.ctrl || mods.alt || mods.super_key {
                return true;
            }
            match key {
                TerminalKey::Escape => {
                    self.close_chmod_modal();
                }
                TerminalKey::Enter => {
                    if let Some(cmd) = self.confirm_chmod_modal() {
                        host.push_sftp_command(cmd);
                    }
                }
                TerminalKey::Backspace => {
                    if let Some(modal) = self.chmod_modal.as_ref() {
                        let mut next = modal.octal_input.clone();
                        next.pop();
                        let _ = self.set_chmod_octal_input(&next);
                    }
                }
                TerminalKey::Text(s) => {
                    if let Some(modal) = self.chmod_modal.as_ref() {
                        let next = format!("{}{s}", modal.octal_input);
                        let _ = self.set_chmod_octal_input(&next);
                    }
                }
                _ => {}
            }
            return true;
        }
        if self.is_name_prompt_capturing() {
            if mods.ctrl || mods.alt || mods.super_key {
                return true;
            }
            match key {
                TerminalKey::Escape => {
                    self.cancel_name_prompt();
                    return true;
                }
                TerminalKey::Enter => {
                    if let Some(cmd) = self.take_name_prompt_command() {
                        host.push_sftp_command(cmd);
                    }
                    return true;
                }
                TerminalKey::Backspace => {
                    if let Some(prompt) = self.name_prompt.as_mut() {
                        prompt.input.pop();
                        self.name_prompt_edit.replace_text(&prompt.input);
                    }
                    return true;
                }
                TerminalKey::Text(s) => {
                    self.append_prompt_text(s);
                    return true;
                }
                _ => return true,
            }
        }
        if self.is_path_edit_capturing() {
            if mods.ctrl || mods.alt || mods.super_key {
                return true;
            }
            match key {
                TerminalKey::Escape => {
                    self.cancel_path_edit();
                    return true;
                }
                TerminalKey::Enter => {
                    if let Some(cmd) = self.take_path_edit_command() {
                        host.push_sftp_command(cmd);
                    }
                    return true;
                }
                TerminalKey::Backspace => {
                    let mut next = self.path_edit.text.clone();
                    next.pop();
                    self.set_path_edit_text(&next);
                    return true;
                }
                TerminalKey::Text(s) => {
                    let next = format!("{}{s}", self.path_edit.text);
                    self.set_path_edit_text(&next);
                    return true;
                }
                _ => return true,
            }
        }
        if self.is_filter_capturing() {
            if mods.ctrl || mods.alt || mods.super_key {
                return true;
            }
            match key {
                TerminalKey::Escape => {
                    self.clear_filter();
                    self.filter_focused = false;
                    return true;
                }
                TerminalKey::Backspace => {
                    let mut next = self.filter_query.clone();
                    next.pop();
                    self.set_filter_query(next);
                    return true;
                }
                TerminalKey::Text(s) => {
                    let next = format!("{}{s}", self.filter_query);
                    self.set_filter_query(next);
                    return true;
                }
                _ => return true,
            }
        }
        false
    }

    /// Handles pasted text while an inline SFTP input or `chmod` modal is active.
    pub fn react_paste(&mut self, text: &str) -> bool {
        if self.is_chmod_modal_open() {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                let _ = self.set_chmod_octal_input(trimmed);
            }
            return true;
        }
        if self.is_name_prompt_capturing() {
            self.append_prompt_text(text);
            return true;
        }
        if self.is_path_edit_capturing() {
            let next = format!("{}{}", self.path_edit.text, text);
            self.set_path_edit_text(&next);
            return true;
        }
        if self.is_filter_capturing() {
            let next = format!("{}{}", self.filter_query, text);
            self.set_filter_query(next);
            return true;
        }
        false
    }

    /// Handles IME commit text while an inline SFTP input or `chmod` modal is active.
    pub fn react_ime_commit(&mut self, text: &str) -> bool {
        if self.is_chmod_modal_open() {
            return true;
        }
        if self.is_name_prompt_capturing() {
            self.append_prompt_text(text);
            return true;
        }
        if self.is_path_edit_capturing() {
            let next = format!("{}{}", self.path_edit.text, text);
            self.set_path_edit_text(&next);
            return true;
        }
        if self.is_filter_capturing() {
            let next = format!("{}{}", self.filter_query, text);
            self.set_filter_query(next);
            return true;
        }
        false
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
        self.visible_indices
            .iter()
            .map(|&idx| &self.entries[idx])
            .find(|entry| self.file_table.is_selected(&entry.path))
    }

    /// Records a user-initiated navigation path without re-emitting an `AppCommand`.
    /// Immediately serves cached directory entries (stale-while-revalidate) or clears stale rows
    /// from the previous directory so double-clicking feels instant.
    pub fn note_navigated_path(&mut self, host_id: HostId, path: &str) {
        if self.active_host_id == Some(host_id) {
            let trimmed = path.trim();
            let normalized = if trimmed.is_empty() || trimmed == "." {
                self.resolve_host_path(host_id, ".")
            } else if trimmed == "~" || trimmed.starts_with("~/") {
                self.resolve_host_path(host_id, trimmed)
            } else {
                normalize_remote_path(trimmed)
            };
            let path_changed = self.current_path != normalized;
            if path_changed {
                self.clear_filter_state_only();
                self.apply_cached_entries_or_clear(host_id, &normalized);
            }
            self.current_path = normalized;
            self.path_editing = false;
            self.path_edit_focused = false;
            self.loading = true;
            self.last_error = None;
        }
    }

    /// Replaces the displayed entry list directly (primarily for deterministic UI/headless tests).
    pub fn set_entries_for_test(&mut self, entries: Vec<SftpEntry>) {
        self.name_ranks = compute_name_ranks(&entries);
        self.entries = entries;
        self.apply_sort();
        self.status = SftpConnectionStatus::Ready;
        self.loading = false;
    }

    /// Appends or updates a transfer item directly (primarily for deterministic UI/headless tests).
    pub fn upsert_transfer_for_test(&mut self, item: SftpTransferItem) {
        self.upsert_transfer(item);
    }

    fn resolve_host_path(&self, host_id: HostId, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "." {
            return self
                .host_home_dirs
                .get(&host_id)
                .cloned()
                .unwrap_or_else(|| ".".to_owned());
        }
        if trimmed == "~" {
            return self
                .host_home_dirs
                .get(&host_id)
                .cloned()
                .unwrap_or_else(|| "~".to_owned());
        }
        if let Some(rest) = trimmed.strip_prefix("~/") {
            if let Some(home) = self.host_home_dirs.get(&host_id) {
                return join_remote_path(home, rest);
            }
            let norm = normalize_remote_path(rest);
            return if norm == "." {
                "~".to_owned()
            } else {
                format!("~/{norm}")
            };
        }
        normalize_remote_path(trimmed)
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
                    let home = normalize_remote_path(&initial_path);
                    self.host_home_dirs.insert(host_id, home.clone());
                    if self.active_host_id.is_none() || self.active_host_id == Some(host_id) {
                        self.active_host_id = Some(host_id);
                        self.status = SftpConnectionStatus::Ready;
                        if self.current_path.is_empty()
                            || self.current_path == "."
                            || self.current_path == "~"
                        {
                            self.current_path = home.clone();
                        } else if let Some(rest) = self.current_path.strip_prefix("~/") {
                            self.current_path = join_remote_path(&home, rest);
                        }
                        if let Some(obs) = self.observed_pane_cwd.clone() {
                            self.observed_pane_cwd = Some(self.resolve_host_path(host_id, &obs));
                        }
                        self.last_error = None;
                        changed = true;
                    }
                }
                SftpEvent::DirectoryListed {
                    host_id,
                    path,
                    mut entries,
                } => {
                    let normalized = normalize_remote_path(&path);
                    let is_peer_remote = matches!(
                        &self.peer_target,
                        SftpPeerTarget::Remote {
                            host_id: peer_hid,
                            ..
                        } if *peer_hid == host_id && self.active_host_id != Some(host_id)
                    );
                    if is_peer_remote {
                        self.merge_cached_entry_metadata(host_id, &normalized, &mut entries);
                        self.cache_dir_entries(host_id, &normalized, &entries, None);
                        if let SftpPeerTarget::Remote {
                            path: peer_path, ..
                        } = &mut self.peer_target
                        {
                            *peer_path = normalized;
                        }
                        self.peer_entries = entries;
                        self.rebuild_peer_index();
                        self.prune_stale_peer_selection();
                        self.peer_loading = false;
                        self.peer_error = None;
                        changed = true;
                    } else if self.active_host_id.is_none() || self.active_host_id == Some(host_id)
                    {
                        let entry_count = entries.len();
                        let same_dir =
                            self.active_host_id == Some(host_id) && self.current_path == normalized;
                        let cache_warm =
                            self.dir_cache.contains_key(&(host_id, normalized.clone()));

                        // Fast-path revalidation: only skip full rebuild when the directory is
                        // STILL cached (not invalidated by `react_refresh` / `MutationCompleted`)
                        // and every entry matches `(path, kind, size, mtime, permissions)` with no
                        // newly resolved symlink/type metadata.
                        if same_dir && cache_warm && self.is_unchanged_active_listing(&entries) {
                            self.status = SftpConnectionStatus::Ready;
                            self.loading = false;
                            self.last_error = None;
                            host.emit_sftp_event(AppEvent::SftpDirectoryLoaded {
                                host_id,
                                path: normalized,
                                entry_count,
                            });
                            changed = true;
                        } else {
                            self.merge_cached_entry_metadata(host_id, &normalized, &mut entries);
                            if !same_dir {
                                self.clear_filter_state_only();
                            }
                            self.active_host_id = Some(host_id);
                            self.current_path = normalized.clone();
                            self.name_ranks = compute_name_ranks(&entries);
                            self.entries = entries;
                            self.apply_sort();
                            self.cache_active_dir(host_id, &normalized);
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
                }
                SftpEvent::FileTypesDetected {
                    host_id,
                    path,
                    updates,
                } => {
                    if updates.is_empty() {
                        continue;
                    }
                    let normalized = normalize_remote_path(&path);

                    // O(k) patch on dir_cache via precomputed path -> index map.
                    if let Some(cached) = self.dir_cache.get_mut(&(host_id, normalized.clone())) {
                        for (entry_path, ty) in &updates {
                            if let Some(&idx) = cached.index_by_path.get(entry_path.as_str())
                                && let Some(entry) = cached.entries.get_mut(idx)
                            {
                                entry.detected_type = Some(ty.clone());
                            }
                        }
                    }

                    // O(k) patch on peer remote pane via peer_index_by_path.
                    if let SftpPeerTarget::Remote {
                        host_id: peer_hid,
                        path: peer_path,
                        ..
                    } = &self.peer_target
                        && *peer_hid == host_id
                        && *peer_path == normalized
                    {
                        let mut peer_updated = false;
                        for (entry_path, ty) in &updates {
                            if let Some(&idx) = self.peer_index_by_path.get(entry_path.as_str())
                                && let Some(entry) = self.peer_entries.get_mut(idx)
                                && entry.detected_type.as_deref() != Some(ty.as_str())
                            {
                                entry.detected_type = Some(ty.clone());
                                peer_updated = true;
                            }
                        }
                        if peer_updated {
                            changed = true;
                        }
                    }

                    // O(k) patch on active directory via entry_index_by_path; `visible_indices`
                    // references `self.entries` directly so visible rows reflect updates immediately.
                    if self.active_host_id == Some(host_id) && self.current_path == normalized {
                        let mut active_updated = false;
                        for (entry_path, ty) in &updates {
                            if let Some(&idx) = self.entry_index_by_path.get(entry_path.as_str())
                                && let Some(entry) = self.entries.get_mut(idx)
                                && entry.detected_type.as_deref() != Some(ty.as_str())
                            {
                                entry.detected_type = Some(ty.clone());
                                active_updated = true;
                            }
                        }
                        if active_updated {
                            if self.sort_col == "kind" {
                                self.apply_sort();
                            }
                            changed = true;
                        }
                    }
                }
                SftpEvent::MutationCompleted {
                    host_id,
                    refresh_path,
                } => {
                    let path = normalize_remote_path(&refresh_path);
                    self.invalidate_dir_cache(host_id, &path);
                    if self.active_host_id == Some(host_id) {
                        self.loading = true;
                        host.push_sftp_command(AppCommand::SftpRefresh { host_id, path });
                        changed = true;
                    } else if let SftpPeerTarget::Remote {
                        host_id: peer_hid, ..
                    } = &self.peer_target
                        && *peer_hid == host_id
                    {
                        self.peer_loading = true;
                        host.push_sftp_command(AppCommand::SftpRefresh { host_id, path });
                        changed = true;
                    }
                }
                SftpEvent::TransferUpdated(item) => {
                    let completed_local_download = self.dual_pane
                        && item.direction == app_kernel::SftpTransferDirection::Download
                        && item.status == app_kernel::SftpTransferStatus::Completed;
                    host.emit_sftp_event(AppEvent::SftpTransferProgressed {
                        transfer_id: item.id,
                        bytes_transferred: item.bytes_transferred,
                        total_bytes: item.total_bytes,
                        status: item.status.clone(),
                    });
                    self.upsert_transfer(item);
                    if completed_local_download
                        && let SftpPeerTarget::Local { path } = &self.peer_target
                    {
                        self.peer_loading = true;
                        host.push_sftp_command(AppCommand::SftpListLocalDir { path: path.clone() });
                    }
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
                    if let SftpPeerTarget::Remote {
                        host_id: peer_hid, ..
                    } = &self.peer_target
                        && *peer_hid == host_id
                        && self.active_host_id != Some(host_id)
                    {
                        self.peer_loading = false;
                        self.peer_error = Some(message.clone());
                        changed = true;
                    } else if self.active_host_id.is_none() || self.active_host_id == Some(host_id)
                    {
                        self.loading = false;
                        self.last_error = Some(message.clone());
                        self.status = SftpConnectionStatus::Error(message.clone());
                        host.emit_sftp_event(AppEvent::SftpError { host_id, message });
                        changed = true;
                    }
                }
                SftpEvent::LocalDirectoryListed { path, entries } => {
                    if let SftpPeerTarget::Local { path: current } = &mut self.peer_target {
                        *current = path;
                        self.peer_entries = entries;
                        self.rebuild_peer_index();
                        self.prune_stale_peer_selection();
                        self.peer_loading = false;
                        self.peer_error = None;
                        changed = true;
                    }
                }
                SftpEvent::LocalFileTypesDetected { path, updates } => {
                    if let SftpPeerTarget::Local { path: current } = &self.peer_target
                        && *current == path
                        && !updates.is_empty()
                    {
                        let mut local_updated = false;
                        for (entry_path, ty) in &updates {
                            if let Some(&idx) = self.peer_index_by_path.get(entry_path.as_str())
                                && let Some(entry) = self.peer_entries.get_mut(idx)
                                && entry.detected_type.as_deref() != Some(ty.as_str())
                            {
                                entry.detected_type = Some(ty.clone());
                                local_updated = true;
                            }
                        }
                        if local_updated {
                            changed = true;
                        }
                    }
                }
                SftpEvent::LocalError { message, .. } => {
                    if matches!(self.peer_target, SftpPeerTarget::Local { .. }) {
                        self.peer_loading = false;
                        self.peer_error = Some(message);
                        changed = true;
                    }
                }
                SftpEvent::SyncPlanReady { host_id, plan } => {
                    let matched = if let Some(sync) = self.sync.as_mut()
                        && sync.host_id == host_id
                        && sync.direction == plan.direction
                        && sync.local_root == plan.local_root
                        && sync.remote_root == plan.remote_root
                    {
                        sync.plan = Some(plan);
                        sync.scanning = false;
                        sync.delete_confirmed = false;
                        sync.show_delete_confirm = false;
                        sync.error = None;
                        sync.selected_relative_path = None;
                        sync.diff_relative_path = None;
                        sync.diff_loading = false;
                        sync.diff_error = None;
                        true
                    } else {
                        false
                    };
                    if matched {
                        self.sync_diff_state = DiffState::default();
                        changed = true;
                    }
                }
                SftpEvent::SyncPlanFailed { host_id, message } => {
                    if let Some(sync) = self.sync.as_mut()
                        && sync.host_id == host_id
                    {
                        sync.scanning = false;
                        sync.executing = false;
                        sync.error = Some(message);
                        changed = true;
                    }
                }
                SftpEvent::SyncProgress { host_id, progress } => {
                    if let Some(sync) = self.sync.as_mut()
                        && sync.host_id == host_id
                        && sync.executing
                    {
                        sync.progress = Some(progress);
                        changed = true;
                    }
                }
                SftpEvent::SyncExecuted { host_id, report } => {
                    if let Some(sync) = self.sync.as_mut()
                        && sync.host_id == host_id
                    {
                        sync.executing = false;
                        sync.progress = None;
                        sync.last_dry_run = report.dry_run;
                        if !report.dry_run {
                            sync.delete_confirmed = false;
                            sync.include_delete = false;
                            sync.show_delete_confirm = false;
                        }
                        sync.report = Some(report);
                        sync.error = None;
                        changed = true;
                    }
                }
                SftpEvent::SyncFailed { host_id, message } => {
                    if let Some(sync) = self.sync.as_mut()
                        && sync.host_id == host_id
                    {
                        sync.executing = false;
                        sync.progress = None;
                        sync.delete_confirmed = false;
                        sync.include_delete = false;
                        sync.show_delete_confirm = false;
                        sync.error = Some(message);
                        changed = true;
                    }
                }
                SftpEvent::SyncDiffReady {
                    host_id,
                    relative_path,
                    local_content,
                    remote_content,
                } => {
                    let mut new_diff_state = None;
                    if let Some(sync) = self.sync.as_mut()
                        && sync.host_id == host_id
                        && sync.selected_relative_path.as_deref() == Some(relative_path.as_str())
                    {
                        sync.diff_loading = false;
                        sync.diff_error = None;
                        sync.diff_relative_path = Some(relative_path.clone());
                        let file_diff =
                            FileDiff::from_texts(&relative_path, &remote_content, &local_content);
                        let mut diff_state = DiffState::new(vec![file_diff]);
                        diff_state.set_mode(DiffMode::Unified);
                        new_diff_state = Some(diff_state);
                    }
                    if let Some(diff_state) = new_diff_state {
                        self.sync_diff_state = diff_state;
                        changed = true;
                    }
                }
                SftpEvent::SyncDiffFailed {
                    host_id,
                    relative_path,
                    message,
                } => {
                    if let Some(sync) = self.sync.as_mut()
                        && sync.host_id == host_id
                        && sync.selected_relative_path.as_deref() == Some(relative_path.as_str())
                    {
                        sync.diff_loading = false;
                        sync.diff_relative_path = Some(relative_path);
                        sync.diff_error = Some(message);
                        changed = true;
                    }
                }
                SftpEvent::PreviewReady {
                    host_id,
                    remote_path,
                    content,
                    byte_len,
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    if let Some(preview) = self.preview.as_mut()
                        && preview.host_id == host_id
                        && preview.remote_path == normalized
                    {
                        preview.loading = false;
                        preview.content = content;
                        preview.byte_len = byte_len;
                        preview.error = None;
                        changed = true;
                    }
                }
                SftpEvent::PreviewFailed {
                    host_id,
                    remote_path,
                    message,
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    if let Some(preview) = self.preview.as_mut()
                        && preview.host_id == host_id
                        && preview.remote_path == normalized
                    {
                        preview.loading = false;
                        preview.error = Some(message);
                        changed = true;
                    }
                }
                SftpEvent::ArchiveProgress {
                    host_id,
                    remote_path,
                    bytes_transferred,
                    used_fallback,
                    ..
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    if let Some(archive) = self.archive.as_mut()
                        && archive.host_id == host_id
                        && archive.remote_path == normalized
                    {
                        archive.bytes_transferred = bytes_transferred;
                        archive.used_fallback = used_fallback;
                        changed = true;
                    }
                }
                SftpEvent::ArchiveCompleted {
                    host_id,
                    remote_path,
                    local_path,
                    used_fallback,
                    bytes_written,
                    ..
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    if let Some(archive) = self.archive.as_mut()
                        && archive.host_id == host_id
                        && archive.remote_path == normalized
                    {
                        archive.local_path = local_path;
                        archive.bytes_transferred = bytes_written;
                        archive.used_fallback = used_fallback;
                        archive.completed = true;
                        archive.error = None;
                        changed = true;
                    }
                }
                SftpEvent::ArchiveFailed {
                    host_id,
                    remote_path,
                    message,
                } => {
                    let normalized = normalize_remote_path(&remote_path);
                    if let Some(archive) = self.archive.as_mut()
                        && archive.host_id == host_id
                        && archive.remote_path == normalized
                    {
                        archive.completed = true;
                        archive.error = Some(message);
                        changed = true;
                    }
                }
                SftpEvent::TerminalCwdProbed {
                    host_id,
                    pane_id,
                    cwd,
                } => {
                    let resolved = self.resolve_host_path(host_id, &cwd);
                    host.push_sftp_command(AppCommand::UpdatePaneCwd {
                        pane_id,
                        cwd: resolved.clone(),
                    });
                    if self.active_host_id == Some(host_id) && self.active_pane_id == Some(pane_id)
                    {
                        self.observed_pane_cwd = Some(resolved.clone());
                        if self.follow_cwd && self.active_connected && self.current_path != resolved
                        {
                            self.clear_filter_state_only();
                            self.path_editing = false;
                            self.path_edit_focused = false;
                            self.current_path = resolved.clone();
                            self.apply_cached_entries_or_clear(host_id, &resolved);
                            self.loading = true;
                            self.last_error = None;
                            host.push_sftp_command(AppCommand::SftpNavigate {
                                host_id,
                                path: resolved.clone(),
                            });
                            host.emit_sftp_event(AppEvent::SftpTargetChanged {
                                host_id,
                                path: resolved,
                                followed_cwd: true,
                            });
                            changed = true;
                        }
                    }
                }
            }
        }
        changed
    }

    /// Phase 2 (`Derive`): synchronizes SFTP target **Host** and (when `follow_cwd` is enabled)
    /// one-way Terminal -> SFTP directory state with the currently focused **Pane**.
    ///
    /// Pure projection only: any navigation command or event is queued for Phase 3 (`React`)
    /// and emitted through [`Self::react_pending`].
    pub fn derive_focused_pane(&mut self, ctx: Option<&SftpTargetContext>) -> bool {
        let Some(ctx) = ctx else {
            return false;
        };

        let resolved_cwd = ctx
            .cwd
            .as_deref()
            .map(|cwd| self.resolve_host_path(ctx.host_id, cwd));
        let pane_changed =
            self.active_pane_id != Some(ctx.pane_id) || self.active_host_id != Some(ctx.host_id);

        if pane_changed {
            let host_changed = self.active_host_id != Some(ctx.host_id);
            self.active_pane_id = Some(ctx.pane_id);
            self.active_host_id = Some(ctx.host_id);
            self.active_host_label = ctx.host_label.clone();
            self.active_connected = ctx.connected;
            self.observed_pane_cwd = resolved_cwd.clone();

            let next_path = if self.follow_cwd {
                resolved_cwd.unwrap_or_else(|| self.resolve_host_path(ctx.host_id, "."))
            } else if host_changed {
                self.resolve_host_path(ctx.host_id, ".")
            } else {
                self.current_path.clone()
            };
            let path_changed = self.current_path != next_path;
            if path_changed || host_changed {
                self.clear_filter_state_only();
                self.path_editing = false;
                self.path_edit_focused = false;
            }
            self.current_path = next_path.clone();
            if host_changed {
                self.apply_cached_entries_or_clear(ctx.host_id, &next_path);
                self.chmod_modal = None;
                self.chmod_octal_focused = false;
                self.last_error = None;
                self.preview = None;
                self.close_sync_preview();
                self.archive = None;
                self.status = if ctx.connected {
                    SftpConnectionStatus::Connecting
                } else {
                    SftpConnectionStatus::Disconnected
                };
            } else if path_changed {
                self.apply_cached_entries_or_clear(ctx.host_id, &next_path);
            }
            if ctx.connected {
                if host_changed || path_changed || self.status != SftpConnectionStatus::Ready {
                    self.loading = true;
                    self.queue_pending_command(AppCommand::SftpNavigate {
                        host_id: ctx.host_id,
                        path: next_path.clone(),
                    });
                    self.queue_pending_event(AppEvent::SftpTargetChanged {
                        host_id: ctx.host_id,
                        path: next_path,
                        followed_cwd: false,
                    });
                }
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
        // Focused Pane remained the same: check for a terminal CWD transition.
        if let Some(new_cwd) = resolved_cwd
            && self.observed_pane_cwd.as_deref() != Some(new_cwd.as_str())
        {
            self.observed_pane_cwd = Some(new_cwd.clone());
            if self.follow_cwd && self.current_path != new_cwd {
                self.clear_filter_state_only();
                self.path_editing = false;
                self.path_edit_focused = false;
                self.current_path = new_cwd.clone();
                self.apply_cached_entries_or_clear(ctx.host_id, &new_cwd);
                if ctx.connected {
                    self.loading = true;
                    self.queue_pending_command(AppCommand::SftpNavigate {
                        host_id: ctx.host_id,
                        path: new_cwd.clone(),
                    });
                    self.queue_pending_event(AppEvent::SftpTargetChanged {
                        host_id: ctx.host_id,
                        path: new_cwd,
                        followed_cwd: true,
                    });
                    navigated = true;
                }
                changed = true;
            }
        }

        let mut pending_connected_nav = None;
        if just_connected && !navigated && self.panel_open {
            self.status = SftpConnectionStatus::Connecting;
            self.loading = true;
            pending_connected_nav = Some(AppCommand::SftpNavigate {
                host_id: ctx.host_id,
                path: self.current_path.clone(),
            });
            changed = true;
        } else if !ctx.connected && self.status != SftpConnectionStatus::Disconnected {
            self.status = SftpConnectionStatus::Disconnected;
            self.loading = false;
            changed = true;
        }
        if let Some(cmd) = pending_connected_nav {
            self.queue_pending_command(cmd);
        }

        changed
    }

    /// Toggles whether the SFTP browser panel is visible.
    ///
    /// When opening the panel while `follow_cwd` is enabled and the focused terminal has a known
    /// CWD differing from `current_path`, automatically switches SFTP to the terminal's current
    /// directory.
    pub fn react_toggle_panel(&mut self, host: &mut dyn SftpHost) -> bool {
        self.panel_open = !self.panel_open;
        if self.panel_open
            && self.active_connected
            && let Some(host_id) = self.active_host_id
        {
            if self.follow_cwd
                && let Some(raw_cwd) = self.observed_pane_cwd.clone()
            {
                let pane_cwd = self.resolve_host_path(host_id, &raw_cwd);
                if self.current_path != pane_cwd {
                    self.clear_filter_state_only();
                    self.path_editing = false;
                    self.path_edit_focused = false;
                    self.current_path = pane_cwd.clone();
                    self.apply_cached_entries_or_clear(host_id, &pane_cwd);
                    self.loading = true;
                    self.last_error = None;
                    host.push_sftp_command(AppCommand::SftpNavigate {
                        host_id,
                        path: pane_cwd.clone(),
                    });
                    host.emit_sftp_event(AppEvent::SftpTargetChanged {
                        host_id,
                        path: pane_cwd,
                        followed_cwd: true,
                    });
                    return true;
                }
            }
            self.loading = true;
            host.push_sftp_command(AppCommand::SftpRefresh {
                host_id,
                path: self.current_path.clone(),
            });
        }
        true
    }

    /// Enables or disables automatic one-way Terminal -> SFTP directory synchronization.
    /// Re-enabling immediately syncs to the focused **Pane**'s latest observed CWD if it differs
    /// from the current SFTP path.
    pub fn react_set_follow_cwd(&mut self, enabled: bool, host: &mut dyn SftpHost) -> bool {
        if self.follow_cwd == enabled {
            return false;
        }
        self.follow_cwd = enabled;
        if enabled
            && let (Some(host_id), Some(raw_cwd)) =
                (self.active_host_id, self.observed_pane_cwd.clone())
        {
            let pane_cwd = self.resolve_host_path(host_id, &raw_cwd);
            if self.current_path != pane_cwd {
                self.clear_filter_state_only();
                self.path_editing = false;
                self.path_edit_focused = false;
                self.current_path = pane_cwd.clone();
                self.apply_cached_entries_or_clear(host_id, &pane_cwd);
                if self.active_connected {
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
            }
        }
        true
    }

    pub fn react_navigate(&mut self, path: &str, host: &mut dyn SftpHost) -> bool {
        let Some(host_id) = self.active_host_id else {
            return false;
        };
        let normalized = normalize_remote_path(path);
        if self.current_path != normalized {
            self.clear_filter_state_only();
            self.apply_cached_entries_or_clear(host_id, &normalized);
        }
        self.current_path = normalized.clone();
        self.path_editing = false;
        self.path_edit_focused = false;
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
        let cur = self.current_path.clone();
        self.invalidate_dir_cache(host_id, &cur);
        self.loading = true;
        self.last_error = None;
        host.push_sftp_command(AppCommand::SftpRefresh { host_id, path: cur });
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

    /// Resets all sensitive SFTP modals, cached remote/local entries, in-memory file diffs,
    /// host/path context, transfer queue, and active safe-edit plaintext buffers on **Vault** lock
    /// (queueing active transfer/sync/archive cancellation).
    pub fn reset_on_vault_lock(&mut self) {
        self.pending_effects.clear();
        self.close_preview();
        self.cancel_sync_delete();
        self.close_sync_preview();
        self.close_chmod_modal();
        self.react_cancel_diff_preview();
        self.cancel_name_prompt();
        self.cancel_path_edit();
        self.path_edit.replace_text("");
        self.diff_state = DiffState::default();
        self.sync_diff_state = DiffState::default();
        self.active_edits.clear();
        self.active_pane_id = None;
        self.active_host_id = None;
        self.active_host_label.clear();
        self.active_connected = false;
        self.current_path = ".".to_owned();
        self.observed_pane_cwd = None;
        self.status = SftpConnectionStatus::Disconnected;
        self.loading = false;
        self.drop_hovered = false;
        self.available_hosts.clear();
        self.filter_query.clear();
        self.filter_edit.replace_text("");
        self.filter_focused = false;
        for item in std::mem::take(&mut self.transfers) {
            if item.status.is_active() {
                self.queue_pending_command(AppCommand::SftpCancelTransfer {
                    transfer_id: item.id,
                });
            }
        }
        self.entries.clear();
        self.name_ranks.clear();
        self.entry_index_by_path.clear();
        self.visible_indices.clear();
        self.dir_cache.clear();
        self.dir_cache_order.clear();
        self.host_home_dirs.clear();
        self.peer_target = SftpPeerTarget::Local {
            path: self.default_download_dir.clone(),
        };
        self.peer_loading = false;
        self.peer_entries.clear();
        self.peer_index_by_path.clear();
        self.peer_table.clear_selection();
        self.peer_selected_path = None;
        self.file_table.clear_selection();
        if let Some(archive) = self.archive.take()
            && !archive.completed
        {
            self.queue_pending_command(AppCommand::SftpCancelArchiveDownload {
                host_id: archive.host_id,
                remote_path: archive.remote_path,
            });
        }
        self.last_error = None;
        self.peer_error = None;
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
        let len = self.entries.len();
        if self.name_ranks.len() != len {
            self.name_ranks = compute_name_ranks(&self.entries);
        }
        let col = self.sort_col.as_str();
        let dir = self.sort_dir;
        let entries = &self.entries;
        let name_ranks = &self.name_ranks;

        let mut perm: Vec<usize> = (0..len).collect();
        perm.sort_by(|&ia, &ib| {
            let a = &entries[ia];
            let b = &entries[ib];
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
                "kind" => format_entry_type(a).cmp(format_entry_type(b)),
                _ => name_ranks[ia].cmp(&name_ranks[ib]),
            };
            let directed = dir.apply(primary);
            if directed != Ordering::Equal {
                directed
            } else {
                name_ranks[ia].cmp(&name_ranks[ib])
            }
        });

        let already_sorted = perm.iter().enumerate().all(|(i, &p)| i == p);
        if !already_sorted {
            let mut slots: Vec<Option<SftpEntry>> = self.entries.drain(..).map(Some).collect();
            let old_ranks = std::mem::take(&mut self.name_ranks);
            self.entries.reserve(len);
            self.name_ranks.reserve(len);
            for p in perm {
                if let Some(entry) = slots[p].take() {
                    self.entries.push(entry);
                    self.name_ranks.push(old_ranks[p]);
                }
            }
        }
        self.rebuild_entry_index();
        self.rebuild_visible_entries();
    }

    fn rebuild_entry_index(&mut self) {
        self.entry_index_by_path.clear();
        self.entry_index_by_path.reserve(self.entries.len());
        for (idx, entry) in self.entries.iter().enumerate() {
            self.entry_index_by_path.insert(entry.path.clone(), idx);
        }
    }

    fn is_unchanged_active_listing(&self, incoming: &[SftpEntry]) -> bool {
        if incoming.len() != self.entries.len() {
            return false;
        }
        for entry in incoming {
            let Some(&idx) = self.entry_index_by_path.get(entry.path.as_str()) else {
                return false;
            };
            let cur = &self.entries[idx];
            if cur.kind != entry.kind
                || cur.size != entry.size
                || cur.modified_epoch_secs != entry.modified_epoch_secs
                || cur.permissions != entry.permissions
            {
                return false;
            }
            if entry.detected_type.is_some() && entry.detected_type != cur.detected_type {
                return false;
            }
            if entry.symlink_target.is_some()
                && (entry.symlink_target != cur.symlink_target
                    || entry.symlink_target_is_dir != cur.symlink_target_is_dir)
            {
                return false;
            }
        }
        true
    }

    fn merge_cached_entry_metadata(&self, host_id: HostId, path: &str, entries: &mut [SftpEntry]) {
        let key = (host_id, path.to_owned());
        let Some(cached) = self.dir_cache.get(&key) else {
            return;
        };
        for entry in entries.iter_mut() {
            let Some(&idx) = cached.index_by_path.get(entry.path.as_str()) else {
                continue;
            };
            let prev = &cached.entries[idx];
            if prev.kind != entry.kind
                || prev.size != entry.size
                || prev.modified_epoch_secs != entry.modified_epoch_secs
            {
                continue;
            }
            if entry.detected_type.is_none() && prev.detected_type.is_some() {
                entry.detected_type = prev.detected_type.clone();
            }
            if entry.symlink_target.is_none() && prev.symlink_target.is_some() {
                entry.symlink_target = prev.symlink_target.clone();
                entry.symlink_target_is_dir = prev.symlink_target_is_dir;
            }
        }
    }

    fn cache_active_dir(&mut self, host_id: HostId, path: &str) {
        let snapshot = CachedDirEntries {
            entries: self.entries.clone(),
            name_ranks: self.name_ranks.clone(),
            index_by_path: self.entry_index_by_path.clone(),
        };
        self.insert_cached_dir(host_id, path, snapshot);
    }

    fn cache_dir_entries(
        &mut self,
        host_id: HostId,
        path: &str,
        entries: &[SftpEntry],
        precomputed_ranks: Option<Vec<usize>>,
    ) {
        let name_ranks = precomputed_ranks.unwrap_or_else(|| compute_name_ranks(entries));
        let mut index_by_path = HashMap::with_capacity(entries.len());
        for (idx, entry) in entries.iter().enumerate() {
            index_by_path.insert(entry.path.clone(), idx);
        }
        self.insert_cached_dir(
            host_id,
            path,
            CachedDirEntries {
                entries: entries.to_vec(),
                name_ranks,
                index_by_path,
            },
        );
    }

    fn insert_cached_dir(&mut self, host_id: HostId, path: &str, snapshot: CachedDirEntries) {
        let key = (host_id, path.to_owned());
        if self.dir_cache.contains_key(&key) {
            self.dir_cache_order.retain(|existing| existing != &key);
        } else if self.dir_cache.len() >= MAX_DIR_CACHE_ENTRIES
            && let Some(oldest) = self.dir_cache_order.pop_front()
        {
            self.dir_cache.remove(&oldest);
        }
        self.dir_cache.insert(key.clone(), snapshot);
        self.dir_cache_order.push_back(key);
    }

    fn invalidate_dir_cache(&mut self, host_id: HostId, path: &str) {
        let key = (host_id, path.to_owned());
        if self.dir_cache.remove(&key).is_some() {
            self.dir_cache_order.retain(|existing| existing != &key);
        }
    }

    /// Populates `entries` immediately from the per-host directory cache if present, or clears
    /// stale entries from the previous directory so navigation transitions feel instantaneous.
    fn apply_cached_entries_or_clear(&mut self, host_id: HostId, path: &str) -> bool {
        self.file_table.clear_selection();
        let key = (host_id, path.to_owned());
        if let Some(cached) = self.dir_cache.get(&key).cloned() {
            self.entries = cached.entries;
            self.name_ranks = cached.name_ranks;
            self.entry_index_by_path = cached.index_by_path;
            self.apply_sort();
            true
        } else {
            self.entries.clear();
            self.name_ranks.clear();
            self.entry_index_by_path.clear();
            self.visible_indices.clear();
            false
        }
    }

    fn clear_filter_state_only(&mut self) {
        self.filter_query.clear();
        self.filter_edit.replace_text("");
    }

    fn rebuild_visible_entries(&mut self) {
        let query = self.filter_query.trim().to_ascii_lowercase();
        self.visible_indices.clear();
        self.visible_indices.reserve(self.entries.len());
        if query.is_empty() {
            if self.show_hidden {
                self.visible_indices.extend(0..self.entries.len());
            } else {
                for (idx, e) in self.entries.iter().enumerate() {
                    if !e.name.starts_with('.') {
                        self.visible_indices.push(idx);
                    }
                }
            }
        } else {
            for (idx, e) in self.entries.iter().enumerate() {
                if (self.show_hidden || !e.name.starts_with('.'))
                    && e.name.to_ascii_lowercase().contains(&query)
                {
                    self.visible_indices.push(idx);
                }
            }
        }
    }

    fn upsert_transfer(&mut self, item: SftpTransferItem) {
        if let Some(existing) = self.transfers.iter_mut().find(|t| t.id == item.id) {
            *existing = item;
        } else {
            self.transfers.push(item);
        }
    }
}

fn compute_name_ranks(entries: &[SftpEntry]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|&a, &b| rune_kit::natural_cmp(&entries[a].name, &entries[b].name));
    let mut ranks = vec![0usize; entries.len()];
    for (rank, idx) in order.into_iter().enumerate() {
        ranks[idx] = rank;
    }
    ranks
}

/// Parses a strict 3- or 4-digit POSIX octal permission string (`"755"`, `"0755"`, `"4755"`).
pub fn parse_octal_mode(input: &str) -> Option<u32> {
    let trimmed = input.trim();
    if !(trimmed.len() == 3 || trimmed.len() == 4) {
        return None;
    }
    if !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u32::from_str_radix(trimmed, 8).ok().map(|m| m & 0o7777)
}

/// Formats the lower 9 POSIX permission bits (`0o0777`) as symbolic `rwxr-xr-x` (including
/// setuid/setgid/sticky indicators when present).
pub fn format_symbolic_mode(mode: u32) -> String {
    let mut s = String::with_capacity(9);
    s.push(if mode & 0o400 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o200 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o100 != 0, mode & 0o4000 != 0) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s.push(if mode & 0o040 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o020 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o010 != 0, mode & 0o2000 != 0) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s.push(if mode & 0o004 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o002 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o001 != 0, mode & 0o1000 != 0) {
        (true, true) => 't',
        (false, true) => 'T',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s
}

/// Formats a remote SFTP entry's real type from POSIX `st_mode` (`S_IFMT`) / `SftpEntryKind`
/// and content-probed `detected_type` (Magic Bytes / MIME; never guessing from filename
/// extensions).
pub fn format_entry_type(entry: &SftpEntry) -> &str {
    const S_IFMT: u32 = 0o170_000;
    const S_IFIFO: u32 = 0o010_000;
    const S_IFCHR: u32 = 0o020_000;
    const S_IFDIR: u32 = 0o040_000;
    const S_IFBLK: u32 = 0o060_000;
    const S_IFREG: u32 = 0o100_000;
    const S_IFLNK: u32 = 0o120_000;
    const S_IFSOCK: u32 = 0o140_000;

    let regular_file_label = || {
        entry
            .detected_type
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("未知类型")
    };

    if let Some(mode) = entry.permissions {
        match mode & S_IFMT {
            S_IFDIR => return "文件夹",
            S_IFREG => return regular_file_label(),
            S_IFLNK => return "符号链接",
            S_IFIFO => return "命名管道",
            S_IFCHR => return "字符设备",
            S_IFBLK => return "块设备",
            S_IFSOCK => return "套接字",
            _ => {}
        }
    }

    match entry.kind {
        SftpEntryKind::Directory => "文件夹",
        SftpEntryKind::File => regular_file_label(),
        SftpEntryKind::Symlink => "符号链接",
        SftpEntryKind::Other => "其他",
    }
}

/// Formats an optional Unix epoch timestamp (seconds) as `YYYY-MM-DD HH:MM` (UTC, zero extra crates).
pub fn format_modified_epoch(secs: Option<u64>) -> String {
    let Some(secs) = secs else {
        return "—".to_owned();
    };
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}")
}
