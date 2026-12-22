//! Tier-2 SFTP browser feature crate (zero horizontal Cargo dependencies, `#![forbid(unsafe_code)]`,
//! narrow `&mut dyn SftpHost` seam per ADR-0003).

#![forbid(unsafe_code)]

mod view;

use std::cmp::Ordering;
use std::fmt;
use std::path::{Path, PathBuf};

use app_kernel::{
    AppCommand, AppEvent, HostId, PaneId, SftpConnectionStatus, SftpEntry, SftpEntryKind,
    SftpEvent, SftpHost, SftpTargetContext, SftpTransferId, SftpTransferItem, join_remote_path,
    normalize_remote_path, parent_remote_path,
};
use rune_kit::{SortDir, TableState};

pub use view::{
    SFTP_DELETE_BTN_KEY, SFTP_DOWNLOAD_BTN_KEY, SFTP_FILE_TABLE_KEY, SFTP_FOLLOW_CWD_BTN_KEY,
    SFTP_MKDIR_BTN_KEY, SFTP_PANEL_KEY, SFTP_REFRESH_BTN_KEY, SFTP_TRANSFER_QUEUE_KEY,
    SFTP_UP_BTN_KEY, build_sftp_panel,
};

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
    transfers: Vec<SftpTransferItem>,
    pub file_table: TableState,
    sort_col: String,
    sort_dir: SortDir,
    pub drop_hovered: bool,
    default_download_dir: PathBuf,
    mkdir_counter: u64,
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
            transfers: Vec::new(),
            file_table,
            sort_col: "name".to_owned(),
            sort_dir: SortDir::Ascending,
            drop_hovered: false,
            default_download_dir,
            mkdir_counter: 0,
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

    pub fn transfers(&self) -> &[SftpTransferItem] {
        &self.transfers
    }

    pub fn default_download_dir(&self) -> &Path {
        &self.default_download_dir
    }

    pub fn set_default_download_dir(&mut self, dir: PathBuf) {
        self.default_download_dir = dir;
    }

    /// Returns the first currently selected entry in the virtualized `TableState`, if any.
    pub fn selected_entry(&self) -> Option<&SftpEntry> {
        self.entries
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
        host.push_sftp_command(AppCommand::SftpDelete {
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
        let file_name = normalized
            .rsplit('/')
            .find(|seg| !seg.is_empty())
            .unwrap_or("download.bin");
        let base_dir = local_dir.unwrap_or(&self.default_download_dir);
        let local_path = base_dir.join(file_name);
        host.push_sftp_command(AppCommand::SftpDownloadFile {
            host_id,
            remote_path: normalized,
            local_path,
        });
        true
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
    }

    fn upsert_transfer(&mut self, item: SftpTransferItem) {
        if let Some(existing) = self.transfers.iter_mut().find(|t| t.id == item.id) {
            *existing = item;
        } else {
            self.transfers.push(item);
        }
    }
}
