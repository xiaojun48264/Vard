//! Narrow `SftpHost` seam, read-only SFTP directory/transfer projections, and POSIX path helpers
//! (`ADR-0003`, `docs/architecture.md` §4–§6).

use std::path::PathBuf;

use crate::{AppCommand, AppEvent, HostId, PaneId, TabId};

/// Unique identifier for a queued, running, or historical SFTP file transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SftpTransferId(pub u64);

/// Unique identifier for an isolated local safe-edit session of a remote SFTP file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SftpEditId(pub u64);

/// Lifecycle state of an active SFTP remote-file local safe-edit session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SftpEditStatus {
    #[default]
    Opening,
    Editing,
    Modified,
    Uploading,
    Conflict,
    Closed,
}

/// Optimistic concurrency conflict details captured when the remote file changed while being
/// edited locally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpEditConflict {
    pub baseline_hash: String,
    pub baseline_mtime: Option<u64>,
    pub baseline_size: u64,
    pub remote_hash: String,
    pub remote_mtime: Option<u64>,
    pub remote_size: u64,
    pub local_content: String,
    pub remote_content: String,
}

/// Remote filesystem entry kind reported by SFTP `readdir` / `stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SftpEntryKind {
    #[default]
    File,
    Directory,
    Symlink,
    Other,
}

/// Read-only remote filesystem entry projection shared across `sftp-core`, `apps/desktop`, and
/// `feature-sftp-browser`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub kind: SftpEntryKind,
    pub size: u64,
    pub modified_epoch_secs: Option<u64>,
    pub permissions: Option<u32>,
    pub symlink_target: Option<String>,
    pub symlink_target_is_dir: Option<bool>,
    /// Real file type label detected strictly from file header/content bytes (Magic Bytes / MIME),
    /// never inferred from filename extensions. `None` when not yet probed, empty, unreadable,
    /// unrecognized binary, or not a regular file.
    pub detected_type: Option<String>,
}

impl SftpEntry {
    pub fn is_dir(&self) -> bool {
        self.kind == SftpEntryKind::Directory
    }
}

/// Direction of an SFTP file transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SftpTransferDirection {
    Upload,
    Download,
    /// Direct bounded-memory streaming transfer between two remote **Hosts** (zero local disk copy).
    HostToHost,
}

/// Lifecycle state of an SFTP file transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SftpTransferStatus {
    Queued,
    Running,
    Paused,
    Completed,
    Failed(String),
    Cancelled,
}

impl SftpTransferStatus {
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }

    pub fn is_resumable(&self) -> bool {
        matches!(self, Self::Paused | Self::Failed(_) | Self::Cancelled)
    }
}

/// Observable state projection of a single file or recursive directory SFTP transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpTransferItem {
    pub id: SftpTransferId,
    pub host_id: HostId,
    pub direction: SftpTransferDirection,
    pub local_path: PathBuf,
    pub remote_path: String,
    /// Destination **Host** for [`SftpTransferDirection::HostToHost`] transfers (`None` otherwise).
    pub peer_host_id: Option<HostId>,
    /// Destination remote path for [`SftpTransferDirection::HostToHost`] transfers (`None` otherwise).
    pub peer_remote_path: Option<String>,
    pub bytes_transferred: u64,
    pub total_bytes: Option<u64>,
    pub resumed_from_offset: u64,
    pub status: SftpTransferStatus,
    pub is_recursive: bool,
    pub files_completed: u64,
    pub total_files: Option<u64>,
    pub current_file: Option<String>,
}

impl SftpTransferItem {
    /// Progress fraction in `0.0..=1.0`, returning `1.0` when completed.
    pub fn progress_fraction(&self) -> f32 {
        if self.status == SftpTransferStatus::Completed {
            return 1.0;
        }
        match self.total_bytes {
            Some(0) => {
                if self.is_recursive
                    && let Some(total_files) = self.total_files
                    && total_files > 0
                {
                    return (self.files_completed as f64 / total_files as f64).clamp(0.0, 1.0)
                        as f32;
                }
                1.0
            }
            Some(total) => (self.bytes_transferred as f64 / total as f64).clamp(0.0, 1.0) as f32,
            None => {
                if self.is_recursive
                    && let Some(total_files) = self.total_files
                    && total_files > 0
                {
                    return (self.files_completed as f64 / total_files as f64).clamp(0.0, 1.0)
                        as f32;
                }
                0.0
            }
        }
    }
}

/// Observable SFTP subsystem connection status for the active **Host**.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SftpConnectionStatus {
    #[default]
    Disconnected,
    Connecting,
    Ready,
    Error(String),
}

/// Focused **Pane** context supplied to `feature-sftp-browser` during Phase 2 (`Derive`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpTargetContext {
    pub pane_id: PaneId,
    pub host_id: HostId,
    pub host_label: String,
    pub cwd: Option<String>,
    pub connected: bool,
}

/// Strict byte cap for read-only quick preview of small remote text/JSON/log/config files.
pub const SFTP_QUICK_PREVIEW_MAX_BYTES: usize = 128 * 1024;

/// Strict byte cap per side when rendering a pre-flight sync `DiffView` for a text file.
pub const SFTP_SYNC_DIFF_MAX_BYTES: usize = 256 * 1024;

/// Direction of an incremental directory sync operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SftpSyncDirection {
    /// Upload local changes to remote (`local -> remote`).
    #[default]
    LocalToRemote,
    /// Download remote changes to local (`remote -> local`).
    RemoteToLocal,
}

/// Structured action for one relative path in an incremental directory sync plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SftpSyncAction {
    /// Source file does not exist on the destination side yet.
    Add,
    /// Both sides exist with differing content (size or mtime/hash mismatch).
    Overwrite,
    /// Destination file does not exist on the source side (`--delete` candidate).
    DeleteExtraneous,
    /// Both sides already match.
    Unchanged,
}

/// One planned incremental sync entry keyed by POSIX-style relative path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpSyncEntry {
    pub relative_path: String,
    pub action: SftpSyncAction,
    pub local_path: Option<PathBuf>,
    pub remote_path: String,
    pub local_size: Option<u64>,
    pub remote_size: Option<u64>,
    pub local_mtime_epoch_secs: Option<u64>,
    pub remote_mtime_epoch_secs: Option<u64>,
}

/// Deterministic incremental directory sync plan (dry-run safe).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SftpSyncPlan {
    pub direction: SftpSyncDirection,
    pub local_root: PathBuf,
    pub remote_root: String,
    pub entries: Vec<SftpSyncEntry>,
}

impl SftpSyncPlan {
    pub fn count_action(&self, action: SftpSyncAction) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.action == action)
            .count()
    }

    pub fn add_count(&self) -> usize {
        self.count_action(SftpSyncAction::Add)
    }

    pub fn overwrite_count(&self) -> usize {
        self.count_action(SftpSyncAction::Overwrite)
    }

    pub fn delete_extraneous_count(&self) -> usize {
        self.count_action(SftpSyncAction::DeleteExtraneous)
    }

    pub fn unchanged_count(&self) -> usize {
        self.count_action(SftpSyncAction::Unchanged)
    }

    /// Exact destination paths that would be deleted when `--delete` is explicitly enabled.
    pub fn delete_paths(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|entry| entry.action == SftpSyncAction::DeleteExtraneous)
            .map(|entry| match self.direction {
                SftpSyncDirection::LocalToRemote => entry.remote_path.clone(),
                SftpSyncDirection::RemoteToLocal => entry.relative_path.clone(),
            })
            .collect()
    }

    /// Total bytes that would be transferred for `Add` / `Overwrite` entries.
    pub fn transfer_bytes(&self) -> u64 {
        self.entries
            .iter()
            .filter(|entry| {
                matches!(
                    entry.action,
                    SftpSyncAction::Add | SftpSyncAction::Overwrite
                )
            })
            .map(|entry| match self.direction {
                SftpSyncDirection::LocalToRemote => entry.local_size.unwrap_or(0),
                SftpSyncDirection::RemoteToLocal => entry.remote_size.unwrap_or(0),
            })
            .sum()
    }

    pub fn has_changes(&self, include_delete: bool) -> bool {
        self.entries.iter().any(|entry| match entry.action {
            SftpSyncAction::Add | SftpSyncAction::Overwrite => true,
            SftpSyncAction::DeleteExtraneous => include_delete,
            SftpSyncAction::Unchanged => false,
        })
    }
}

/// Live progress snapshot emitted while executing an incremental sync plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SftpSyncProgress {
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub files_completed: u64,
    pub total_files: u64,
    pub deleted: u64,
    pub current_file: Option<String>,
}

/// Outcome report of a sync execution or dry-run preflight.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SftpSyncReport {
    pub dry_run: bool,
    pub include_delete: bool,
    pub added: u64,
    pub overwritten: u64,
    pub deleted: u64,
    pub unchanged: u64,
    pub bytes_transferred: u64,
}

/// Bounded read-only remote file preview projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpFilePreview {
    pub remote_path: String,
    pub content: String,
    pub byte_len: u64,
}

/// Non-blocking cross-thread events emitted by `sftp-core` and drained in Phase 1 (`Ingest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SftpEvent {
    Connected {
        host_id: HostId,
        initial_path: String,
    },
    DirectoryListed {
        host_id: HostId,
        path: String,
        entries: Vec<SftpEntry>,
    },
    /// Incremental asynchronous content-probed file type updates (`(entry_path, detected_type)`)
    /// emitted off the UI thread after `DirectoryListed` so navigation is never blocked.
    FileTypesDetected {
        host_id: HostId,
        path: String,
        updates: Vec<(String, String)>,
    },
    MutationCompleted {
        host_id: HostId,
        refresh_path: String,
    },
    TransferUpdated(SftpTransferItem),
    EditSessionOpened {
        edit_id: SftpEditId,
        host_id: HostId,
        tab_id: Option<TabId>,
        pane_id: Option<PaneId>,
        remote_path: String,
        local_path: PathBuf,
        baseline_content: String,
        baseline_hash: String,
        baseline_mtime: Option<u64>,
        baseline_size: u64,
    },
    EditLocalChanged {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
        local_content: String,
        local_hash: String,
    },
    EditUploadCompleted {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
        new_baseline_content: String,
        new_baseline_hash: String,
        new_mtime: Option<u64>,
        new_size: u64,
    },
    EditConflictDetected {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
        conflict: SftpEditConflict,
    },
    EditReloadedFromRemote {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
        baseline_content: String,
        baseline_hash: String,
        baseline_mtime: Option<u64>,
        baseline_size: u64,
    },
    EditSessionClosed {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
    },
    EditError {
        edit_id: Option<SftpEditId>,
        host_id: HostId,
        remote_path: String,
        message: String,
    },
    Error {
        host_id: HostId,
        message: String,
    },
    /// Completed off-UI local filesystem listing for dual-pane Local <-> Remote SFTP mode.
    LocalDirectoryListed {
        path: PathBuf,
        entries: Vec<SftpEntry>,
    },
    /// Incremental asynchronous content-probed file type updates for dual-pane local browsing.
    LocalFileTypesDetected {
        path: PathBuf,
        updates: Vec<(String, String)>,
    },
    /// Off-UI local filesystem listing error for dual-pane Local <-> Remote SFTP mode.
    LocalError {
        path: PathBuf,
        message: String,
    },
    /// Off-UI incremental sync plan computation completed (dry-run, zero mutations).
    SyncPlanReady {
        host_id: HostId,
        plan: SftpSyncPlan,
    },
    /// Incremental sync plan computation failed.
    SyncPlanFailed {
        host_id: HostId,
        message: String,
    },
    /// Incremental sync live progress snapshot emitted off the UI thread.
    SyncProgress {
        host_id: HostId,
        progress: SftpSyncProgress,
    },
    /// Incremental sync execution (or dry-run) finished.
    SyncExecuted {
        host_id: HostId,
        report: SftpSyncReport,
    },
    /// Incremental sync execution failed.
    SyncFailed {
        host_id: HostId,
        message: String,
    },
    /// Pre-flight text diff content for one sync plan entry loaded off the UI thread.
    SyncDiffReady {
        host_id: HostId,
        relative_path: String,
        local_content: String,
        remote_content: String,
    },
    /// Pre-flight text diff could not be loaded for one sync plan entry.
    SyncDiffFailed {
        host_id: HostId,
        relative_path: String,
        message: String,
    },
    /// Bounded read-only quick preview content loaded off the UI thread.
    PreviewReady {
        host_id: HostId,
        remote_path: String,
        content: String,
        byte_len: u64,
    },
    /// Quick preview rejected or failed (size cap / binary / remote error).
    PreviewFailed {
        host_id: HostId,
        remote_path: String,
        message: String,
    },
    /// Streaming `tar.gz` archive download progress (or recursive SFTP fallback progress).
    ArchiveProgress {
        host_id: HostId,
        remote_path: String,
        local_path: PathBuf,
        bytes_transferred: u64,
        used_fallback: bool,
    },
    /// Streaming `tar.gz` archive download completed (or fell back to recursive SFTP).
    ArchiveCompleted {
        host_id: HostId,
        remote_path: String,
        local_path: PathBuf,
        used_fallback: bool,
        bytes_written: u64,
        files_completed: u64,
    },
    /// Streaming archive download failed or was cancelled.
    ArchiveFailed {
        host_id: HostId,
        remote_path: String,
        message: String,
    },
    /// Completed async read-only Linux `/proc` shell CWD probe for a remote SSH **Pane**
    /// (enables seamless Terminal -> SFTP directory sync on servers without OSC 7).
    TerminalCwdProbed {
        host_id: HostId,
        pane_id: PaneId,
        cwd: String,
    },
}

/// Narrow non-generic host interface for `feature-sftp-browser` (`ADR-0003`).
///
/// Method names are distinct from `TerminalHost` so Tier-4 `TickHost` can compose both traits
/// cleanly without method-call ambiguity.
pub trait SftpHost {
    /// Drains all currently queued `SftpEvent`s without blocking.
    fn drain_sftp_events(&mut self) -> Vec<SftpEvent>;
    /// Queues an `AppCommand` for deterministic routing in `React`.
    fn push_sftp_command(&mut self, cmd: AppCommand);
    /// Emits an observable `AppEvent`.
    fn emit_sftp_event(&mut self, event: AppEvent);
}

/// Quotes an arbitrary remote POSIX path as one POSIX shell word using single-quote escaping.
///
/// Safe for paths containing spaces, quotes, `$`, backticks, semicolons, newlines, and other
/// shell metacharacters: `'` becomes `'\''` inside the single-quoted literal.
pub fn shell_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Builds the exact `tail -f <shell-escaped-path>` command for remote log following.
pub fn build_tail_follow_command(remote_path: &str) -> String {
    let normalized = normalize_remote_path(remote_path);
    format!("tail -f {}", shell_single_quote(&normalized))
}

/// Builds a POSIX-safe `cd <shell-escaped-path>` command to switch a terminal's working directory
/// to the current SFTP directory.
pub fn build_cd_command(remote_path: &str) -> String {
    let trimmed = remote_path.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "~" {
        return "cd ~".to_owned();
    }
    let normalized = normalize_remote_path(trimmed);
    if normalized == "." {
        "cd ~".to_owned()
    } else {
        format!("cd {}", shell_single_quote(&normalized))
    }
}

/// Validates and normalizes an inferred terminal working directory candidate (`/` absolute path,
/// `~`, or `~/...`), rejecting relative basenames, URLs, control characters, and shell syntax.
fn normalize_inferred_cwd(candidate: &str, allow_spaces: bool) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.contains("://")
        || trimmed.contains(" - ")
    {
        return None;
    }
    if trimmed.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                ';' | '|' | '&' | '$' | '`' | '"' | '\'' | '<' | '>' | '*' | '?' | '\t'
            )
            || (!allow_spaces && ch.is_whitespace())
    }) {
        return None;
    }
    if trimmed == "~" {
        return Some("~".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if rest.split('/').any(|seg| seg == "..") {
            return None;
        }
        let norm = normalize_remote_path(rest);
        if norm == "." {
            return Some("~".to_owned());
        }
        return Some(format!("~/{norm}"));
    }
    if trimmed.starts_with('/') {
        if trimmed.split('/').any(|seg| seg == "..") {
            return None;
        }
        return Some(normalize_remote_path(trimmed));
    }
    None
}

/// Extracts an unambiguous POSIX working directory (`/…`, `~`, or `~/…`) from a terminal window
/// title emitted via OSC 0/2 (e.g. `root@prod-01: /var/log/nginx`, `ubuntu@web:~/app`, `/srv/app`).
///
/// Returns `None` for non-path titles, program titles (`vim /etc/hosts`), URLs, or bare basenames.
pub fn extract_cwd_from_terminal_title(title: &str) -> Option<String> {
    let trimmed = title.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.contains("://") {
        return None;
    }

    if let Some(colon_idx) = trimmed.find(':') {
        let prefix = trimmed[..colon_idx].trim();
        let after = trimmed[colon_idx + 1..].trim();
        if !prefix.is_empty() && !prefix.contains('/') && !prefix.chars().any(char::is_whitespace) {
            if prefix.contains('@') {
                return normalize_inferred_cwd(after, true);
            }
            let lower = prefix.to_ascii_lowercase();
            let is_non_host_prefix = matches!(
                lower.as_str(),
                "http"
                    | "https"
                    | "file"
                    | "ftp"
                    | "ssh"
                    | "sftp"
                    | "vim"
                    | "nvim"
                    | "vi"
                    | "nano"
                    | "less"
                    | "more"
                    | "man"
                    | "top"
                    | "htop"
                    | "sudo"
                    | "error"
                    | "warn"
                    | "info"
            );
            if !is_non_host_prefix
                && prefix
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
            {
                return normalize_inferred_cwd(after, false);
            }
        }
    }

    if trimmed.starts_with('/') || trimmed == "~" || trimmed.starts_with("~/") {
        return normalize_inferred_cwd(trimmed, false);
    }

    None
}

/// Extracts an unambiguous POSIX working directory (`/…`, `~`, or `~/…`) from a primary-screen
/// shell prompt line (e.g. `root@host:/var/log# `, `[root@host /etc/nginx]# `, `ubuntu@web:~$ `).
///
/// Intentionally rejects bare basenames (e.g. CentOS `\W` `[root@host nginx]# `) and command
/// arguments so the async `/proc` probe can resolve those accurately without guessing.
pub fn extract_cwd_from_prompt_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("--")
    {
        return None;
    }

    // Locate the first prompt terminator (`#`, `$`, `%`, `❯`, `➜`) at end-of-line or followed by
    // whitespace so anything typed after the prompt (e.g. `ls /tmp`) is ignored.
    let mut delim_idx = None;
    for (idx, ch) in trimmed.char_indices() {
        if matches!(ch, '#' | '$' | '%' | '❯' | '➜') {
            let next_start = idx + ch.len_utf8();
            let at_boundary = next_start == trimmed.len()
                || trimmed[next_start..]
                    .chars()
                    .next()
                    .is_some_and(char::is_whitespace);
            if at_boundary && idx > 0 {
                delim_idx = Some(idx);
                break;
            }
        }
    }
    let idx = delim_idx?;
    let mut prefix = trimmed[..idx].trim_end();
    if let Some(stripped) = prefix.strip_suffix(']') {
        prefix = stripped.trim_end();
    }
    if prefix.is_empty() {
        return None;
    }

    let raw_token = prefix.split_whitespace().last()?;
    let token = raw_token.trim_matches(|ch: char| matches!(ch, '[' | ']' | '(' | ')' | '{' | '}'));
    if token.is_empty() || token.contains("://") {
        return None;
    }

    if let Some(colon_idx) = token.rfind(':') {
        let host_part = &token[..colon_idx];
        let path_part = &token[colon_idx + 1..];
        if !host_part.is_empty() && !host_part.contains('/') && !path_part.starts_with("//") {
            return normalize_inferred_cwd(path_part, false);
        }
    }

    normalize_inferred_cwd(token, false)
}

/// Normalizes a remote POSIX path (also stripping `file://host` prefixes and decoding `%XX`
/// sequences if an OSC 7 URI reaches SFTP directly).
pub fn normalize_remote_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "/".to_owned();
    }

    let stripped = if let Some(rest) = trimmed.strip_prefix("file://") {
        match rest.find('/') {
            Some(idx) => decode_percent(&rest[idx..]),
            None => "/".to_owned(),
        }
    } else {
        trimmed.to_owned()
    };

    let absolute = stripped.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in stripped.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = parts.last() {
                    if last != ".." {
                        parts.pop();
                    } else if !absolute {
                        parts.push("..");
                    }
                } else if !absolute {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }

    if absolute {
        if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

/// Joins a child entry name onto a remote POSIX directory path.
pub fn join_remote_path(dir: &str, name: &str) -> String {
    let child = name.trim_matches('/');
    if child.is_empty() {
        return normalize_remote_path(dir);
    }
    let base = normalize_remote_path(dir);
    if base == "/" {
        format!("/{child}")
    } else if base == "." {
        child.to_owned()
    } else {
        format!("{base}/{child}")
    }
}

/// Returns the parent directory of a normalized remote POSIX path.
pub fn parent_remote_path(path: &str) -> String {
    let normalized = normalize_remote_path(path);
    if normalized == "/" || normalized == "." {
        return normalized;
    }
    match normalized.rfind('/') {
        Some(0) => "/".to_owned(),
        Some(idx) => normalized[..idx].to_owned(),
        None => ".".to_owned(),
    }
}

/// Resolves a symbolic link's target path against the parent directory of `link_path`.
///
/// Absolute targets (starting with `/`) are normalized directly; relative targets (including
/// `..` segments) are resolved relative to `parent_remote_path(link_path)` and normalized.
pub fn resolve_symlink_target_path(link_path: &str, target: &str) -> String {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return parent_remote_path(link_path);
    }
    if trimmed.starts_with('/') {
        normalize_remote_path(trimmed)
    } else {
        let parent = parent_remote_path(link_path);
        if parent == "/" {
            normalize_remote_path(&format!("/{trimmed}"))
        } else if parent == "." {
            normalize_remote_path(trimmed)
        } else {
            normalize_remote_path(&format!("{parent}/{trimmed}"))
        }
    }
}

/// Sanitizes an untrusted remote filename or path into a single safe local filename component.
///
/// Strips path separators (`/`, `\`), traversal components (`..`), Windows drive prefixes
/// (`C:`), control characters, shell metacharacters, leading/trailing dots and whitespace, and
/// neutralizes Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`9`,
/// `LPT1`..`9`). Falls back to `"download"` if nothing usable remains.
pub fn sanitize_local_filename(name: &str) -> String {
    sanitize_filename_with_fallback(name, "download")
}

/// Variant of [`sanitize_local_filename`] allowing a caller-specific fallback filename.
pub fn sanitize_filename_with_fallback(name: &str, fallback: &str) -> String {
    use std::path::{Component, Path};

    let mut stripped = name.trim();
    // Strip Windows drive prefix (e.g. `C:foo` or `C:\foo`).
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        stripped = &stripped[2..];
    }

    // Extract the final non-empty segment that isn't `.` or `..` across both POSIX & Windows separators.
    let candidate = stripped
        .split(['/', '\\'])
        .rev()
        .find(|seg| {
            let t = seg.trim();
            !t.is_empty() && t != "." && t != ".."
        })
        .unwrap_or("");

    let mut cleaned: String = candidate
        .chars()
        .map(|ch| match ch {
            '/' | '\\' | ':' | '*' | '?' | '"' | '\'' | '<' | '>' | '|' | '&' | '^' | '%' | '!'
            | ';' | '`' | '$' | '\0' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();

    cleaned = cleaned
        .trim_matches(|ch: char| ch == '.' || ch.is_whitespace())
        .to_owned();

    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }

    cleaned = cleaned
        .trim_matches(|ch: char| ch == '.' || ch.is_whitespace())
        .to_owned();

    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return fallback.to_owned();
    }

    let stem = cleaned
        .split('.')
        .next()
        .unwrap_or(&cleaned)
        .trim_end_matches(' ');
    if is_windows_reserved_device_name(stem) {
        cleaned.insert(0, '_');
    }

    let mut comps = Path::new(&cleaned).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => cleaned,
        _ => fallback.to_owned(),
    }
}

fn is_windows_reserved_device_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn decode_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
