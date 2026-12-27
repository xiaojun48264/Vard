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
    /// Off-UI local filesystem listing error for dual-pane Local <-> Remote SFTP mode.
    LocalError {
        path: PathBuf,
        message: String,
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

    let stem = cleaned.split('.').next().unwrap_or(&cleaned);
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
