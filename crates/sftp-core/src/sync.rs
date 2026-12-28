//! Incremental local -> remote directory sync planning and execution (`--delete` opt-in).
//!
//! All scanning, hashing, uploads, and deletes run off the Rune UI thread on the Tokio runtime.
//! Plans are always structured (`Add` / `Overwrite` / `DeleteExtraneous` / `Unchanged`) and
//! `execute_sync_plan(..., dry_run = true)` performs zero remote mutations.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use app_kernel::{
    SftpSyncAction, SftpSyncEntry, SftpSyncPlan, SftpSyncReport, join_remote_path,
    normalize_remote_path,
};
use russh_sftp::client::error::Error as RawSftpError;
use russh_sftp::protocol::StatusCode;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use crate::client::{DEFAULT_TRANSFER_CHUNK_SIZE, SftpClient, TransferOptions};
use crate::error::SftpError;

/// Tuning knobs for [`compute_sync_plan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncPlanOptions {
    /// Maximum absolute mtime delta (seconds) still treated as identical without hashing.
    pub mtime_tolerance_secs: u64,
}

impl Default for SyncPlanOptions {
    fn default() -> Self {
        Self {
            mtime_tolerance_secs: 1,
        }
    }
}

/// Aggregated progress reported while executing an incremental sync plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncProgress {
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub files_completed: u64,
    pub total_files: u64,
    pub deleted: u64,
    pub current_file: Option<String>,
}

#[derive(Clone, Debug)]
struct LocalFile {
    relative_path: String,
    local_path: PathBuf,
    size: u64,
    mtime_epoch_secs: Option<u64>,
}

#[derive(Clone, Debug)]
struct RemoteFile {
    relative_path: String,
    remote_path: String,
    size: u64,
    mtime_epoch_secs: Option<u64>,
}

async fn scan_local_tree(
    local_root: &Path,
    cancel: &AtomicBool,
) -> Result<Vec<LocalFile>, SftpError> {
    let root_meta = tokio::fs::symlink_metadata(local_root).await?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(SftpError::InvalidPath(format!(
            "local sync root is not a directory: `{}`",
            local_root.display()
        )));
    }

    let mut files = Vec::new();
    let mut queue: VecDeque<(PathBuf, String)> =
        VecDeque::from([(local_root.to_path_buf(), String::new())]);
    while let Some((dir, rel_dir)) = queue.pop_front() {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }
        let mut rd = tokio::fs::read_dir(&dir).await?;
        let mut children = Vec::new();
        while let Some(entry) = rd.next_entry().await? {
            children.push(entry);
        }
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            if cancel.load(Ordering::Acquire) {
                return Err(SftpError::Cancelled);
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let path = entry.path();
            let meta = tokio::fs::symlink_metadata(&path).await?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };
            if meta.is_dir() {
                queue.push_back((path, rel));
            } else if meta.is_file() {
                let mtime_epoch_secs = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                files.push(LocalFile {
                    relative_path: rel,
                    local_path: path,
                    size: meta.len(),
                    mtime_epoch_secs,
                });
            }
        }
    }
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(files)
}

async fn scan_remote_tree(
    client: &SftpClient,
    remote_root: &str,
    cancel: &AtomicBool,
) -> Result<Vec<RemoteFile>, SftpError> {
    let root = normalize_remote_path(remote_root);
    let mut files = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, String)> = VecDeque::from([(root.clone(), String::new())]);

    while let Some((dir, rel_dir)) = queue.pop_front() {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }
        if !visited.insert(dir.clone()) {
            continue;
        }
        let entries = match client.list_dir_raw(&dir).await {
            Ok(entries) => entries,
            Err(SftpError::Protocol(RawSftpError::Status(status)))
                if status.status_code == StatusCode::NoSuchFile && dir == root =>
            {
                // Missing remote root: treat as empty so every local file plans as `Add`.
                return Ok(Vec::new());
            }
            Err(err) => return Err(err),
        };
        let mut sorted = entries;
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in sorted {
            if cancel.load(Ordering::Acquire) {
                return Err(SftpError::Cancelled);
            }
            match entry.kind {
                app_kernel::SftpEntryKind::Symlink => continue,
                app_kernel::SftpEntryKind::Directory => {
                    let rel = if rel_dir.is_empty() {
                        entry.name.clone()
                    } else {
                        format!("{rel_dir}/{}", entry.name)
                    };
                    queue.push_back((entry.path.clone(), rel));
                }
                app_kernel::SftpEntryKind::File => {
                    let rel = if rel_dir.is_empty() {
                        entry.name.clone()
                    } else {
                        format!("{rel_dir}/{}", entry.name)
                    };
                    files.push(RemoteFile {
                        relative_path: rel,
                        remote_path: normalize_remote_path(&entry.path),
                        size: entry.size,
                        mtime_epoch_secs: entry.modified_epoch_secs,
                    });
                }
                app_kernel::SftpEntryKind::Other => {
                    // Defense-in-depth: confirm via lstat that this is not a symlink.
                    let lstat = client.symlink_metadata(&entry.path).await?;
                    if lstat.kind == app_kernel::SftpEntryKind::Directory {
                        let rel = if rel_dir.is_empty() {
                            entry.name.clone()
                        } else {
                            format!("{rel_dir}/{}", entry.name)
                        };
                        queue.push_back((entry.path.clone(), rel));
                    } else if lstat.kind == app_kernel::SftpEntryKind::File {
                        let rel = if rel_dir.is_empty() {
                            entry.name.clone()
                        } else {
                            format!("{rel_dir}/{}", entry.name)
                        };
                        files.push(RemoteFile {
                            relative_path: rel,
                            remote_path: normalize_remote_path(&entry.path),
                            size: lstat.size,
                            mtime_epoch_secs: lstat.modified_epoch_secs,
                        });
                    }
                }
            }
        }
    }
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(files)
}

async fn local_file_sha256(path: &Path) -> Result<String, SftpError> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; DEFAULT_TRANSFER_CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn mtimes_within_tolerance(
    local_mtime: Option<u64>,
    remote_mtime: Option<u64>,
    tolerance_secs: u64,
) -> bool {
    match (local_mtime, remote_mtime) {
        (Some(a), Some(b)) => a.abs_diff(b) <= tolerance_secs,
        _ => false,
    }
}

/// Computes a structured incremental local -> remote sync plan without mutating either side.
///
/// Relative paths are POSIX `/`-separated. Symlinks on either side are skipped. Files with equal
/// size but differing mtime are hash-compared (SHA-256 streaming) to avoid unnecessary uploads.
pub async fn compute_sync_plan(
    client: &SftpClient,
    local_root: &Path,
    remote_root: &str,
    options: SyncPlanOptions,
    cancel: &AtomicBool,
) -> Result<SftpSyncPlan, SftpError> {
    if cancel.load(Ordering::Acquire) {
        return Err(SftpError::Cancelled);
    }
    let normalized_remote = normalize_remote_path(remote_root);
    let local_files = scan_local_tree(local_root, cancel).await?;
    let remote_files = scan_remote_tree(client, &normalized_remote, cancel).await?;

    let remote_by_rel: BTreeMap<&str, &RemoteFile> = remote_files
        .iter()
        .map(|f| (f.relative_path.as_str(), f))
        .collect();
    let local_rels: HashSet<&str> = local_files
        .iter()
        .map(|f| f.relative_path.as_str())
        .collect();

    let mut entries = Vec::new();
    for local in &local_files {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }
        let remote_path = join_remote_path(&normalized_remote, &local.relative_path);
        match remote_by_rel.get(local.relative_path.as_str()) {
            None => {
                entries.push(SftpSyncEntry {
                    relative_path: local.relative_path.clone(),
                    action: SftpSyncAction::Add,
                    local_path: Some(local.local_path.clone()),
                    remote_path,
                    local_size: Some(local.size),
                    remote_size: None,
                    local_mtime_epoch_secs: local.mtime_epoch_secs,
                    remote_mtime_epoch_secs: None,
                });
            }
            Some(remote) => {
                let action = if local.size != remote.size {
                    SftpSyncAction::Overwrite
                } else if mtimes_within_tolerance(
                    local.mtime_epoch_secs,
                    remote.mtime_epoch_secs,
                    options.mtime_tolerance_secs,
                ) {
                    SftpSyncAction::Unchanged
                } else {
                    let local_hash = local_file_sha256(&local.local_path).await?;
                    let remote_hash = client.remote_file_sha256(&remote.remote_path).await?;
                    if local_hash == remote_hash {
                        SftpSyncAction::Unchanged
                    } else {
                        SftpSyncAction::Overwrite
                    }
                };
                entries.push(SftpSyncEntry {
                    relative_path: local.relative_path.clone(),
                    action,
                    local_path: Some(local.local_path.clone()),
                    remote_path: remote.remote_path.clone(),
                    local_size: Some(local.size),
                    remote_size: Some(remote.size),
                    local_mtime_epoch_secs: local.mtime_epoch_secs,
                    remote_mtime_epoch_secs: remote.mtime_epoch_secs,
                });
            }
        }
    }

    for remote in &remote_files {
        if local_rels.contains(remote.relative_path.as_str()) {
            continue;
        }
        entries.push(SftpSyncEntry {
            relative_path: remote.relative_path.clone(),
            action: SftpSyncAction::DeleteExtraneous,
            local_path: None,
            remote_path: remote.remote_path.clone(),
            local_size: None,
            remote_size: Some(remote.size),
            local_mtime_epoch_secs: None,
            remote_mtime_epoch_secs: remote.mtime_epoch_secs,
        });
    }

    entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(SftpSyncPlan {
        local_root: local_root.to_path_buf(),
        remote_root: normalized_remote,
        entries,
    })
}

/// Executes (or dry-runs) a previously computed incremental sync plan.
///
/// - `dry_run = true`: performs ZERO remote mutations and reports the exact planned counts.
/// - `include_delete = false`: skips every `DeleteExtraneous` entry (the safe `prod` default).
pub async fn execute_sync_plan<F>(
    client: &SftpClient,
    plan: &SftpSyncPlan,
    include_delete: bool,
    dry_run: bool,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<SftpSyncReport, SftpError>
where
    F: FnMut(SyncProgress),
{
    if cancel.load(Ordering::Acquire) {
        return Err(SftpError::Cancelled);
    }

    let unchanged = plan.unchanged_count() as u64;
    let add_total = plan.add_count() as u64;
    let overwrite_total = plan.overwrite_count() as u64;
    let delete_total = if include_delete {
        plan.delete_extraneous_count() as u64
    } else {
        0
    };
    let total_bytes = plan.transfer_bytes();
    let total_files = add_total + overwrite_total + delete_total;

    if dry_run {
        let report = SftpSyncReport {
            dry_run: true,
            include_delete,
            added: add_total,
            overwritten: overwrite_total,
            deleted: delete_total,
            unchanged,
            bytes_transferred: 0,
        };
        on_progress(SyncProgress {
            bytes_transferred: 0,
            total_bytes,
            files_completed: 0,
            total_files,
            deleted: 0,
            current_file: None,
        });
        return Ok(report);
    }

    let remote_root = normalize_remote_path(&plan.remote_root);
    client.ensure_dir(&remote_root).await?;

    // Create every parent directory required by Add/Overwrite entries in depth order.
    let mut dirs: Vec<String> = Vec::new();
    let mut dir_set: HashSet<String> = HashSet::new();
    for entry in &plan.entries {
        if !matches!(
            entry.action,
            SftpSyncAction::Add | SftpSyncAction::Overwrite
        ) {
            continue;
        }
        let mut acc = String::new();
        let segments: Vec<&str> = entry.relative_path.split('/').collect();
        if segments.len() <= 1 {
            continue;
        }
        for seg in &segments[..segments.len() - 1] {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            if dir_set.insert(acc.clone()) {
                dirs.push(acc.clone());
            }
        }
    }
    dirs.sort_by_key(|d| d.matches('/').count());
    for dir in &dirs {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }
        let remote_dir = join_remote_path(&remote_root, dir);
        client.ensure_dir(&remote_dir).await?;
    }

    let mut report = SftpSyncReport {
        dry_run: false,
        include_delete,
        added: 0,
        overwritten: 0,
        deleted: 0,
        unchanged,
        bytes_transferred: 0,
    };
    let mut completed_bytes: u64 = 0;
    let mut files_completed: u64 = 0;

    on_progress(SyncProgress {
        bytes_transferred: 0,
        total_bytes,
        files_completed: 0,
        total_files,
        deleted: 0,
        current_file: None,
    });

    for entry in &plan.entries {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }
        match entry.action {
            SftpSyncAction::Add | SftpSyncAction::Overwrite => {
                let Some(local_path) = entry.local_path.as_ref() else {
                    continue;
                };
                on_progress(SyncProgress {
                    bytes_transferred: completed_bytes.min(total_bytes),
                    total_bytes,
                    files_completed,
                    total_files,
                    deleted: report.deleted,
                    current_file: Some(entry.relative_path.clone()),
                });
                let progress = client
                    .upload_file_resumable(
                        local_path,
                        &entry.remote_path,
                        TransferOptions::fresh(),
                        cancel,
                        |p| {
                            let agg = completed_bytes
                                .saturating_add(p.bytes_transferred.min(p.total_bytes));
                            on_progress(SyncProgress {
                                bytes_transferred: agg.min(total_bytes),
                                total_bytes,
                                files_completed,
                                total_files,
                                deleted: report.deleted,
                                current_file: Some(entry.relative_path.clone()),
                            });
                        },
                    )
                    .await?;
                completed_bytes = completed_bytes
                    .saturating_add(progress.total_bytes.max(entry.local_size.unwrap_or(0)));
                report.bytes_transferred = report
                    .bytes_transferred
                    .saturating_add(progress.bytes_transferred);
                files_completed = files_completed.saturating_add(1);
                match entry.action {
                    SftpSyncAction::Add => report.added = report.added.saturating_add(1),
                    SftpSyncAction::Overwrite => {
                        report.overwritten = report.overwritten.saturating_add(1)
                    }
                    _ => {}
                }
                on_progress(SyncProgress {
                    bytes_transferred: completed_bytes.min(total_bytes),
                    total_bytes,
                    files_completed,
                    total_files,
                    deleted: report.deleted,
                    current_file: Some(entry.relative_path.clone()),
                });
            }
            SftpSyncAction::DeleteExtraneous => {
                if !include_delete {
                    continue;
                }
                on_progress(SyncProgress {
                    bytes_transferred: completed_bytes.min(total_bytes),
                    total_bytes,
                    files_completed,
                    total_files,
                    deleted: report.deleted,
                    current_file: Some(entry.relative_path.clone()),
                });
                client.remove_file(&entry.remote_path).await?;
                report.deleted = report.deleted.saturating_add(1);
                files_completed = files_completed.saturating_add(1);
                on_progress(SyncProgress {
                    bytes_transferred: completed_bytes.min(total_bytes),
                    total_bytes,
                    files_completed,
                    total_files,
                    deleted: report.deleted,
                    current_file: Some(entry.relative_path.clone()),
                });
            }
            SftpSyncAction::Unchanged => {}
        }
    }

    Ok(report)
}
