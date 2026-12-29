//! Incremental local -> remote directory sync planning and execution (`--delete` opt-in).
//!
//! All scanning, hashing, uploads, and deletes run off the Rune UI thread on the Tokio runtime.
//! Plans are always structured (`Add` / `Overwrite` / `DeleteExtraneous` / `Unchanged`) and
//! `execute_sync_plan(..., dry_run = true)` performs zero remote mutations.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use app_kernel::{
    SftpSyncAction, SftpSyncDirection, SftpSyncEntry, SftpSyncPlan, SftpSyncReport,
    join_remote_path, normalize_remote_path,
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
    /// Sync direction (`LocalToRemote` upload or `RemoteToLocal` download).
    pub direction: SftpSyncDirection,
    /// Maximum absolute mtime delta (seconds) still treated as identical without hashing.
    pub mtime_tolerance_secs: u64,
}

impl Default for SyncPlanOptions {
    fn default() -> Self {
        Self {
            direction: SftpSyncDirection::LocalToRemote,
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
    if is_symlink_or_junction(&root_meta) || !root_meta.is_dir() {
        return Err(SftpError::InvalidPath(format!(
            "本地同步根目录不是有效目录：{}",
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
            if is_symlink_or_junction(&meta) {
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
    allow_missing_root: bool,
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
                if allow_missing_root
                    && status.status_code == StatusCode::NoSuchFile
                    && dir == root =>
            {
                // Missing remote root during LocalToRemote: treat as empty so local files plan as `Add`.
                // During RemoteToLocal, a missing remote root MUST error instead of planning local deletes.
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
                    files.push(RemoteFile {
                        relative_path: join_rel_path(&rel_dir, &entry.name),
                        remote_path: normalize_remote_path(&entry.path),
                        size: entry.size,
                        mtime_epoch_secs: entry.modified_epoch_secs,
                    });
                }
                app_kernel::SftpEntryKind::Other => {
                    // Defense-in-depth: confirm via lstat that this is not a symlink.
                    let lstat = client.symlink_metadata(&entry.path).await?;
                    if lstat.kind == app_kernel::SftpEntryKind::Directory {
                        queue.push_back((entry.path.clone(), join_rel_path(&rel_dir, &entry.name)));
                    } else if lstat.kind == app_kernel::SftpEntryKind::File {
                        files.push(RemoteFile {
                            relative_path: join_rel_path(&rel_dir, &entry.name),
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

fn join_rel_path(rel_dir: &str, name: &str) -> String {
    if rel_dir.is_empty() {
        name.to_owned()
    } else {
        format!("{rel_dir}/{name}")
    }
}

async fn classify_existing_file_pair(
    client: &SftpClient,
    local_root: &Path,
    local: &LocalFile,
    remote: &RemoteFile,
    mtime_tolerance_secs: u64,
) -> Result<SftpSyncAction, SftpError> {
    if local.size != remote.size {
        return Ok(SftpSyncAction::Overwrite);
    }
    if mtimes_within_tolerance(
        local.mtime_epoch_secs,
        remote.mtime_epoch_secs,
        mtime_tolerance_secs,
    ) {
        return Ok(SftpSyncAction::Unchanged);
    }
    let local_hash = local_file_sha256(Some(local_root), &local.local_path).await?;
    let remote_hash = client.remote_file_sha256(&remote.remote_path).await?;
    if local_hash == remote_hash {
        Ok(SftpSyncAction::Unchanged)
    } else {
        Ok(SftpSyncAction::Overwrite)
    }
}

fn map_fs_guard_error(
    err: app_kernel::fs_guard::FsGuardError,
    path: &Path,
    write: bool,
) -> SftpError {
    match err {
        app_kernel::fs_guard::FsGuardError::SymlinkOrSpecial => SftpError::InvalidPath(format!(
            "拒绝{}符号链接或非常规文件：{}",
            if write { "写入" } else { "读取" },
            path.display()
        )),
        app_kernel::fs_guard::FsGuardError::EscapesRoot => SftpError::InvalidPath(format!(
            "目标路径经符号链接越出允许目录：{}",
            path.display()
        )),
        app_kernel::fs_guard::FsGuardError::Io(io_err) => SftpError::Io(io_err),
    }
}

pub(crate) async fn open_local_regular_file_no_follow_within(
    root: Option<&Path>,
    path: &Path,
) -> Result<(tokio::fs::File, std::fs::Metadata), SftpError> {
    let owned = path.to_path_buf();
    let owned_root = root.map(Path::to_path_buf);
    let (std_file, meta) = tokio::task::spawn_blocking(move || -> Result<_, SftpError> {
        app_kernel::fs_guard::open_regular_file_no_follow_within(owned_root.as_deref(), &owned)
            .map_err(|err| map_fs_guard_error(err, &owned, false))
    })
    .await
    .map_err(|err| SftpError::Io(std::io::Error::other(err.to_string())))??;
    Ok((tokio::fs::File::from_std(std_file), meta))
}

pub(crate) async fn open_local_file_write_no_follow(
    root: Option<&Path>,
    path: &Path,
    create_truncate: bool,
) -> Result<tokio::fs::File, SftpError> {
    let owned = path.to_path_buf();
    let owned_root = root.map(Path::to_path_buf);
    let std_file = tokio::task::spawn_blocking(move || -> Result<_, SftpError> {
        app_kernel::fs_guard::open_file_write_no_follow_within(
            owned_root.as_deref(),
            &owned,
            create_truncate,
        )
        .map_err(|err| map_fs_guard_error(err, &owned, true))
    })
    .await
    .map_err(|err| SftpError::Io(std::io::Error::other(err.to_string())))??;
    Ok(tokio::fs::File::from_std(std_file))
}

async fn local_file_sha256(root: Option<&Path>, path: &Path) -> Result<String, SftpError> {
    let (mut file, _) = open_local_regular_file_no_follow_within(root, path).await?;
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

fn is_windows_reserved_device_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim_matches(' ');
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

/// Safely joins a POSIX `/`-separated relative path onto `local_root`, rejecting path traversal,
/// Windows reserved device names (including spaced stems such as `CON .txt`), trailing dots/spaces,
/// and illegal filename/control characters.
pub fn safe_join_local_relative(
    local_root: &Path,
    relative_path: &str,
) -> Result<PathBuf, SftpError> {
    if relative_path.is_empty()
        || relative_path.contains('\\')
        || relative_path.contains('\0')
        || relative_path.starts_with('/')
    {
        return Err(SftpError::InvalidPath(format!(
            "包含非法相对路径：{relative_path}"
        )));
    }
    let mut out = local_root.to_path_buf();
    let mut count = 0usize;
    for seg in relative_path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || seg.chars().any(|c| {
                matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*' | '\\' | '\0') || c.is_control()
            })
            || is_windows_reserved_device_name(seg)
        {
            return Err(SftpError::InvalidPath(format!(
                "路径包含非法字符或系统保留名称：{relative_path}"
            )));
        }
        let mut comps = Path::new(seg).components();
        match (comps.next(), comps.next()) {
            (Some(std::path::Component::Normal(normal)), None) => {
                out.push(normal);
                count += 1;
            }
            _ => {
                return Err(SftpError::InvalidPath(format!(
                    "包含非法相对路径：{relative_path}"
                )));
            }
        }
    }
    if count == 0 {
        return Err(SftpError::InvalidPath(format!(
            "相对路径不能为空：{relative_path}"
        )));
    }
    Ok(out)
}

/// Returns `true` if `meta` describes a filesystem symlink or (on Windows) an NTFS directory
/// junction / reparse point.
pub fn is_symlink_or_junction(meta: &std::fs::Metadata) -> bool {
    app_kernel::fs_guard::is_symlink_or_junction(meta)
}

/// Returns `true` if `local_root` itself is a symlink or Windows NTFS junction (even if dangling),
/// or if `local_root` does not yet exist and its nearest existing ancestor directory is a
/// symlink/junction.
pub async fn local_root_is_symlink(local_root: &Path) -> Result<bool, SftpError> {
    for ancestor in local_root.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match tokio::fs::symlink_metadata(ancestor).await {
            Ok(meta) => return Ok(is_symlink_or_junction(&meta)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}

/// Returns `true` if `local_root` or any existing intermediate/target prefix along `relative_path`
/// is a filesystem symlink or Windows NTFS junction, preventing `RemoteToLocal` sync or diff
/// preview from traversing outside `local_root`.
pub async fn local_path_has_symlink_component(
    local_root: &Path,
    relative_path: &str,
) -> Result<bool, SftpError> {
    if local_root_is_symlink(local_root).await? {
        return Ok(true);
    }
    let _ = safe_join_local_relative(local_root, relative_path)?;
    let mut cursor = local_root.to_path_buf();
    for seg in relative_path.split('/') {
        cursor.push(seg);
        match tokio::fs::symlink_metadata(&cursor).await {
            Ok(meta) if is_symlink_or_junction(&meta) => return Ok(true),
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}

/// Computes a structured incremental directory sync plan (`LocalToRemote` or `RemoteToLocal`)
/// without mutating either side.
///
/// Relative paths are POSIX `/`-separated. Symlinks on either side are skipped. Files with equal
/// size but differing mtime are hash-compared (SHA-256 streaming) to avoid unnecessary transfers.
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
    let local_files = match scan_local_tree(local_root, cancel).await {
        Ok(files) => files,
        Err(SftpError::Io(err))
            if options.direction == SftpSyncDirection::RemoteToLocal
                && err.kind() == std::io::ErrorKind::NotFound =>
        {
            Vec::new()
        }
        Err(err) => return Err(err),
    };
    let allow_missing_remote_root = options.direction == SftpSyncDirection::LocalToRemote;
    let remote_files = scan_remote_tree(
        client,
        &normalized_remote,
        allow_missing_remote_root,
        cancel,
    )
    .await?;

    let mut entries = Vec::new();
    match options.direction {
        SftpSyncDirection::LocalToRemote => {
            let remote_by_rel: BTreeMap<&str, &RemoteFile> = remote_files
                .iter()
                .map(|f| (f.relative_path.as_str(), f))
                .collect();
            let local_rels: HashSet<&str> = local_files
                .iter()
                .map(|f| f.relative_path.as_str())
                .collect();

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
                        let action = classify_existing_file_pair(
                            client,
                            local_root,
                            local,
                            remote,
                            options.mtime_tolerance_secs,
                        )
                        .await?;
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
        }
        SftpSyncDirection::RemoteToLocal => {
            let local_by_rel: BTreeMap<&str, &LocalFile> = local_files
                .iter()
                .map(|f| (f.relative_path.as_str(), f))
                .collect();
            let remote_rels: HashSet<&str> = remote_files
                .iter()
                .map(|f| f.relative_path.as_str())
                .collect();

            for remote in &remote_files {
                if cancel.load(Ordering::Acquire) {
                    return Err(SftpError::Cancelled);
                }
                let local_dest = safe_join_local_relative(local_root, &remote.relative_path)?;
                match local_by_rel.get(remote.relative_path.as_str()) {
                    None => {
                        entries.push(SftpSyncEntry {
                            relative_path: remote.relative_path.clone(),
                            action: SftpSyncAction::Add,
                            local_path: Some(local_dest),
                            remote_path: remote.remote_path.clone(),
                            local_size: None,
                            remote_size: Some(remote.size),
                            local_mtime_epoch_secs: None,
                            remote_mtime_epoch_secs: remote.mtime_epoch_secs,
                        });
                    }
                    Some(local) => {
                        let action = classify_existing_file_pair(
                            client,
                            local_root,
                            local,
                            remote,
                            options.mtime_tolerance_secs,
                        )
                        .await?;
                        entries.push(SftpSyncEntry {
                            relative_path: remote.relative_path.clone(),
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

            for local in &local_files {
                if remote_rels.contains(local.relative_path.as_str()) {
                    continue;
                }
                entries.push(SftpSyncEntry {
                    relative_path: local.relative_path.clone(),
                    action: SftpSyncAction::DeleteExtraneous,
                    local_path: Some(local.local_path.clone()),
                    remote_path: join_remote_path(&normalized_remote, &local.relative_path),
                    local_size: Some(local.size),
                    remote_size: None,
                    local_mtime_epoch_secs: local.mtime_epoch_secs,
                    remote_mtime_epoch_secs: None,
                });
            }
        }
    }

    entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(SftpSyncPlan {
        direction: options.direction,
        local_root: local_root.to_path_buf(),
        remote_root: normalized_remote,
        entries,
    })
}

/// Executes (or dry-runs) a previously computed incremental sync plan.
///
/// - `dry_run = true`: performs ZERO mutations and reports the exact planned counts.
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
    match plan.direction {
        SftpSyncDirection::LocalToRemote => {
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
        }
        SftpSyncDirection::RemoteToLocal => {
            if local_root_is_symlink(&plan.local_root).await? {
                return Err(SftpError::InvalidPath(format!(
                    "拒绝同步到符号链接或目录联接：{}",
                    plan.local_root.display()
                )));
            }
            tokio::fs::create_dir_all(&plan.local_root).await?;
            let root_after = tokio::fs::symlink_metadata(&plan.local_root).await?;
            if is_symlink_or_junction(&root_after) || !root_after.is_dir() {
                return Err(SftpError::InvalidPath(format!(
                    "拒绝同步到符号链接或非常规目录：{}",
                    plan.local_root.display()
                )));
            }
            for entry in &plan.entries {
                if !matches!(
                    entry.action,
                    SftpSyncAction::Add | SftpSyncAction::Overwrite
                ) {
                    continue;
                }
                if local_path_has_symlink_component(&plan.local_root, &entry.relative_path).await? {
                    continue;
                }
                let dest = safe_join_local_relative(&plan.local_root, &entry.relative_path)?;
                if let Some(parent) = dest.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let root_owned = plan.local_root.clone();
                    let parent_owned = parent.to_path_buf();
                    tokio::task::spawn_blocking(move || {
                        app_kernel::fs_guard::create_dir_all_within(&root_owned, &parent_owned)
                            .map_err(|err| map_fs_guard_error(err, &parent_owned, true))
                    })
                    .await
                    .map_err(|err| SftpError::Io(std::io::Error::other(err.to_string())))??;
                }
            }
        }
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
                on_progress(SyncProgress {
                    bytes_transferred: completed_bytes.min(total_bytes),
                    total_bytes,
                    files_completed,
                    total_files,
                    deleted: report.deleted,
                    current_file: Some(entry.relative_path.clone()),
                });
                let progress = match plan.direction {
                    SftpSyncDirection::LocalToRemote => {
                        if local_path_has_symlink_component(&plan.local_root, &entry.relative_path)
                            .await?
                        {
                            report.unchanged = report.unchanged.saturating_add(1);
                            files_completed = files_completed.saturating_add(1);
                            on_progress(SyncProgress {
                                bytes_transferred: completed_bytes.min(total_bytes),
                                total_bytes,
                                files_completed,
                                total_files,
                                deleted: report.deleted,
                                current_file: Some(entry.relative_path.clone()),
                            });
                            continue;
                        }
                        let local_path =
                            safe_join_local_relative(&plan.local_root, &entry.relative_path)?;
                        client
                            .upload_file_resumable_within(
                                Some(&plan.local_root),
                                &local_path,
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
                            .await?
                    }
                    SftpSyncDirection::RemoteToLocal => {
                        if local_path_has_symlink_component(&plan.local_root, &entry.relative_path)
                            .await?
                        {
                            report.unchanged = report.unchanged.saturating_add(1);
                            files_completed = files_completed.saturating_add(1);
                            on_progress(SyncProgress {
                                bytes_transferred: completed_bytes.min(total_bytes),
                                total_bytes,
                                files_completed,
                                total_files,
                                deleted: report.deleted,
                                current_file: Some(entry.relative_path.clone()),
                            });
                            continue;
                        }
                        let local_dest =
                            safe_join_local_relative(&plan.local_root, &entry.relative_path)?;
                        client
                            .download_file_resumable_within(
                                Some(&plan.local_root),
                                &entry.remote_path,
                                &local_dest,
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
                            .await?
                    }
                };
                let expected_size = match plan.direction {
                    SftpSyncDirection::LocalToRemote => entry.local_size.unwrap_or(0),
                    SftpSyncDirection::RemoteToLocal => entry.remote_size.unwrap_or(0),
                };
                completed_bytes =
                    completed_bytes.saturating_add(progress.total_bytes.max(expected_size));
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
                match plan.direction {
                    SftpSyncDirection::LocalToRemote => {
                        client.remove_file(&entry.remote_path).await?;
                    }
                    SftpSyncDirection::RemoteToLocal => {
                        if local_path_has_symlink_component(&plan.local_root, &entry.relative_path)
                            .await?
                        {
                            report.unchanged = report.unchanged.saturating_add(1);
                            files_completed = files_completed.saturating_add(1);
                            on_progress(SyncProgress {
                                bytes_transferred: completed_bytes.min(total_bytes),
                                total_bytes,
                                files_completed,
                                total_files,
                                deleted: report.deleted,
                                current_file: Some(entry.relative_path.clone()),
                            });
                            continue;
                        }
                        let local_dest =
                            safe_join_local_relative(&plan.local_root, &entry.relative_path)?;
                        let root_check = plan.local_root.clone();
                        let dest_check = local_dest.clone();
                        tokio::task::spawn_blocking(move || {
                            app_kernel::fs_guard::remove_regular_file_within(
                                &root_check,
                                &dest_check,
                            )
                            .map_err(|err| map_fs_guard_error(err, &dest_check, true))
                        })
                        .await
                        .map_err(|err| SftpError::Io(std::io::Error::other(err.to_string())))??;
                    }
                }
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

#[cfg(test)]
mod path_safety_tests {
    use super::safe_join_local_relative;
    use std::path::Path;

    #[test]
    fn safe_join_local_relative_rejects_windows_reserved_names_and_illegal_chars() {
        let root = Path::new("/tmp/sync-root");
        for bad in [
            "CON",
            "CON .txt",
            "nul  .tar.gz",
            "sub/nul.txt",
            "PRN.log",
            "aux",
            "COM1",
            "lpt9.cfg",
            "trailing.",
            "trailing ",
            "bad<name>.txt",
            "bad|pipe",
            "bad?wild",
            "bad*star",
            "../escape",
            "a\\b",
        ] {
            assert!(
                safe_join_local_relative(root, bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
        assert!(safe_join_local_relative(root, "nested/ok-file_1.txt").is_ok());
    }
}
