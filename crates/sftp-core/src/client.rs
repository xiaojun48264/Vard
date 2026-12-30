//! Multiplexed `SftpClient` opening an SFTP subsystem **Channel** over an existing authenticated
//! `ssh_core::PooledTransportHandle` (zero repeat authentication).

use std::collections::{HashSet, VecDeque};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use app_kernel::{
    HostId, SessionId, SftpEntry, SftpEntryKind, join_remote_path, normalize_remote_path,
    sanitize_local_filename,
};
use russh::ChannelMsg;
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as RawSftpError;
use russh_sftp::client::fs::Metadata;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, StatusCode};
use ssh_core::PooledTransportHandle;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::error::SftpError;

/// Default streaming chunk size (64 KiB) for resumable uploads and downloads.
pub const DEFAULT_TRANSFER_CHUNK_SIZE: usize = 64 * 1024;

/// Strictly bounded per-chunk ceiling (`16 KiB`, Red Line #3) for direct Host-to-Host SFTP
/// streaming transfers.
pub const HOST_TO_HOST_CHUNK_SIZE: usize = 16 * 1024;

/// Strictly bounded in-flight chunk queue capacity (`64` chunks, Red Line #3) for direct
/// Host-to-Host SFTP streaming transfers (`<= 64 × 16 KiB = 1 MiB` per transfer).
pub const HOST_TO_HOST_BUFFER_CHUNKS: usize = 64;

/// Maximum in-memory bytes buffered in flight per Host-to-Host transfer (`64 × 16 KiB`).
pub const HOST_TO_HOST_MAX_BUFFERED_BYTES: usize =
    HOST_TO_HOST_CHUNK_SIZE * HOST_TO_HOST_BUFFER_CHUNKS;

/// Summary returned by [`SftpClient::transfer_to_remote_with_metrics`], including the observed
/// peak in-flight buffered memory for behavioral backpressure verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostToHostTransferMetrics {
    pub progress: TransferProgress,
    pub peak_buffered_bytes: usize,
}

/// Maximum number of symbolic links eagerly resolved via SFTP `readlink` + `stat` in a single
/// `list_dir` call so large system directories (e.g. `/usr/bin`) never stall the listing.
pub const MAX_LIST_DIR_SYMLINK_RESOLUTIONS: usize = 128;

/// Bounded concurrency ceiling for pipelined symlink `readlink` + `stat` resolution inside
/// `list_dir` so directories with many symlinks resolve in ~1 RTT instead of `2N` sequential RTTs.
const MAX_CONCURRENT_SYMLINK_RESOLUTIONS: usize = 32;

/// Configuration for a single resumable file upload or download.
#[derive(Clone, Debug)]
pub struct TransferOptions {
    pub chunk_size: usize,
    pub resume: bool,
}

impl Default for TransferOptions {
    fn default() -> Self {
        Self::fresh()
    }
}

impl TransferOptions {
    /// Options for a fresh upload or download that truncates/overwrites any existing destination.
    pub fn fresh() -> Self {
        Self {
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            resume: false,
        }
    }

    /// Options for an explicit resume of a previously interrupted partial transfer.
    pub fn resumable() -> Self {
        Self {
            chunk_size: DEFAULT_TRANSFER_CHUNK_SIZE,
            resume: true,
        }
    }
}

/// Real-time progress snapshot emitted while streaming chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferProgress {
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub resumed_from_offset: u64,
}

/// Real-time aggregated progress snapshot emitted during recursive directory uploads/downloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveTransferProgress {
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub files_completed: u64,
    pub total_files: u64,
    pub current_file: Option<String>,
}

/// Multiplexed SFTP subsystem client reusing an existing authenticated **Transport Session**.
#[derive(Clone)]
pub struct SftpClient {
    host_id: HostId,
    session_id: SessionId,
    transport: PooledTransportHandle,
    session: Arc<SftpSession>,
}

/// Maximum bytes buffered from stdout when probing the active Linux shell CWD via `/proc`.
const CWD_PROBE_MAX_STDOUT_BYTES: usize = 4096;

/// Hard timeout for the read-only Linux `/proc` CWD exec probe so slow/unresponsive hosts never
/// pile up exec channels.
const CWD_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Read-only POSIX `sh` one-liner that inspects `/proc/[0-9]*` for the current SSH user's most
/// recently active interactive PTY shell (`/dev/pts/*` owned by `id -u`, breaking ties by highest
/// PID so nested shells / `tmux` panes win) and prints `readlink "$p/cwd"`.
///
/// Produces zero PTY output, mutates nothing, and exits silently on non-Linux servers.
pub const LINUX_SHELL_CWD_PROBE_CMD: &str = concat!(
    "sh -c '",
    "u=$(id -u 2>/dev/null); b=\"\"; bm=0; bp=0; ",
    "for p in /proc/[0-9]*; do ",
    "[ -r \"$p/comm\" ] || continue; ",
    "c=$(cat \"$p/comm\" 2>/dev/null); ",
    "case \"$c\" in ",
    "bash|-bash|zsh|-zsh|sh|-sh|dash|-dash|ash|-ash|fish|-fish|ksh|-ksh|tcsh|-tcsh|csh|-csh|mksh|nu|elvish) ;; ",
    "*) continue ;; ",
    "esac; ",
    "t=$(readlink \"$p/fd/0\" 2>/dev/null) || continue; ",
    "case \"$t\" in /dev/pts/*) ;; *) continue ;; esac; ",
    "o=$(stat -c %u \"$t\" 2>/dev/null) || continue; ",
    "[ \"$o\" = \"$u\" ] || continue; ",
    "m=$(stat -c %Y \"$t\" 2>/dev/null) || m=0; ",
    "pid=${p#/proc/}; ",
    "d=$(readlink \"$p/cwd\" 2>/dev/null) || continue; ",
    "[ -n \"$d\" ] || continue; ",
    "if [ \"$m\" -gt \"$bm\" ] || { [ \"$m\" -eq \"$bm\" ] && [ \"$pid\" -gt \"$bp\" ]; }; then ",
    "bm=$m; bp=$pid; b=$d; ",
    "fi; ",
    "done; ",
    "[ -n \"$b\" ] && printf \"%s\\n\" \"$b\"",
    "'"
);

/// Validates and normalizes stdout returned by [`LINUX_SHELL_CWD_PROBE_CMD`].
pub fn parse_probed_cwd_output(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let line = text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .find(|l| !l.is_empty())?;
    if !line.starts_with('/') || line.len() > CWD_PROBE_MAX_STDOUT_BYTES {
        return None;
    }
    if line.chars().any(char::is_control) {
        return None;
    }
    Some(normalize_remote_path(line))
}

/// Runs a read-only, bounded, 2-second-timeout Linux `/proc` shell CWD probe over an already
/// authenticated pooled SSH **Transport Session** (zero repeat auth, zero PTY writes).
///
/// Returns `None` silently on non-Linux hosts, exec rejection, timeout, or invalid output.
pub async fn probe_linux_shell_cwd_on_transport(
    transport: &PooledTransportHandle,
) -> Option<String> {
    if transport.is_closed() {
        return None;
    }
    let fut = async {
        let mut channel = transport
            .open_exec_channel(LINUX_SHELL_CWD_PROBE_CMD)
            .await
            .ok()?;
        let mut stdout = Vec::with_capacity(256);
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    let remaining = CWD_PROBE_MAX_STDOUT_BYTES.saturating_sub(stdout.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = data.len().min(remaining);
                    stdout.extend_from_slice(&data[..take]);
                    if stdout.contains(&b'\n') {
                        break;
                    }
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                ChannelMsg::Failure => return None,
                _ => {}
            }
        }
        let _ = channel.close().await;
        parse_probed_cwd_output(&stdout)
    };
    tokio::time::timeout(CWD_PROBE_TIMEOUT, fut)
        .await
        .ok()
        .flatten()
}

impl SftpClient {
    /// Opens an SFTP subsystem **Channel** on `transport` without re-authenticating.
    pub async fn open_from_transport(transport: &PooledTransportHandle) -> Result<Self, SftpError> {
        let channel = transport.open_session_channel().await?;
        channel.request_subsystem(true, "sftp").await?;
        let session = SftpSession::new(channel.into_stream()).await?;

        Ok(Self {
            host_id: transport.key().host_id,
            session_id: transport.session_id(),
            transport: transport.clone(),
            session: Arc::new(session),
        })
    }

    pub fn host_id(&self) -> HostId {
        self.host_id
    }

    pub fn transport_session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn is_transport_closed(&self) -> bool {
        self.transport.is_closed()
    }

    pub fn raw_session(&self) -> &Arc<SftpSession> {
        &self.session
    }

    pub(crate) fn transport(&self) -> &PooledTransportHandle {
        &self.transport
    }

    /// Streams a remote file through SHA-256 without buffering the whole file in memory.
    pub(crate) async fn remote_file_sha256(&self, path: &str) -> Result<String, SftpError> {
        use sha2::{Digest, Sha256};

        let normalized = normalize_remote_path(path);
        let mut remote_file = self.session.open(normalized.as_str()).await?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; DEFAULT_TRANSFER_CHUNK_SIZE];
        loop {
            let n = remote_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        remote_file.close().await?;
        Ok(hex::encode(hasher.finalize()))
    }

    /// Reads at most `max_bytes` from `remote_path` as UTF-8 text for quick read-only preview.
    ///
    /// Strictly enforces the byte cap before and during streaming (`PreviewTooLarge`), and rejects
    /// NUL-containing or invalid UTF-8 binary content (`NotText`).
    pub async fn read_file_preview(
        &self,
        remote_path: &str,
        max_bytes: usize,
    ) -> Result<app_kernel::SftpFilePreview, SftpError> {
        let normalized = normalize_remote_path(remote_path);
        let meta = self.session.metadata(normalized.as_str()).await?;
        let declared_size = meta.size.unwrap_or(0);
        if declared_size > max_bytes as u64 {
            return Err(SftpError::PreviewTooLarge {
                size: declared_size,
                max_bytes,
            });
        }

        let mut remote_file = self.session.open(normalized.as_str()).await?;
        let mut out: Vec<u8> = Vec::with_capacity(declared_size.min(max_bytes as u64) as usize);
        let mut buf = vec![0u8; DEFAULT_TRANSFER_CHUNK_SIZE.min(max_bytes.max(1))];
        loop {
            let n = remote_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                let _ = remote_file.close().await;
                return Err(SftpError::PreviewTooLarge {
                    size: out.len().saturating_add(n) as u64,
                    max_bytes,
                });
            }
            out.extend_from_slice(&buf[..n]);
        }
        remote_file.close().await?;

        if out.contains(&0) {
            return Err(SftpError::NotText);
        }
        let content = String::from_utf8(out).map_err(|_| SftpError::NotText)?;
        let byte_len = content.len() as u64;
        Ok(app_kernel::SftpFilePreview {
            remote_path: normalized,
            content,
            byte_len,
        })
    }

    pub async fn canonicalize(&self, path: &str) -> Result<String, SftpError> {
        let canonical = self.session.canonicalize(path).await?;
        Ok(normalize_remote_path(&canonical))
    }

    /// Lists immediate directory entries via SFTP `opendir`/`readdir` without waiting on per-symlink
    /// `readlink`/`stat` probes. Callers that want progressive UI updates can render these entries
    /// immediately and follow up with [`Self::resolve_symlinks_concurrent`].
    pub async fn list_dir_raw(&self, path: &str) -> Result<Vec<SftpEntry>, SftpError> {
        let normalized_dir = normalize_remote_path(path);
        let read_dir = self.session.read_dir(normalized_dir.as_str()).await?;
        let mut entries = Vec::new();
        for dir_entry in read_dir {
            let name = dir_entry.file_name();
            if is_unsafe_remote_entry_name(&name) {
                continue;
            }
            let meta = dir_entry.metadata();
            let full_path = join_remote_path(&normalized_dir, &name);
            entries.push(entry_from_metadata(name, full_path, &meta));
        }
        Ok(entries)
    }

    /// Concurrently resolves symlink targets (`readlink`) and target directory status (`stat`) for
    /// up to [`MAX_LIST_DIR_SYMLINK_RESOLUTIONS`] symlinks with bounded concurrency. Returns `true`
    /// if at least one symlink entry was enriched.
    pub async fn resolve_symlinks_concurrent(&self, entries: &mut [SftpEntry]) -> bool {
        let symlink_indices: Vec<(usize, String)> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind == SftpEntryKind::Symlink)
            .take(MAX_LIST_DIR_SYMLINK_RESOLUTIONS)
            .map(|(idx, e)| (idx, e.path.clone()))
            .collect();
        if symlink_indices.is_empty() {
            return false;
        }

        let mut join_set = tokio::task::JoinSet::new();
        let mut pending = symlink_indices.into_iter();
        let mut any_updated = false;

        let spawn_one = |set: &mut tokio::task::JoinSet<_>,
                         idx: usize,
                         path: String,
                         session: Arc<SftpSession>| {
            set.spawn(async move {
                let meta_session = Arc::clone(&session);
                let meta_path = path.clone();
                let meta_handle = tokio::spawn(async move {
                    meta_session
                        .metadata(meta_path.as_str())
                        .await
                        .ok()
                        .map(|meta| meta.file_type().is_dir())
                });
                match session.read_link(path.as_str()).await {
                    Ok(target) if !target.is_empty() => {
                        let is_dir = meta_handle.await.ok().flatten();
                        (idx, Ok(Some((target, is_dir))))
                    }
                    Err(RawSftpError::Status(status))
                        if status.status_code == StatusCode::OpUnsupported =>
                    {
                        meta_handle.abort();
                        (idx, Err(()))
                    }
                    _ => {
                        meta_handle.abort();
                        (idx, Ok(None))
                    }
                }
            });
        };

        for _ in 0..MAX_CONCURRENT_SYMLINK_RESOLUTIONS {
            let Some((idx, path)) = pending.next() else {
                break;
            };
            spawn_one(&mut join_set, idx, path, Arc::clone(&self.session));
        }

        while let Some(res) = join_set.join_next().await {
            if let Ok((idx, outcome)) = res {
                match outcome {
                    Ok(Some((target, is_dir))) => {
                        entries[idx].symlink_target = Some(target);
                        entries[idx].symlink_target_is_dir = is_dir;
                        any_updated = true;
                    }
                    Err(()) => {
                        join_set.abort_all();
                        break;
                    }
                    Ok(None) => {}
                }
            }
            if let Some((idx, path)) = pending.next() {
                spawn_one(&mut join_set, idx, path, Arc::clone(&self.session));
            }
        }

        any_updated
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<SftpEntry>, SftpError> {
        let mut entries = self.list_dir_raw(path).await?;
        let _ = self.resolve_symlinks_concurrent(&mut entries).await;
        Ok(entries)
    }

    /// Reads the raw target path of a remote symbolic link via SFTP `readlink`.
    pub async fn read_link(&self, path: &str) -> Result<String, SftpError> {
        let normalized = normalize_remote_path(path);
        let target = self.session.read_link(normalized.as_str()).await?;
        Ok(target)
    }

    /// Updates POSIX permission bits (`mode & 0o7777`) on `path` via SFTP `setstat`.
    ///
    /// Sends a clean `FileAttributes::empty()` containing ONLY `permissions` (never file-type
    /// bits or unrelated attributes) so remote servers preserve ownership and timestamps.
    pub async fn chmod(&self, path: &str, mode: u32) -> Result<(), SftpError> {
        let normalized = normalize_remote_path(path);
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(mode & 0o7777);
        self.session
            .set_metadata(normalized.as_str(), attrs)
            .await?;
        Ok(())
    }

    /// Alias for [`Self::chmod`] setting POSIX permission bits (`mode & 0o7777`) via `setstat`.
    pub async fn set_permissions(&self, path: &str, mode: u32) -> Result<(), SftpError> {
        self.chmod(path, mode).await
    }

    /// Recursively applies POSIX permission bits (`mode & 0o7777`) across a remote directory tree.
    ///
    /// Symlink safety: inspects `lstat` (`symlink_metadata`) on the root and every child entry so
    /// symbolic links are NEVER followed or modified. Refuses to run on `/` or `.`.
    pub async fn chmod_recursive(&self, path: &str, mode: u32) -> Result<u64, SftpError> {
        let normalized = normalize_remote_path(path);
        if normalized == "/" || normalized == "." || normalized.is_empty() {
            return Err(SftpError::InvalidPath(format!(
                "拒绝递归修改根目录或相对路径的权限：{normalized}"
            )));
        }

        let masked_mode = mode & 0o7777;
        let root_meta = self.symlink_metadata(&normalized).await?;
        match root_meta.kind {
            SftpEntryKind::Symlink => return Ok(0),
            SftpEntryKind::Directory => {}
            _ => {
                self.chmod(&normalized, masked_mode).await?;
                return Ok(1);
            }
        }

        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::from([normalized]);
        let mut updated: u64 = 0;

        while let Some(dir_path) = queue.pop_front() {
            if !visited.insert(dir_path.clone()) {
                continue;
            }
            self.chmod(&dir_path, masked_mode).await?;
            updated = updated.saturating_add(1);

            let entries = self.list_dir_raw(&dir_path).await?;
            for entry in entries {
                match entry.kind {
                    SftpEntryKind::Symlink => continue,
                    SftpEntryKind::File => {
                        self.chmod(&entry.path, masked_mode).await?;
                        updated = updated.saturating_add(1);
                    }
                    SftpEntryKind::Directory | SftpEntryKind::Other => {
                        let lstat = self.symlink_metadata(&entry.path).await?;
                        match lstat.kind {
                            SftpEntryKind::Symlink => continue,
                            SftpEntryKind::Directory => queue.push_back(entry.path),
                            SftpEntryKind::File => {
                                self.chmod(&entry.path, masked_mode).await?;
                                updated = updated.saturating_add(1);
                            }
                            SftpEntryKind::Other => {}
                        }
                    }
                }
            }
        }

        Ok(updated)
    }

    pub async fn stat(&self, path: &str) -> Result<SftpEntry, SftpError> {
        let normalized = normalize_remote_path(path);
        let meta = self.session.metadata(normalized.as_str()).await?;
        let name = normalized
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("/")
            .to_owned();
        Ok(entry_from_metadata(name, normalized, &meta))
    }

    /// Queries remote metadata via SFTP `lstat` without following symbolic links.
    pub async fn symlink_metadata(&self, path: &str) -> Result<SftpEntry, SftpError> {
        let normalized = normalize_remote_path(path);
        let meta = self.session.symlink_metadata(normalized.as_str()).await?;
        let name = normalized
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("/")
            .to_owned();
        Ok(entry_from_metadata(name, normalized, &meta))
    }

    pub async fn create_dir(&self, path: &str) -> Result<(), SftpError> {
        let normalized = normalize_remote_path(path);
        self.session.create_dir(normalized.as_str()).await?;
        Ok(())
    }

    /// Creates `path` remotely if it does not already exist as a real directory.
    ///
    /// Idempotent when `path` already exists as a directory (OpenSSH returns `SSH_FX_FAILURE` on
    /// `mkdir` for existing directories), while still failing if a non-directory or symlink
    /// occupies `path`.
    pub async fn ensure_dir(&self, path: &str) -> Result<(), SftpError> {
        let normalized = normalize_remote_path(path);
        if normalized == "/" || normalized == "." {
            return Ok(());
        }
        match self.session.create_dir(normalized.as_str()).await {
            Ok(()) => Ok(()),
            Err(err) => match self.session.symlink_metadata(normalized.as_str()).await {
                Ok(meta) if meta.file_type().is_dir() => Ok(()),
                _ => Err(SftpError::Protocol(err)),
            },
        }
    }

    pub async fn rename(&self, old_path: &str, new_path: &str) -> Result<(), SftpError> {
        let old_norm = normalize_remote_path(old_path);
        let new_norm = normalize_remote_path(new_path);
        self.session
            .rename(old_norm.as_str(), new_norm.as_str())
            .await?;
        Ok(())
    }

    pub async fn remove_file(&self, path: &str) -> Result<(), SftpError> {
        let normalized = normalize_remote_path(path);
        self.session.remove_file(normalized.as_str()).await?;
        Ok(())
    }

    pub async fn remove_dir(&self, path: &str) -> Result<(), SftpError> {
        let normalized = normalize_remote_path(path);
        self.session.remove_dir(normalized.as_str()).await?;
        Ok(())
    }

    pub async fn remove(&self, path: &str, is_dir: bool) -> Result<(), SftpError> {
        if is_dir {
            self.remove_dir(path).await
        } else {
            self.remove_file(path).await
        }
    }

    /// Depth-first recursive removal of a non-empty remote directory.
    ///
    /// Symlink safety: inspects `lstat` (`symlink_metadata`) on the target and every nested
    /// directory candidate so symbolic links are unlinked directly via `remove_file` and NEVER
    /// recursed into. Refuses to delete `/` or `.`.
    pub async fn remove_dir_recursive(&self, path: &str) -> Result<u64, SftpError> {
        let normalized = normalize_remote_path(path);
        if normalized == "/" || normalized == "." || normalized.is_empty() {
            return Err(SftpError::InvalidPath(format!(
                "拒绝递归删除根目录或相对路径：{normalized}"
            )));
        }

        let root_meta = self.symlink_metadata(&normalized).await?;
        if root_meta.kind != SftpEntryKind::Directory {
            self.remove_file(&normalized).await?;
            return Ok(1);
        }

        let mut stack: Vec<(String, bool)> = vec![(normalized, false)];
        let mut removed_count: u64 = 0;

        while let Some((dir_path, visited)) = stack.pop() {
            if visited {
                self.remove_dir(&dir_path).await?;
                removed_count = removed_count.saturating_add(1);
                continue;
            }

            stack.push((dir_path.clone(), true));
            let entries = self.list_dir_raw(&dir_path).await?;
            for entry in entries {
                match entry.kind {
                    SftpEntryKind::Symlink | SftpEntryKind::File => {
                        self.remove_file(&entry.path).await?;
                        removed_count = removed_count.saturating_add(1);
                    }
                    SftpEntryKind::Directory | SftpEntryKind::Other => {
                        // Defense-in-depth: confirm via `lstat` that the entry is a real
                        // directory and not a symlink dereferenced by a non-standard server.
                        let lstat = self.symlink_metadata(&entry.path).await?;
                        if lstat.kind == SftpEntryKind::Directory {
                            stack.push((entry.path, false));
                        } else {
                            self.remove_file(&entry.path).await?;
                            removed_count = removed_count.saturating_add(1);
                        }
                    }
                }
            }
        }

        Ok(removed_count)
    }

    /// Reads the entire contents of `remote_path` into memory over the multiplexed SFTP channel.
    pub async fn read_file_bytes(&self, remote_path: &str) -> Result<Vec<u8>, SftpError> {
        let normalized = normalize_remote_path(remote_path);
        let mut remote_file = self.session.open(normalized.as_str()).await?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; DEFAULT_TRANSFER_CHUNK_SIZE];
        loop {
            let n = remote_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        remote_file.close().await?;
        Ok(out)
    }

    /// Overwrites `remote_path` with `data` atomically (truncate + streamed write + flush + close).
    pub async fn write_file_bytes(&self, remote_path: &str, data: &[u8]) -> Result<(), SftpError> {
        let normalized = normalize_remote_path(remote_path);
        let flags = OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE;
        let mut remote_file = self
            .session
            .open_with_flags(normalized.as_str(), flags)
            .await?;
        for chunk in data.chunks(DEFAULT_TRANSFER_CHUNK_SIZE) {
            remote_file.write_all(chunk).await?;
            remote_file.flush().await?;
        }
        remote_file.flush().await?;
        remote_file.close().await?;
        Ok(())
    }

    /// Streams a local file to `remote_path`, resuming cleanly from any existing remote partial
    /// offset (`0 < remote_size < local_size`) when `options.resume` is enabled.
    ///
    /// If the existing remote file is larger than `local_path` (stale/divergent file), it safely
    /// truncates and restarts from offset `0`.
    pub async fn upload_file_resumable<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        options: TransferOptions,
        cancel: &AtomicBool,
        on_progress: F,
    ) -> Result<TransferProgress, SftpError>
    where
        F: FnMut(TransferProgress),
    {
        self.upload_file_resumable_within(
            None,
            local_path,
            remote_path,
            options,
            cancel,
            on_progress,
        )
        .await
    }

    pub(crate) async fn upload_file_resumable_within<F>(
        &self,
        local_root: Option<&Path>,
        local_path: &Path,
        remote_path: &str,
        options: TransferOptions,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<TransferProgress, SftpError>
    where
        F: FnMut(TransferProgress),
    {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }

        let normalized_remote = normalize_remote_path(remote_path);
        let (mut local_file, local_meta) =
            crate::sync::open_local_regular_file_no_follow_within(local_root, local_path).await?;
        let total_bytes = local_meta.len();
        let chunk_size = options.chunk_size.max(4096);

        let existing_remote_size = if options.resume {
            match self.session.metadata(normalized_remote.as_str()).await {
                Ok(meta) => meta.size.unwrap_or(0),
                Err(RawSftpError::Status(status))
                    if status.status_code == StatusCode::NoSuchFile =>
                {
                    0
                }
                Err(err) => return Err(SftpError::Protocol(err)),
            }
        } else {
            0
        };

        if options.resume && existing_remote_size == total_bytes && total_bytes > 0 {
            let done = TransferProgress {
                bytes_transferred: total_bytes,
                total_bytes,
                resumed_from_offset: total_bytes,
            };
            on_progress(done);
            return Ok(done);
        }

        let (start_offset, open_flags) =
            if options.resume && existing_remote_size > 0 && existing_remote_size < total_bytes {
                (existing_remote_size, OpenFlags::CREATE | OpenFlags::WRITE)
            } else {
                (
                    0,
                    OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                )
            };

        if start_offset > 0 {
            local_file.seek(SeekFrom::Start(start_offset)).await?;
        }

        let mut remote_file = self
            .session
            .open_with_flags(normalized_remote.as_str(), open_flags)
            .await?;
        if start_offset > 0 {
            remote_file.seek(SeekFrom::Start(start_offset)).await?;
        }

        let mut transferred = start_offset;
        on_progress(TransferProgress {
            bytes_transferred: transferred,
            total_bytes,
            resumed_from_offset: start_offset,
        });

        let mut buf = vec![0u8; chunk_size];
        loop {
            if cancel.load(Ordering::Acquire) {
                let _ = remote_file.flush().await;
                let _ = remote_file.close().await;
                return Err(SftpError::Cancelled);
            }
            let n = local_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            remote_file.write_all(&buf[..n]).await?;
            // Drain write acknowledgements for this chunk so progress reflects server-acked bytes
            // and mid-transfer failures never leave out-of-order pipelined writes (sparse holes).
            remote_file.flush().await?;
            transferred = transferred.saturating_add(n as u64);
            on_progress(TransferProgress {
                bytes_transferred: transferred,
                total_bytes,
                resumed_from_offset: start_offset,
            });
        }

        remote_file.flush().await?;
        remote_file.close().await?;

        Ok(TransferProgress {
            bytes_transferred: transferred,
            total_bytes,
            resumed_from_offset: start_offset,
        })
    }

    /// Streams `remote_path` to `local_path`, resuming cleanly from any existing local partial
    /// offset (`0 < local_size < remote_size`) when `options.resume` is enabled.
    ///
    /// If the existing local file is larger than `remote_path`, it safely truncates and restarts
    /// from offset `0`.
    pub async fn download_file_resumable<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        options: TransferOptions,
        cancel: &AtomicBool,
        on_progress: F,
    ) -> Result<TransferProgress, SftpError>
    where
        F: FnMut(TransferProgress),
    {
        self.download_file_resumable_within(
            None,
            remote_path,
            local_path,
            options,
            cancel,
            on_progress,
        )
        .await
    }

    pub(crate) async fn download_file_resumable_within<F>(
        &self,
        local_root: Option<&Path>,
        remote_path: &str,
        local_path: &Path,
        options: TransferOptions,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<TransferProgress, SftpError>
    where
        F: FnMut(TransferProgress),
    {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }

        let normalized_remote = normalize_remote_path(remote_path);
        let remote_meta = self.session.metadata(normalized_remote.as_str()).await?;
        let total_bytes = remote_meta.size.unwrap_or(0);
        let chunk_size = options.chunk_size.max(4096);

        if let Some(root_dir) = local_root {
            if let Some(parent) = local_path.parent()
                && !parent.as_os_str().is_empty()
            {
                let root_owned = root_dir.to_path_buf();
                let parent_owned = parent.to_path_buf();
                tokio::task::spawn_blocking(move || {
                    app_kernel::fs_guard::create_dir_all_within(&root_owned, &parent_owned).map_err(
                        |err| match err {
                            app_kernel::fs_guard::FsGuardError::SymlinkOrSpecial => {
                                SftpError::InvalidPath(format!(
                                    "拒绝在符号链接目录中写入：{}",
                                    parent_owned.display()
                                ))
                            }
                            app_kernel::fs_guard::FsGuardError::EscapesRoot => {
                                SftpError::InvalidPath(format!(
                                    "目标目录越出允许根目录：{}",
                                    parent_owned.display()
                                ))
                            }
                            app_kernel::fs_guard::FsGuardError::Io(io_err) => SftpError::Io(io_err),
                        },
                    )
                })
                .await
                .map_err(|err| SftpError::Io(std::io::Error::other(err.to_string())))??;
            }
        } else if let Some(parent) = local_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let existing_local_size = if options.resume {
            match tokio::fs::symlink_metadata(local_path).await {
                Ok(meta) => {
                    if crate::sync::is_symlink_or_junction(&meta) || !meta.is_file() {
                        return Err(SftpError::InvalidPath(format!(
                            "拒绝写入符号链接或非常规文件：{}",
                            local_path.display()
                        )));
                    }
                    meta.len()
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
                Err(err) => return Err(SftpError::Io(err)),
            }
        } else {
            0
        };

        if options.resume && existing_local_size == total_bytes && total_bytes > 0 {
            let (_verified_file, verified_meta) =
                crate::sync::open_local_regular_file_no_follow_within(local_root, local_path)
                    .await?;
            if verified_meta.len() == total_bytes {
                let done = TransferProgress {
                    bytes_transferred: total_bytes,
                    total_bytes,
                    resumed_from_offset: total_bytes,
                };
                on_progress(done);
                return Ok(done);
            }
        }

        let (start_offset, mut local_file) =
            if options.resume && existing_local_size > 0 && existing_local_size < total_bytes {
                let mut f =
                    crate::sync::open_local_file_write_no_follow(local_root, local_path, false)
                        .await?;
                f.seek(SeekFrom::Start(existing_local_size)).await?;
                (existing_local_size, f)
            } else {
                let f = crate::sync::open_local_file_write_no_follow(local_root, local_path, true)
                    .await?;
                (0, f)
            };

        let mut remote_file = self.session.open(normalized_remote.as_str()).await?;
        if start_offset > 0 {
            remote_file.seek(SeekFrom::Start(start_offset)).await?;
        }

        let mut transferred = start_offset;
        on_progress(TransferProgress {
            bytes_transferred: transferred,
            total_bytes,
            resumed_from_offset: start_offset,
        });

        let mut buf = vec![0u8; chunk_size];
        loop {
            if cancel.load(Ordering::Acquire) {
                let _ = local_file.flush().await;
                let _ = remote_file.close().await;
                return Err(SftpError::Cancelled);
            }
            let n = remote_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            local_file.write_all(&buf[..n]).await?;
            transferred = transferred.saturating_add(n as u64);
            on_progress(TransferProgress {
                bytes_transferred: transferred,
                total_bytes,
                resumed_from_offset: start_offset,
            });
        }

        local_file.flush().await?;
        remote_file.close().await?;

        Ok(TransferProgress {
            bytes_transferred: transferred,
            total_bytes,
            resumed_from_offset: start_offset,
        })
    }

    /// Streams `source_path` on `self` directly to `dest_path` on `dest` without touching local
    /// disk, enforcing strictly bounded in-memory chunk buffers (`<= 64 × 16 KiB`, Red Line #3).
    pub async fn transfer_to_remote<F>(
        &self,
        source_path: &str,
        dest: &SftpClient,
        dest_path: &str,
        options: TransferOptions,
        cancel: &AtomicBool,
        on_progress: F,
    ) -> Result<TransferProgress, SftpError>
    where
        F: FnMut(TransferProgress),
    {
        let report = self
            .transfer_to_remote_with_metrics(
                source_path,
                dest,
                dest_path,
                options,
                cancel,
                on_progress,
            )
            .await?;
        Ok(report.progress)
    }

    /// Same as [`Self::transfer_to_remote`], returning [`HostToHostTransferMetrics`] with the
    /// observed peak in-flight buffer occupancy (guaranteed `<= 64 × 16 KiB`).
    pub async fn transfer_to_remote_with_metrics<F>(
        &self,
        source_path: &str,
        dest: &SftpClient,
        dest_path: &str,
        options: TransferOptions,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<HostToHostTransferMetrics, SftpError>
    where
        F: FnMut(TransferProgress),
    {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }

        let normalized_source = normalize_remote_path(source_path);
        let normalized_dest = normalize_remote_path(dest_path);
        let source_meta = self.session.metadata(normalized_source.as_str()).await?;
        let total_bytes = source_meta.size.unwrap_or(0);
        // Clamp strictly to `<= 16 KiB` so `64` queued chunks never exceed `64 × 16 KiB`.
        let chunk_size = options.chunk_size.clamp(1024, HOST_TO_HOST_CHUNK_SIZE);

        let existing_dest_size = if options.resume {
            match dest.session.metadata(normalized_dest.as_str()).await {
                Ok(meta) => meta.size.unwrap_or(0),
                Err(RawSftpError::Status(status))
                    if status.status_code == StatusCode::NoSuchFile =>
                {
                    0
                }
                Err(err) => return Err(SftpError::Protocol(err)),
            }
        } else {
            0
        };

        if options.resume && existing_dest_size == total_bytes && total_bytes > 0 {
            let progress = TransferProgress {
                bytes_transferred: total_bytes,
                total_bytes,
                resumed_from_offset: total_bytes,
            };
            on_progress(progress);
            return Ok(HostToHostTransferMetrics {
                progress,
                peak_buffered_bytes: 0,
            });
        }

        let (start_offset, dest_flags) =
            if options.resume && existing_dest_size > 0 && existing_dest_size < total_bytes {
                (existing_dest_size, OpenFlags::CREATE | OpenFlags::WRITE)
            } else {
                (
                    0,
                    OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                )
            };

        let mut source_file = self.session.open(normalized_source.as_str()).await?;
        if start_offset > 0 {
            source_file.seek(SeekFrom::Start(start_offset)).await?;
        }

        let mut dest_file = dest
            .session
            .open_with_flags(normalized_dest.as_str(), dest_flags)
            .await?;
        if start_offset > 0 {
            dest_file.seek(SeekFrom::Start(start_offset)).await?;
        }

        let mut transferred = start_offset;
        on_progress(TransferProgress {
            bytes_transferred: transferred,
            total_bytes,
            resumed_from_offset: start_offset,
        });

        let (tx, mut rx) =
            tokio::sync::mpsc::channel::<Result<Vec<u8>, SftpError>>(HOST_TO_HOST_BUFFER_CHUNKS);
        let in_flight_bytes = Arc::new(AtomicUsize::new(0));
        let peak_buffered_bytes = Arc::new(AtomicUsize::new(0));
        let reader_stop = Arc::new(AtomicBool::new(false));

        let reader_in_flight = Arc::clone(&in_flight_bytes);
        let reader_peak = Arc::clone(&peak_buffered_bytes);
        let reader_stop_flag = Arc::clone(&reader_stop);

        let reader_fut = async move {
            loop {
                if cancel.load(Ordering::Acquire) || reader_stop_flag.load(Ordering::Acquire) {
                    let _ = source_file.close().await;
                    return;
                }
                // Reserve a channel slot BEFORE reading the next <=16 KiB chunk so total
                // live chunks (queued + in-progress read) never exceed `HOST_TO_HOST_BUFFER_CHUNKS` (64).
                let Ok(permit) = tx.reserve().await else {
                    let _ = source_file.close().await;
                    return;
                };
                if cancel.load(Ordering::Acquire) || reader_stop_flag.load(Ordering::Acquire) {
                    drop(permit);
                    let _ = source_file.close().await;
                    return;
                }
                let mut buf = vec![0u8; chunk_size];
                match source_file.read(&mut buf).await {
                    Ok(0) => {
                        drop(permit);
                        let _ = source_file.close().await;
                        return;
                    }
                    Ok(n) => {
                        buf.truncate(n);
                        let now_buffered = reader_in_flight
                            .fetch_add(n, Ordering::SeqCst)
                            .saturating_add(n);
                        reader_peak.fetch_max(now_buffered, Ordering::SeqCst);
                        permit.send(Ok(buf));
                    }
                    Err(err) => {
                        permit.send(Err(SftpError::Io(err)));
                        let _ = source_file.close().await;
                        return;
                    }
                }
            }
        };

        let writer_in_flight = Arc::clone(&in_flight_bytes);
        let writer_stop_flag = Arc::clone(&reader_stop);
        let writer_fut = async move {
            while let Some(chunk_result) = rx.recv().await {
                let chunk = match chunk_result {
                    Ok(c) => c,
                    Err(err) => {
                        writer_stop_flag.store(true, Ordering::Release);
                        let _ = dest_file.flush().await;
                        let _ = dest_file.close().await;
                        return Err(err);
                    }
                };
                let n = chunk.len();
                writer_in_flight.fetch_sub(n, Ordering::SeqCst);

                if cancel.load(Ordering::Acquire) {
                    writer_stop_flag.store(true, Ordering::Release);
                    let _ = dest_file.flush().await;
                    let _ = dest_file.close().await;
                    return Err(SftpError::Cancelled);
                }

                if let Err(err) = dest_file.write_all(&chunk).await {
                    writer_stop_flag.store(true, Ordering::Release);
                    let _ = dest_file.close().await;
                    return Err(SftpError::Io(err));
                }
                if let Err(err) = dest_file.flush().await {
                    writer_stop_flag.store(true, Ordering::Release);
                    let _ = dest_file.close().await;
                    return Err(SftpError::Io(err));
                }
                transferred = transferred.saturating_add(n as u64);
                on_progress(TransferProgress {
                    bytes_transferred: transferred,
                    total_bytes,
                    resumed_from_offset: start_offset,
                });
            }

            if cancel.load(Ordering::Acquire) {
                let _ = dest_file.flush().await;
                let _ = dest_file.close().await;
                return Err(SftpError::Cancelled);
            }

            dest_file.flush().await?;
            dest_file.close().await?;

            Ok(TransferProgress {
                bytes_transferred: transferred,
                total_bytes,
                resumed_from_offset: start_offset,
            })
        };

        let ((), write_result) = tokio::join!(reader_fut, writer_fut);
        let progress = write_result?;
        let peak = peak_buffered_bytes.load(Ordering::SeqCst);
        Ok(HostToHostTransferMetrics {
            progress,
            peak_buffered_bytes: peak,
        })
    }

    /// Recursively uploads a local directory tree to `remote_dir` asynchronously.
    ///
    /// - Inspects all local entries via `tokio::fs::symlink_metadata` and skips symbolic links
    ///   (preventing symlink loops and escaping the source tree).
    /// - Creates missing remote directories idempotently (including empty subdirectories).
    /// - Streams each nested file through `upload_file_resumable`, emitting aggregated
    ///   `files_completed / total_files`, `bytes_transferred / total_bytes`, and `current_file`.
    /// - Aborts cleanly across remaining queued child files when `cancel` is set.
    pub async fn upload_dir_recursive<F>(
        &self,
        local_dir: &Path,
        remote_dir: &str,
        options: TransferOptions,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<RecursiveTransferProgress, SftpError>
    where
        F: FnMut(RecursiveTransferProgress),
    {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }

        let root_meta = tokio::fs::symlink_metadata(local_dir).await?;
        if crate::sync::is_symlink_or_junction(&root_meta) {
            return Err(SftpError::InvalidPath(format!(
                "拒绝递归上传符号链接或目录联接：{}",
                local_dir.display()
            )));
        }
        if !root_meta.is_dir() {
            return Err(SftpError::InvalidPath(format!(
                "本地路径不是目录：{}",
                local_dir.display()
            )));
        }

        let normalized_remote = normalize_remote_path(remote_dir);
        let mut dirs_to_create: Vec<String> = vec![normalized_remote.clone()];
        let mut files_to_upload: Vec<(PathBuf, String, String, u64)> = Vec::new();
        let mut total_bytes: u64 = 0;

        let mut queue: VecDeque<(PathBuf, String, String)> =
            VecDeque::from([(local_dir.to_path_buf(), normalized_remote, String::new())]);

        while let Some((cur_local, cur_remote, cur_rel)) = queue.pop_front() {
            if cancel.load(Ordering::Acquire) {
                return Err(SftpError::Cancelled);
            }
            let mut rd = tokio::fs::read_dir(&cur_local).await?;
            let mut children = Vec::new();
            while let Some(entry) = rd.next_entry().await? {
                children.push(entry);
            }
            children.sort_by_key(|e| e.file_name());

            for entry in children {
                if cancel.load(Ordering::Acquire) {
                    return Err(SftpError::Cancelled);
                }
                let child_path = entry.path();
                let meta = tokio::fs::symlink_metadata(&child_path).await?;
                if crate::sync::is_symlink_or_junction(&meta) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if is_unsafe_remote_entry_name(&name) {
                    continue;
                }
                let child_remote = join_remote_path(&cur_remote, &name);
                let child_rel = if cur_rel.is_empty() {
                    name
                } else {
                    format!("{cur_rel}/{name}")
                };

                if meta.is_dir() {
                    dirs_to_create.push(child_remote.clone());
                    queue.push_back((child_path, child_remote, child_rel));
                } else if meta.is_file() {
                    let size = meta.len();
                    total_bytes = total_bytes.saturating_add(size);
                    files_to_upload.push((child_path, child_remote, child_rel, size));
                }
            }
        }

        let total_files = files_to_upload.len() as u64;
        on_progress(RecursiveTransferProgress {
            bytes_transferred: 0,
            total_bytes,
            files_completed: 0,
            total_files,
            current_file: None,
        });

        for dir_path in &dirs_to_create {
            if cancel.load(Ordering::Acquire) {
                return Err(SftpError::Cancelled);
            }
            self.ensure_dir(dir_path).await?;
        }

        let mut completed_bytes_base: u64 = 0;
        let mut files_completed: u64 = 0;

        for (local_file, remote_file, rel_name, file_size) in files_to_upload {
            if cancel.load(Ordering::Acquire) {
                return Err(SftpError::Cancelled);
            }
            on_progress(RecursiveTransferProgress {
                bytes_transferred: completed_bytes_base,
                total_bytes,
                files_completed,
                total_files,
                current_file: Some(rel_name.clone()),
            });

            let progress = self
                .upload_file_resumable_within(
                    Some(local_dir),
                    &local_file,
                    &remote_file,
                    options.clone(),
                    cancel,
                    |p| {
                        let agg = completed_bytes_base
                            .saturating_add(p.bytes_transferred.min(p.total_bytes));
                        on_progress(RecursiveTransferProgress {
                            bytes_transferred: agg.min(total_bytes),
                            total_bytes,
                            files_completed,
                            total_files,
                            current_file: Some(rel_name.clone()),
                        });
                    },
                )
                .await?;

            completed_bytes_base =
                completed_bytes_base.saturating_add(progress.total_bytes.max(file_size));
            files_completed = files_completed.saturating_add(1);
            on_progress(RecursiveTransferProgress {
                bytes_transferred: completed_bytes_base.min(total_bytes),
                total_bytes,
                files_completed,
                total_files,
                current_file: Some(rel_name),
            });
        }

        let done = RecursiveTransferProgress {
            bytes_transferred: completed_bytes_base.min(total_bytes),
            total_bytes,
            files_completed,
            total_files,
            current_file: None,
        };
        on_progress(done.clone());
        Ok(done)
    }

    /// Recursively downloads a remote directory tree into `local_dir`.
    ///
    /// - Never follows symbolic links (checks `lstat` via `symlink_metadata` on root and every
    ///   candidate subdirectory, plus tracks visited remote paths against loops).
    /// - Sanitizes EVERY relative path segment via `sanitize_local_filename` to prevent `../`
    ///   path traversal, illegal characters, and Windows reserved device names (`CON`, `NUL`, etc.).
    /// - Streams each nested file through `download_file_resumable`, emitting aggregated
    ///   `files_completed / total_files`, `bytes_transferred / total_bytes`, and `current_file`.
    /// - Aborts cleanly across remaining queued child files when `cancel` is set.
    pub async fn download_dir_recursive<F>(
        &self,
        remote_dir: &str,
        local_dir: &Path,
        options: TransferOptions,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<RecursiveTransferProgress, SftpError>
    where
        F: FnMut(RecursiveTransferProgress),
    {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }
        if crate::sync::local_root_is_symlink(local_dir).await? {
            return Err(SftpError::InvalidPath(format!(
                "拒绝递归下载到符号链接或目录联接：{}",
                local_dir.display()
            )));
        }

        let normalized_remote = normalize_remote_path(remote_dir);
        let root_meta = self.symlink_metadata(&normalized_remote).await?;
        if root_meta.kind != SftpEntryKind::Directory {
            return Err(SftpError::InvalidPath(format!(
                "远端路径不是目录：{normalized_remote}"
            )));
        }

        let mut local_dirs_to_create: Vec<(PathBuf, String)> =
            vec![(local_dir.to_path_buf(), String::new())];
        let mut files_to_download: Vec<(String, PathBuf, String, u64)> = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut visited_remote_dirs: HashSet<String> = HashSet::new();

        let mut queue: VecDeque<(String, PathBuf, String)> =
            VecDeque::from([(normalized_remote, local_dir.to_path_buf(), String::new())]);

        while let Some((cur_remote, cur_local, cur_rel)) = queue.pop_front() {
            if cancel.load(Ordering::Acquire) {
                return Err(SftpError::Cancelled);
            }
            if !visited_remote_dirs.insert(cur_remote.clone()) {
                continue;
            }

            let mut entries = self.list_dir_raw(&cur_remote).await?;
            entries.sort_by(|a, b| a.name.cmp(&b.name));

            for entry in entries {
                if cancel.load(Ordering::Acquire) {
                    return Err(SftpError::Cancelled);
                }
                let (effective_kind, effective_size) = match entry.kind {
                    SftpEntryKind::Symlink => continue,
                    SftpEntryKind::File => (SftpEntryKind::File, entry.size),
                    SftpEntryKind::Directory | SftpEntryKind::Other => {
                        let lstat = self.symlink_metadata(&entry.path).await?;
                        if lstat.kind == SftpEntryKind::Symlink {
                            continue;
                        }
                        (lstat.kind, lstat.size)
                    }
                };

                let safe_segment = sanitize_local_filename(&entry.name);
                let child_local = cur_local.join(&safe_segment);
                if !child_local.starts_with(local_dir) {
                    return Err(SftpError::InvalidPath(format!(
                        "目标路径越界，已拒绝写入：{}",
                        entry.path
                    )));
                }
                let child_rel = if cur_rel.is_empty() {
                    safe_segment
                } else {
                    format!("{cur_rel}/{safe_segment}")
                };

                match effective_kind {
                    SftpEntryKind::Directory => {
                        local_dirs_to_create.push((child_local.clone(), child_rel.clone()));
                        queue.push_back((entry.path, child_local, child_rel));
                    }
                    SftpEntryKind::File => {
                        total_bytes = total_bytes.saturating_add(effective_size);
                        files_to_download.push((
                            entry.path,
                            child_local,
                            child_rel,
                            effective_size,
                        ));
                    }
                    SftpEntryKind::Symlink | SftpEntryKind::Other => {}
                }
            }
        }

        let total_files = files_to_download.len() as u64;
        on_progress(RecursiveTransferProgress {
            bytes_transferred: 0,
            total_bytes,
            files_completed: 0,
            total_files,
            current_file: None,
        });

        if crate::sync::local_root_is_symlink(local_dir).await? {
            return Err(SftpError::InvalidPath(format!(
                "拒绝递归下载到符号链接或目录联接：{}",
                local_dir.display()
            )));
        }
        tokio::fs::create_dir_all(local_dir).await?;
        let root_after = tokio::fs::symlink_metadata(local_dir).await?;
        if crate::sync::is_symlink_or_junction(&root_after) || !root_after.is_dir() {
            return Err(SftpError::InvalidPath(format!(
                "拒绝递归下载到符号链接或非常规目录：{}",
                local_dir.display()
            )));
        }
        for (dir_path, rel_dir) in &local_dirs_to_create {
            if cancel.load(Ordering::Acquire) {
                return Err(SftpError::Cancelled);
            }
            if rel_dir.is_empty() {
                continue;
            }
            if crate::sync::local_path_has_symlink_component(local_dir, rel_dir).await? {
                continue;
            }
            let root_owned = local_dir.to_path_buf();
            let dir_owned = dir_path.clone();
            tokio::task::spawn_blocking(move || {
                app_kernel::fs_guard::create_dir_all_within(&root_owned, &dir_owned).map_err(
                    |err| match err {
                        app_kernel::fs_guard::FsGuardError::SymlinkOrSpecial => {
                            SftpError::InvalidPath(format!(
                                "拒绝在符号链接目录中写入：{}",
                                dir_owned.display()
                            ))
                        }
                        app_kernel::fs_guard::FsGuardError::EscapesRoot => SftpError::InvalidPath(
                            format!("目标目录越出允许根目录：{}", dir_owned.display()),
                        ),
                        app_kernel::fs_guard::FsGuardError::Io(io_err) => SftpError::Io(io_err),
                    },
                )
            })
            .await
            .map_err(|err| SftpError::Io(std::io::Error::other(err.to_string())))??;
        }

        let mut completed_bytes_base: u64 = 0;
        let mut files_completed: u64 = 0;

        for (remote_file, local_file, rel_name, file_size) in files_to_download {
            if cancel.load(Ordering::Acquire) {
                return Err(SftpError::Cancelled);
            }
            if crate::sync::local_path_has_symlink_component(local_dir, &rel_name).await? {
                files_completed = files_completed.saturating_add(1);
                on_progress(RecursiveTransferProgress {
                    bytes_transferred: completed_bytes_base.min(total_bytes),
                    total_bytes,
                    files_completed,
                    total_files,
                    current_file: Some(rel_name),
                });
                continue;
            }
            on_progress(RecursiveTransferProgress {
                bytes_transferred: completed_bytes_base,
                total_bytes,
                files_completed,
                total_files,
                current_file: Some(rel_name.clone()),
            });

            let progress = self
                .download_file_resumable_within(
                    Some(local_dir),
                    &remote_file,
                    &local_file,
                    options.clone(),
                    cancel,
                    |p| {
                        let agg = completed_bytes_base
                            .saturating_add(p.bytes_transferred.min(p.total_bytes));
                        on_progress(RecursiveTransferProgress {
                            bytes_transferred: agg.min(total_bytes),
                            total_bytes,
                            files_completed,
                            total_files,
                            current_file: Some(rel_name.clone()),
                        });
                    },
                )
                .await?;

            completed_bytes_base =
                completed_bytes_base.saturating_add(progress.total_bytes.max(file_size));
            files_completed = files_completed.saturating_add(1);
            on_progress(RecursiveTransferProgress {
                bytes_transferred: completed_bytes_base.min(total_bytes),
                total_bytes,
                files_completed,
                total_files,
                current_file: Some(rel_name),
            });
        }

        let done = RecursiveTransferProgress {
            bytes_transferred: completed_bytes_base.min(total_bytes),
            total_bytes,
            files_completed,
            total_files,
            current_file: None,
        };
        on_progress(done.clone());
        Ok(done)
    }

    /// Probes the active interactive Linux shell's working directory over this client's pooled
    /// **Transport Session** via read-only `/proc` inspection (no OSC 7 required).
    pub async fn probe_linux_shell_cwd(&self) -> Option<String> {
        probe_linux_shell_cwd_on_transport(&self.transport).await
    }

    pub async fn close(&self) -> Result<(), SftpError> {
        self.session.close().await?;
        Ok(())
    }
}

fn is_unsafe_remote_entry_name(name: &str) -> bool {
    name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
}

fn entry_from_metadata(name: String, path: String, meta: &Metadata) -> SftpEntry {
    let kind = match meta.file_type() {
        FileType::Dir => SftpEntryKind::Directory,
        FileType::File => SftpEntryKind::File,
        FileType::Symlink => SftpEntryKind::Symlink,
        FileType::Other => SftpEntryKind::Other,
    };
    SftpEntry {
        name,
        path,
        kind,
        size: meta.size.unwrap_or(0),
        modified_epoch_secs: meta.mtime.map(u64::from),
        permissions: meta.permissions,
        symlink_target: None,
        symlink_target_is_dir: None,
    }
}
