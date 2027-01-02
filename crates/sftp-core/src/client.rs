//! Multiplexed `SftpClient` opening an SFTP subsystem **Channel** over an existing authenticated
//! `ssh_core::PooledTransportHandle` (zero repeat authentication).

use std::collections::{HashSet, VecDeque};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use app_kernel::{
    FILE_TYPE_PROBE_MAX_BYTES, HostId, SessionId, SftpEntry, SftpEntryKind,
    detect_file_type_from_bytes, join_remote_path, normalize_remote_path, sanitize_local_filename,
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

/// Maximum number of regular files whose leading header bytes are probed in a single `list_dir`
/// enrichment pass so huge directories (e.g. `/usr/bin`) never stall the SFTP channel.
pub const MAX_LIST_DIR_TYPE_PROBES: usize = 128;

/// Viewport-first cap when falling back to pure SFTP per-file probing (when `exec` batch probing
/// is unavailable on the server), minimizing single-channel `sftp-server` contention.
pub const SFTP_FALLBACK_INITIAL_PROBES: usize = 32;

/// Low-pressure bounded concurrency ceiling for background SFTP header reads so interactive
/// `opendir`/`readdir` navigation is never queued behind a burst of probe RPCs on the shared
/// single-threaded `sftp-server` channel.
const MAX_CONCURRENT_TYPE_PROBES: usize = 2;

/// Maximum cumulative stdout bytes accepted from one read-only remote batch header probe (`1 MiB`,
/// Red Line #3).
const MAX_BATCH_PROBE_STDOUT_BYTES: usize = 1024 * 1024;

/// Maximum bytes buffered for one `<idx>:<base64>\n` response line from the batch header probe.
const MAX_BATCH_PROBE_LINE_BYTES: usize = 8192;

/// Hard wall-clock timeout for one read-only remote batch header probe exec channel.
const BATCH_HEADER_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Outcome of [`SftpClient::probe_file_types_batch_exec_streaming`], cleanly distinguishing true
/// server incompatibility from transient cancellation or timeout so callers never permanently
/// poison `exec_probe_supported` on transient errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchExecProbeOutcome {
    /// Batch exec completed normally and processed `usize` target lines.
    Completed(usize),
    /// Caller cancelled the probe mid-flight after processing `usize` target lines.
    Cancelled(usize),
    /// Remote shell timed out after processing `usize` target lines.
    TimedOut(usize),
    /// Server rejected `exec` or lacked required POSIX utilities (`dd`, `base64`, `tr`).
    Unsupported,
}

/// Static, read-only POSIX `sh` script that reads newline-delimited absolute file paths from
/// stdin (ZERO filename interpolation in the command string) and streams `<idx>:<base64>\n`
/// containing up to `4096` leading bytes of each readable non-symlink regular file.
///
/// Runs on an independent SSH2 `exec` channel over the pooled **Transport Session** so the
/// interactive SFTP channel remains 100% idle for `opendir`/`readdir` navigation.
pub const REMOTE_BATCH_HEADER_PROBE_CMD: &str = concat!(
    "sh -c '",
    "command -v dd >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1 && command -v tr >/dev/null 2>&1 || exit 127; ",
    "i=0; ",
    "while IFS= read -r p; do ",
    "if [ -f \"$p\" ] && [ ! -L \"$p\" ] && [ -r \"$p\" ]; then ",
    "d=$(dd if=\"$p\" bs=4096 count=1 2>/dev/null | base64 2>/dev/null | tr -d \"\\r\\n\"); ",
    "printf \"%d:%s\\n\" \"$i\" \"$d\"; ",
    "else ",
    "printf \"%d:\\n\" \"$i\"; ",
    "fi; ",
    "i=$((i+1)); ",
    "done",
    "'"
);

/// Candidate regular file scheduled for low-priority asynchronous header inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileTypeProbeTarget {
    pub path: String,
    pub size: u64,
    pub modified_epoch_secs: Option<u64>,
}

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

    /// Selects up to [`MAX_LIST_DIR_TYPE_PROBES`] unprobed regular files from `entries` in
    /// visible-first order (non-hidden files first, sorted by name) for asynchronous probing.
    pub fn collect_type_probe_targets(entries: &[SftpEntry]) -> Vec<FileTypeProbeTarget> {
        let mut candidates: Vec<&SftpEntry> = entries
            .iter()
            .filter(|e| is_probable_regular_file(e))
            .collect();
        candidates.sort_by(|a, b| {
            a.name
                .starts_with('.')
                .cmp(&b.name.starts_with('.'))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
        });
        candidates
            .into_iter()
            .take(MAX_LIST_DIR_TYPE_PROBES)
            .map(|e| FileTypeProbeTarget {
                path: e.path.clone(),
                size: e.size,
                modified_epoch_secs: e.modified_epoch_secs,
            })
            .collect()
    }

    /// Fast-path remote batch header probe over an independent read-only SSH2 `exec` channel on
    /// the shared **Transport Session** (zero repeat auth, zero SFTP channel contention, zero
    /// `sftp_subsystem_count` increase).
    ///
    /// Streams `<idx>:<base64>\n` lines concurrently with stdin writing (avoiding pipe/window
    /// deadlocks on large path lists), responds immediately to `should_cancel()` even while the
    /// remote shell is blocked, drains `ExitStatus` arriving after `Eof` (RFC 4254 §6.10), and
    /// explicitly closes the channel on cancel or timeout.
    pub async fn probe_file_types_batch_exec_streaming<C, F>(
        &self,
        targets: &[FileTypeProbeTarget],
        should_cancel: C,
        mut on_result: F,
    ) -> BatchExecProbeOutcome
    where
        C: Fn() -> bool + Send + Sync,
        F: FnMut(&FileTypeProbeTarget, Option<&'static str>),
    {
        if targets.is_empty() {
            return BatchExecProbeOutcome::Completed(0);
        }
        if should_cancel() || self.transport.is_closed() {
            return BatchExecProbeOutcome::Cancelled(0);
        }
        // Only send paths free of newline/NUL bytes over line-delimited stdin.
        let safe_targets: Vec<&FileTypeProbeTarget> = targets
            .iter()
            .filter(|t| !t.path.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)))
            .collect();
        if safe_targets.is_empty() {
            return BatchExecProbeOutcome::Completed(0);
        }

        let mut stdin_payload = String::with_capacity(safe_targets.len() * 48);
        for target in &safe_targets {
            stdin_payload.push_str(&target.path);
            stdin_payload.push('\n');
        }

        let deadline = tokio::time::Instant::now() + BATCH_HEADER_PROBE_TIMEOUT;
        let open_res = tokio::time::timeout_at(
            deadline,
            self.transport
                .open_exec_channel(REMOTE_BATCH_HEADER_PROBE_CMD),
        )
        .await;
        let channel = match open_res {
            Ok(Ok(ch)) => ch,
            Ok(Err(_)) => return BatchExecProbeOutcome::Unsupported,
            Err(_) => return BatchExecProbeOutcome::TimedOut(0),
        };

        let (mut read_half, write_half) = channel.split();
        let write_half = Arc::new(write_half);
        if should_cancel() {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(250), write_half.close())
                .await;
            return BatchExecProbeOutcome::Cancelled(0);
        }

        // Write stdin concurrently so large path lists can never deadlock against streaming stdout.
        let writer_handle = {
            let wh = Arc::clone(&write_half);
            tokio::spawn(async move {
                for chunk in stdin_payload.as_bytes().chunks(4096) {
                    if wh.data(chunk).await.is_err() {
                        return;
                    }
                }
                let _ = wh.eof().await;
            })
        };

        struct AbortOnDrop(tokio::task::AbortHandle);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _writer_guard = AbortOnDrop(writer_handle.abort_handle());

        let mut line_buf: Vec<u8> = Vec::with_capacity(1024);
        let mut total_bytes: usize = 0;
        let mut probed: usize = 0;
        let mut exit_status: Option<u32> = None;
        let mut rejected = false;
        let mut cancelled = false;
        let mut timed_out = false;

        loop {
            if should_cancel() {
                cancelled = true;
                break;
            }
            let maybe_msg = tokio::select! {
                biased;
                _ = wait_for_cancel_poll(&should_cancel) => {
                    cancelled = true;
                    break;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    timed_out = true;
                    break;
                }
                msg = read_half.wait() => msg,
            };
            let Some(msg) = maybe_msg else {
                break;
            };
            match msg {
                ChannelMsg::Data { data } => {
                    total_bytes = total_bytes.saturating_add(data.len());
                    if total_bytes > MAX_BATCH_PROBE_STDOUT_BYTES {
                        break;
                    }
                    for &b in data.as_ref() {
                        if b == b'\n' {
                            if let Some((idx, detected)) =
                                parse_batch_probe_line(&line_buf, safe_targets.len())
                            {
                                on_result(safe_targets[idx], detected);
                                probed += 1;
                            }
                            line_buf.clear();
                        } else if line_buf.len() < MAX_BATCH_PROBE_LINE_BYTES {
                            line_buf.push(b);
                        }
                    }
                }
                ChannelMsg::ExtendedData { .. } => {}
                ChannelMsg::ExitStatus {
                    exit_status: status,
                } => {
                    exit_status = Some(status);
                }
                // RFC 4254 §6.10 allows `Eof` before `ExitStatus`; keep draining until `Close`.
                ChannelMsg::Eof => {}
                ChannelMsg::Close => break,
                ChannelMsg::Failure => {
                    rejected = true;
                    break;
                }
                _ => {}
            }
        }

        if !cancelled
            && !timed_out
            && !rejected
            && !line_buf.is_empty()
            && let Some((idx, detected)) = parse_batch_probe_line(&line_buf, safe_targets.len())
        {
            on_result(safe_targets[idx], detected);
            probed += 1;
        }

        drop(_writer_guard);
        let _ =
            tokio::time::timeout(std::time::Duration::from_millis(250), write_half.close()).await;

        if cancelled {
            return BatchExecProbeOutcome::Cancelled(probed);
        }
        if timed_out {
            return BatchExecProbeOutcome::TimedOut(probed);
        }
        if rejected || (probed == 0 && exit_status != Some(0)) {
            return BatchExecProbeOutcome::Unsupported;
        }
        BatchExecProbeOutcome::Completed(probed)
    }

    /// Streams low-priority background header probes (`<= 4 KiB`) for `targets`, invoking
    /// `on_result(target, detected)` as each file finishes.
    ///
    /// Uses cooperative cancellation without `JoinSet::abort_all()` so opened remote SFTP file
    /// handles are ALWAYS closed cleanly (zero handle leaks) and stops scheduling new probes the
    /// instant `should_cancel()` becomes `true`.
    pub async fn probe_file_types_streaming<C, F>(
        &self,
        targets: Vec<FileTypeProbeTarget>,
        should_cancel: C,
        on_result: F,
    ) where
        C: Fn() -> bool + Send + Sync + 'static,
        F: FnMut(FileTypeProbeTarget, Option<&'static str>),
    {
        self.probe_file_types_streaming_with_pause(targets, should_cancel, || false, on_result)
            .await;
    }

    /// Same as [`Self::probe_file_types_streaming`], yielding briefly whenever `should_pause()`
    /// returns `true` (e.g. while an interactive `list_dir_raw` navigation is in flight on the
    /// same SFTP channel).
    pub async fn probe_file_types_streaming_with_pause<C, P, F>(
        &self,
        targets: Vec<FileTypeProbeTarget>,
        should_cancel: C,
        should_pause: P,
        mut on_result: F,
    ) where
        C: Fn() -> bool + Send + Sync + 'static,
        P: Fn() -> bool + Send + Sync + 'static,
        F: FnMut(FileTypeProbeTarget, Option<&'static str>),
    {
        if targets.is_empty() || should_cancel() {
            return;
        }

        let cancel_fn: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(should_cancel);
        let pause_fn: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(should_pause);
        let mut join_set = tokio::task::JoinSet::new();
        let mut pending = targets.into_iter();

        let spawn_one = |set: &mut tokio::task::JoinSet<_>,
                         target: FileTypeProbeTarget,
                         session: Arc<SftpSession>,
                         cancel: Arc<dyn Fn() -> bool + Send + Sync>| {
            set.spawn(async move {
                let outcome =
                    probe_remote_file_type(&session, target.path.as_str(), target.size, &*cancel)
                        .await;
                (target, outcome)
            });
        };

        while pause_fn() && !cancel_fn() {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }

        for _ in 0..MAX_CONCURRENT_TYPE_PROBES {
            if cancel_fn() {
                break;
            }
            let Some(target) = pending.next() else {
                break;
            };
            spawn_one(
                &mut join_set,
                target,
                Arc::clone(&self.session),
                Arc::clone(&cancel_fn),
            );
        }

        while let Some(res) = join_set.join_next().await {
            if let Ok((target, Some(detected))) = res {
                on_result(target, detected);
            }
            while pause_fn() && !cancel_fn() {
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            }
            if !cancel_fn()
                && let Some(target) = pending.next()
            {
                spawn_one(
                    &mut join_set,
                    target,
                    Arc::clone(&self.session),
                    Arc::clone(&cancel_fn),
                );
            }
        }
    }

    /// Concurrently probes leading header bytes (`<= 4 KiB`) of up to
    /// [`MAX_LIST_DIR_TYPE_PROBES`] regular files to detect their real format via Magic Bytes /
    /// content inspection (never inferring from filename extensions). Returns `true` if at least
    /// one entry was enriched.
    pub async fn detect_file_types_concurrent(&self, entries: &mut [SftpEntry]) -> bool {
        self.detect_file_types_concurrent_with_cancel(entries, || false)
            .await
    }

    /// Same as [`Self::detect_file_types_concurrent`], cooperatively stopping new probes whenever
    /// `should_cancel()` returns `true` while closing any already-open remote handles cleanly.
    pub async fn detect_file_types_concurrent_with_cancel<F>(
        &self,
        entries: &mut [SftpEntry],
        should_cancel: F,
    ) -> bool
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        let targets = Self::collect_type_probe_targets(entries);
        if targets.is_empty() {
            return false;
        }
        let mut index_by_path: std::collections::HashMap<String, usize> = entries
            .iter()
            .enumerate()
            .map(|(idx, e)| (e.path.clone(), idx))
            .collect();
        let mut any_updated = false;
        self.probe_file_types_streaming(targets, should_cancel, |target, detected| {
            if let Some(kind) = detected
                && let Some(idx) = index_by_path.remove(&target.path)
            {
                entries[idx].detected_type = Some(kind.to_owned());
                any_updated = true;
            }
        })
        .await;
        any_updated
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<SftpEntry>, SftpError> {
        let mut entries = self.list_dir_raw(path).await?;
        let _ = self.resolve_symlinks_concurrent(&mut entries).await;
        let _ = self.detect_file_types_concurrent(&mut entries).await;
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

async fn wait_for_cancel_poll<C: Fn() -> bool>(should_cancel: &C) {
    while !should_cancel() {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// Parses one `<idx>:<base64>` output line from [`REMOTE_BATCH_HEADER_PROBE_CMD`].
fn parse_batch_probe_line(line: &[u8], max_len: usize) -> Option<(usize, Option<&'static str>)> {
    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
    let colon = trimmed.iter().position(|&b| b == b':')?;
    let idx_str = std::str::from_utf8(&trimmed[..colon]).ok()?;
    let idx: usize = idx_str.parse().ok()?;
    if idx >= max_len {
        return None;
    }
    let b64 = &trimmed[colon + 1..];
    if b64.is_empty() {
        return Some((idx, None));
    }
    let decoded = decode_base64_bounded(b64, FILE_TYPE_PROBE_MAX_BYTES)?;
    Some((idx, detect_file_type_from_bytes(&decoded)))
}

/// Zero-dependency strict RFC 4648 base64 decoder bounded at `max_bytes`.
fn decode_base64_bounded(input: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(((input.len() / 4) * 3).min(max_bytes));
    let mut vals = [0u8; 4];
    let mut count = 0usize;
    let mut padding = 0usize;
    let mut seen_padding = false;

    for &b in input {
        if b.is_ascii_whitespace() {
            continue;
        }
        if seen_padding {
            return None;
        }
        if b == b'=' {
            // Standard base64 padding may only appear in positions 2 and 3 of the final quantum.
            if count < 2 {
                return None;
            }
            vals[count] = 0;
            count += 1;
            padding += 1;
        } else {
            if padding > 0 {
                return None;
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            vals[count] = v;
            count += 1;
        }
        if count == 4 {
            let b0 = (vals[0] << 2) | (vals[1] >> 4);
            if out.len() < max_bytes {
                out.push(b0);
            }
            if padding < 2 && out.len() < max_bytes {
                let b1 = (vals[1] << 4) | (vals[2] >> 2);
                out.push(b1);
            }
            if padding == 0 && out.len() < max_bytes {
                let b2 = (vals[2] << 6) | vals[3];
                out.push(b2);
            }
            if padding > 0 {
                seen_padding = true;
            }
            count = 0;
            padding = 0;
            if out.len() >= max_bytes {
                break;
            }
        }
    }
    if count != 0 {
        return None;
    }
    Some(out)
}

fn is_probable_regular_file(entry: &SftpEntry) -> bool {
    const S_IFMT: u32 = 0o170_000;
    const S_IFREG: u32 = 0o100_000;
    if entry.kind != SftpEntryKind::File || entry.size == 0 || entry.detected_type.is_some() {
        return false;
    }
    if let Some(mode) = entry.permissions {
        let fmt = mode & S_IFMT;
        if fmt != 0 && fmt != S_IFREG {
            return false;
        }
    }
    true
}

/// Probes up to `min(expected_size, FILE_TYPE_PROBE_MAX_BYTES)` leading bytes of `path`.
///
/// Returns:
/// - `None` when cancelled before completing (caller should not cache the result),
/// - `Some(None)` when probed/unreadable and confirmed unknown,
/// - `Some(Some(kind))` when a concrete format was identified.
async fn probe_remote_file_type(
    session: &SftpSession,
    path: &str,
    expected_size: u64,
    should_cancel: &(dyn Fn() -> bool + Send + Sync),
) -> Option<Option<&'static str>> {
    if should_cancel() {
        return None;
    }
    let mut remote_file = match session.open(path).await {
        Ok(file) => file,
        Err(_) => return Some(None),
    };
    if should_cancel() {
        let _ = remote_file.close().await;
        return None;
    }
    let target_len = expected_size.min(FILE_TYPE_PROBE_MAX_BYTES as u64).max(1) as usize;
    let mut buf = [0u8; FILE_TYPE_PROBE_MAX_BYTES];
    let mut filled = 0usize;
    while filled < target_len {
        if should_cancel() {
            let _ = remote_file.close().await;
            return None;
        }
        match remote_file.read(&mut buf[filled..target_len]).await {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => {
                let _ = remote_file.close().await;
                return Some(None);
            }
        }
    }
    let _ = remote_file.close().await;
    Some(detect_file_type_from_bytes(&buf[..filled]))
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
        detected_type: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_base64_bounded_enforces_strict_padding_and_bounds() {
        assert_eq!(
            decode_base64_bounded(b"iVBORw0KGgo=", 64),
            Some(b"\x89PNG\r\n\x1A\n".to_vec())
        );
        assert_eq!(decode_base64_bounded(b"Zg==", 64), Some(b"f".to_vec()));
        assert_eq!(decode_base64_bounded(b"Zm8=", 64), Some(b"fo".to_vec()));
        assert_eq!(decode_base64_bounded(b"Zm9v", 2), Some(b"fo".to_vec()));

        // Reject malformed padding and trailing data after padding.
        assert_eq!(decode_base64_bounded(b"====", 64), None);
        assert_eq!(decode_base64_bounded(b"===", 64), None);
        assert_eq!(decode_base64_bounded(b"A===", 64), None);
        assert_eq!(decode_base64_bounded(b"AA==AAAA", 64), None);
        assert_eq!(decode_base64_bounded(b"AA=A", 64), None);
        assert_eq!(decode_base64_bounded(b"ABC", 64), None);
    }
}
