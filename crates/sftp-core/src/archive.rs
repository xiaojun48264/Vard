//! Streaming remote directory archive download over an SSH2 Exec **Channel** on the shared
//! authenticated **Transport Session**, with bounded-channel backpressure (`64 × 16 KiB`) and
//! automatic fallback to recursive SFTP when `tar` is unavailable.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use app_kernel::{parent_remote_path, shell_single_quote};
use russh::ChannelMsg;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::client::{SftpClient, TransferOptions};
use crate::error::SftpError;

/// Maximum in-flight archive chunk queue capacity (Red Line #3 bounded backpressure).
pub const ARCHIVE_BUFFER_CHUNKS: usize = 64;
/// Maximum bytes per queued archive chunk (`16 KiB`).
pub const ARCHIVE_CHUNK_SIZE: usize = 16 * 1024;
/// Maximum buffered in-flight archive bytes (`64 × 16 KiB = 1 MiB`).
pub const ARCHIVE_MAX_BUFFERED_BYTES: usize = ARCHIVE_BUFFER_CHUNKS * ARCHIVE_CHUNK_SIZE;

/// Progress snapshot emitted while streaming a remote archive (or recursive SFTP fallback).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveProgress {
    pub bytes_transferred: u64,
    pub files_completed: u64,
    pub used_fallback: bool,
}

/// Result of a streaming remote directory archive download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveDownloadResult {
    /// Final local destination (`.tar.gz` file, or extracted fallback directory).
    pub local_path: PathBuf,
    /// `true` when `tar` was unavailable and recursive SFTP fallback ran instead.
    pub used_fallback: bool,
    pub bytes_written: u64,
    pub files_completed: u64,
    /// Observed peak in-flight buffered bytes (`<= ARCHIVE_MAX_BUFFERED_BYTES`).
    pub peak_buffered_bytes: usize,
}

/// Builds the POSIX shell command streamed over an Exec channel for `remote_dir`.
pub fn archive_command_for_remote_dir(remote_dir: &str) -> String {
    let normalized = app_kernel::normalize_remote_path(remote_dir);
    if normalized == "/" {
        return format!(
            "tar -czf - -C {} {}",
            shell_single_quote("/"),
            shell_single_quote(".")
        );
    }
    let parent = parent_remote_path(&normalized);
    let base = normalized
        .rsplit('/')
        .find(|seg| !seg.is_empty())
        .unwrap_or(".");
    format!(
        "tar -czf - -C {} {}",
        shell_single_quote(&parent),
        shell_single_quote(base)
    )
}

/// Derives the recursive-SFTP fallback directory next to `local_archive_path`.
pub fn fallback_dir_for_archive(local_archive_path: &Path) -> PathBuf {
    let parent = local_archive_path
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let name = local_archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive");
    let dir_name = name
        .strip_suffix(".tar.gz")
        .or_else(|| name.strip_suffix(".tgz"))
        .unwrap_or(name);
    parent.join(dir_name)
}

struct ExecOutcome {
    rejected: bool,
    exit_status: Option<u32>,
    stderr: String,
    cancelled: bool,
}

impl SftpClient {
    /// Streams `remote_dir` as a `tar.gz` archive into `local_archive_path` over an exec
    /// **Channel** on the shared **Transport Session**.
    ///
    /// - Reader → writer chunks pass through a bounded `64 × 16 KiB` channel (`try`-free async
    ///   reserve so backpressure applies to the remote exec stream).
    /// - If `tar` is unavailable (exec rejected, exit 127/status != 0 with zero bytes, or exec
    ///   open failure), automatically falls back to recursive SFTP download into
    ///   [`fallback_dir_for_archive`].
    /// - `cancel` cleanly aborts the exec channel/writer and removes any partial archive.
    pub async fn download_dir_archive_streaming<F>(
        &self,
        remote_dir: &str,
        local_archive_path: &Path,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<ArchiveDownloadResult, SftpError>
    where
        F: FnMut(ArchiveProgress),
    {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }
        let normalized_remote = app_kernel::normalize_remote_path(remote_dir);
        let root_meta = self.symlink_metadata(&normalized_remote).await?;
        if root_meta.kind != app_kernel::SftpEntryKind::Directory {
            return Err(SftpError::InvalidPath(format!(
                "remote path is not a directory: `{normalized_remote}`"
            )));
        }
        if let Some(parent) = local_archive_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let command = archive_command_for_remote_dir(&normalized_remote);
        let channel = match self.transport().open_exec_channel(&command).await {
            Ok(channel) => channel,
            Err(_) => {
                return self
                    .fallback_recursive_download(
                        &normalized_remote,
                        local_archive_path,
                        cancel,
                        &mut on_progress,
                    )
                    .await;
            }
        };

        let mut local_file = tokio::fs::File::create(local_archive_path).await?;
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(ARCHIVE_BUFFER_CHUNKS);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_buffered = Arc::new(AtomicUsize::new(0));

        let reader_in_flight = Arc::clone(&in_flight);
        let reader_peak = Arc::clone(&peak_buffered);
        let mut channel = channel;
        let reader = async move {
            let mut rejected = false;
            let mut exit_status: Option<u32> = None;
            let mut stderr: Vec<u8> = Vec::new();
            let mut cancelled = false;
            loop {
                if cancel.load(Ordering::Acquire) {
                    cancelled = true;
                    break;
                }
                let Some(msg) = channel.wait().await else {
                    break;
                };
                match msg {
                    ChannelMsg::Data { data } => {
                        for piece in data.chunks(ARCHIVE_CHUNK_SIZE) {
                            let Ok(permit) = tx.reserve().await else {
                                break;
                            };
                            if cancel.load(Ordering::Acquire) {
                                drop(permit);
                                cancelled = true;
                                break;
                            }
                            let n = piece.len();
                            let now = reader_in_flight
                                .fetch_add(n, Ordering::SeqCst)
                                .saturating_add(n);
                            reader_peak.fetch_max(now, Ordering::SeqCst);
                            permit.send(piece.to_vec());
                        }
                        if cancelled {
                            break;
                        }
                    }
                    ChannelMsg::ExtendedData { data, .. } => {
                        let remaining = 4096usize.saturating_sub(stderr.len());
                        if remaining > 0 {
                            let take = data.len().min(remaining);
                            stderr.extend_from_slice(&data[..take]);
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status: code } => {
                        exit_status = Some(code);
                    }
                    ChannelMsg::Failure => {
                        rejected = true;
                        break;
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    _ => {}
                }
            }
            if cancelled {
                let _ = channel.close().await;
            }
            ExecOutcome {
                rejected,
                exit_status,
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
                cancelled: cancelled || cancel.load(Ordering::Acquire),
            }
        };

        let writer_in_flight = Arc::clone(&in_flight);
        let writer = async {
            let mut bytes_written: u64 = 0;
            loop {
                let Some(chunk) = rx.recv().await else {
                    break;
                };
                let n = chunk.len();
                writer_in_flight.fetch_sub(n, Ordering::SeqCst);
                if cancel.load(Ordering::Acquire) {
                    let _ = local_file.flush().await;
                    return Err(SftpError::Cancelled);
                }
                local_file.write_all(&chunk).await?;
                bytes_written = bytes_written.saturating_add(n as u64);
                on_progress(ArchiveProgress {
                    bytes_transferred: bytes_written,
                    files_completed: 0,
                    used_fallback: false,
                });
            }
            if cancel.load(Ordering::Acquire) {
                let _ = local_file.flush().await;
                return Err(SftpError::Cancelled);
            }
            local_file.flush().await?;
            Ok::<u64, SftpError>(bytes_written)
        };

        let (reader_out, writer_out) = tokio::join!(reader, writer);
        let peak = peak_buffered.load(Ordering::SeqCst);

        if reader_out.cancelled || matches!(writer_out, Err(SftpError::Cancelled)) {
            let _ = tokio::fs::remove_file(local_archive_path).await;
            return Err(SftpError::Cancelled);
        }

        let bytes_written = match writer_out {
            Ok(bytes) => bytes,
            Err(err) => {
                let _ = tokio::fs::remove_file(local_archive_path).await;
                return Err(err);
            }
        };

        let tar_unavailable =
            reader_out.rejected || (reader_out.exit_status.unwrap_or(0) != 0 && bytes_written == 0);
        if tar_unavailable {
            let _ = tokio::fs::remove_file(local_archive_path).await;
            return self
                .fallback_recursive_download(
                    &normalized_remote,
                    local_archive_path,
                    cancel,
                    &mut on_progress,
                )
                .await;
        }
        if reader_out.exit_status.is_some_and(|code| code != 0) {
            let _ = tokio::fs::remove_file(local_archive_path).await;
            return Err(SftpError::ChannelClosed(format!(
                "remote tar exited with status {}: {}",
                reader_out.exit_status.unwrap_or(0),
                reader_out.stderr.trim()
            )));
        }

        Ok(ArchiveDownloadResult {
            local_path: local_archive_path.to_path_buf(),
            used_fallback: false,
            bytes_written,
            files_completed: 0,
            peak_buffered_bytes: peak,
        })
    }

    async fn fallback_recursive_download<F>(
        &self,
        remote_dir: &str,
        local_archive_path: &Path,
        cancel: &AtomicBool,
        on_progress: &mut F,
    ) -> Result<ArchiveDownloadResult, SftpError>
    where
        F: FnMut(ArchiveProgress),
    {
        let fallback_dir = fallback_dir_for_archive(local_archive_path);
        let progress = self
            .download_dir_recursive(
                remote_dir,
                &fallback_dir,
                TransferOptions::fresh(),
                cancel,
                |p| {
                    on_progress(ArchiveProgress {
                        bytes_transferred: p.bytes_transferred,
                        files_completed: p.files_completed,
                        used_fallback: true,
                    });
                },
            )
            .await?;
        Ok(ArchiveDownloadResult {
            local_path: fallback_dir,
            used_fallback: true,
            bytes_written: progress.bytes_transferred,
            files_completed: progress.files_completed,
            peak_buffered_bytes: 0,
        })
    }
}
