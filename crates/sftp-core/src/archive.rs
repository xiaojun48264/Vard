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
    let stripped = name
        .strip_suffix(".tar.gz")
        .or_else(|| name.strip_suffix(".tgz"))
        .unwrap_or(name)
        .trim();
    let dir_name = if stripped.is_empty()
        || matches!(stripped, "." | "..")
        || stripped.contains(['/', '\\'])
        || stripped.chars().all(|c| c == '.')
    {
        "archive_files"
    } else {
        stripped
    };
    parent.join(dir_name)
}

struct ExecOutcome {
    rejected: bool,
    exit_status: Option<u32>,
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
                "远端路径不是目录：{normalized_remote}"
            )));
        }
        if crate::sync::local_root_is_symlink(local_archive_path).await? {
            return Err(SftpError::InvalidPath(format!(
                "拒绝将归档写入符号链接或目录联接：{}",
                local_archive_path.display()
            )));
        }
        if let Some(parent) = local_archive_path.parent()
            && !parent.as_os_str().is_empty()
        {
            if crate::sync::local_root_is_symlink(parent).await? {
                return Err(SftpError::InvalidPath(format!(
                    "拒绝将归档写入符号链接目录：{}",
                    parent.display()
                )));
            }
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

        let parent_for_check = local_archive_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(ARCHIVE_BUFFER_CHUNKS);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_buffered = Arc::new(AtomicUsize::new(0));

        let reader_in_flight = Arc::clone(&in_flight);
        let reader_peak = Arc::clone(&peak_buffered);
        let mut channel = channel;
        let reader = async move {
            let mut rejected = false;
            let mut exit_status: Option<u32> = None;
            let mut cancelled = false;
            let mut writer_closed = false;
            loop {
                if cancel.load(Ordering::Acquire) {
                    cancelled = true;
                    break;
                }
                let maybe_msg = tokio::select! {
                    biased;
                    _ = wait_for_cancel_flag(cancel) => {
                        cancelled = true;
                        break;
                    }
                    _ = tx.closed() => {
                        writer_closed = true;
                        break;
                    }
                    msg = channel.wait() => msg,
                };
                let Some(msg) = maybe_msg else {
                    break;
                };
                match msg {
                    ChannelMsg::Data { data } => {
                        for piece in data.chunks(ARCHIVE_CHUNK_SIZE) {
                            let permit = tokio::select! {
                                biased;
                                _ = wait_for_cancel_flag(cancel) => {
                                    cancelled = true;
                                    break;
                                }
                                permit = tx.reserve() => match permit {
                                    Ok(permit) => permit,
                                    Err(_) => {
                                        writer_closed = true;
                                        break;
                                    }
                                },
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
                        if cancelled || writer_closed {
                            break;
                        }
                    }
                    ChannelMsg::ExtendedData { .. } => {}
                    ChannelMsg::ExitStatus { exit_status: code } => {
                        exit_status = Some(code);
                    }
                    ChannelMsg::Failure => {
                        rejected = true;
                        break;
                    }
                    // RFC 4254 §6.10 allows `Data -> Eof -> ExitStatus -> Close`; keep draining
                    // after `Eof` so a trailing `ExitStatus(0)` is never dropped.
                    ChannelMsg::Eof => {}
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            if cancelled || writer_closed {
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(1), channel.close()).await;
            }
            ExecOutcome {
                rejected,
                exit_status,
                cancelled: cancelled || cancel.load(Ordering::Acquire),
            }
        };

        let writer_in_flight = Arc::clone(&in_flight);
        let writer_parent = parent_for_check.clone();
        let writer_path = local_archive_path.to_path_buf();
        let writer = async {
            // Open `local_archive_path` lazily on the first streamed chunk so a rejected remote
            // `tar` command never truncates an existing local archive before falling back.
            let mut local_file: Option<tokio::fs::File> = None;
            let mut bytes_written: u64 = 0;
            loop {
                let maybe_chunk = tokio::select! {
                    biased;
                    _ = wait_for_cancel_flag(cancel) => {
                        if let Some(f) = local_file.as_mut() {
                            let _ = f.flush().await;
                        }
                        return Err((SftpError::Cancelled, local_file.is_some()));
                    }
                    chunk = rx.recv() => chunk,
                };
                let Some(chunk) = maybe_chunk else {
                    break;
                };
                let n = chunk.len();
                writer_in_flight.fetch_sub(n, Ordering::SeqCst);
                if cancel.load(Ordering::Acquire) {
                    if let Some(f) = local_file.as_mut() {
                        let _ = f.flush().await;
                    }
                    return Err((SftpError::Cancelled, local_file.is_some()));
                }
                if local_file.is_none() {
                    let opened = crate::sync::open_local_file_write_no_follow(
                        writer_parent.as_deref(),
                        &writer_path,
                        true,
                    )
                    .await
                    .map_err(|err| (err, false))?;
                    local_file = Some(opened);
                }
                if let Some(f) = local_file.as_mut() {
                    f.write_all(&chunk)
                        .await
                        .map_err(|e| (SftpError::Io(e), true))?;
                }
                bytes_written = bytes_written.saturating_add(n as u64);
                on_progress(ArchiveProgress {
                    bytes_transferred: bytes_written,
                    files_completed: 0,
                    used_fallback: false,
                });
            }
            if cancel.load(Ordering::Acquire) {
                if let Some(f) = local_file.as_mut() {
                    let _ = f.flush().await;
                }
                return Err((SftpError::Cancelled, local_file.is_some()));
            }
            if let Some(f) = local_file.as_mut() {
                f.flush().await.map_err(|e| (SftpError::Io(e), true))?;
            }
            Ok::<(u64, bool), (SftpError, bool)>((bytes_written, local_file.is_some()))
        };

        let (reader_out, writer_out) = tokio::join!(reader, writer);
        let peak = peak_buffered.load(Ordering::SeqCst);

        let remove_partial_archive = |path: PathBuf, parent: Option<PathBuf>| async move {
            if let Some(root) = parent {
                let _ = tokio::task::spawn_blocking(move || {
                    app_kernel::fs_guard::remove_regular_file_within(&root, &path)
                })
                .await;
            } else {
                let _ = tokio::fs::remove_file(&path).await;
            }
        };

        if reader_out.cancelled || matches!(writer_out, Err((SftpError::Cancelled, _))) {
            let file_opened = match &writer_out {
                Ok((_, opened)) | Err((_, opened)) => *opened,
            };
            if file_opened {
                remove_partial_archive(local_archive_path.to_path_buf(), parent_for_check).await;
            }
            return Err(SftpError::Cancelled);
        }

        let (bytes_written, file_opened) = match writer_out {
            Ok(pair) => pair,
            Err((err, opened)) => {
                if opened {
                    remove_partial_archive(local_archive_path.to_path_buf(), parent_for_check)
                        .await;
                }
                return Err(err);
            }
        };

        // Any remote tar failure — including a non-zero exit after already streaming partial
        // bytes, a rejected exec, or a channel that closed without exit status 0 — must discard
        // the partial archive and fall back to recursive SFTP. Returning a truncated `.tar.gz`
        // would silently hand the user a corrupt archive.
        let tar_failed = reader_out.rejected || reader_out.exit_status != Some(0);
        if tar_failed {
            if file_opened {
                remove_partial_archive(local_archive_path.to_path_buf(), parent_for_check).await;
            }
            return self
                .fallback_recursive_download(
                    &normalized_remote,
                    local_archive_path,
                    cancel,
                    &mut on_progress,
                )
                .await;
        }

        // Empty-directory tar succeeded with 0 streamed bytes: create the empty archive file cleanly.
        if !file_opened {
            let _ = crate::sync::open_local_file_write_no_follow(
                parent_for_check.as_deref(),
                local_archive_path,
                true,
            )
            .await?;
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
        let newly_created = matches!(
            tokio::fs::symlink_metadata(&fallback_dir).await,
            Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
        );
        let progress = match self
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
            .await
        {
            Ok(progress) => progress,
            Err(err) => {
                if matches!(err, SftpError::Cancelled)
                    && newly_created
                    && let Ok(meta) = tokio::fs::symlink_metadata(&fallback_dir).await
                    && !crate::sync::is_symlink_or_junction(&meta)
                    && meta.is_dir()
                {
                    let parent = local_archive_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(Path::to_path_buf);
                    let dir_to_clean = fallback_dir.clone();
                    let safe_to_remove = if let Some(parent_dir) = parent {
                        tokio::task::spawn_blocking(move || {
                            app_kernel::fs_guard::verify_canonical_contained_strict(
                                &parent_dir,
                                &dir_to_clean,
                            )
                            .is_ok()
                        })
                        .await
                        .unwrap_or(false)
                    } else {
                        false
                    };
                    if safe_to_remove {
                        let _ = tokio::fs::remove_dir_all(&fallback_dir).await;
                    }
                }
                return Err(err);
            }
        };
        Ok(ArchiveDownloadResult {
            local_path: fallback_dir,
            used_fallback: true,
            bytes_written: progress.bytes_transferred,
            files_completed: progress.files_completed,
            peak_buffered_bytes: 0,
        })
    }
}

async fn wait_for_cancel_flag(cancel: &AtomicBool) {
    while !cancel.load(Ordering::Acquire) {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_dir_for_archive_guards_degenerate_dot_stems() {
        let base = Path::new("/tmp/downloads");
        assert_eq!(
            fallback_dir_for_archive(&base.join("app.tar.gz")),
            base.join("app")
        );
        assert_eq!(
            fallback_dir_for_archive(&base.join("logs.tgz")),
            base.join("logs")
        );
        for degenerate in [".tar.gz", "..tar.gz", "...tgz", ".tgz"] {
            let derived = fallback_dir_for_archive(&base.join(degenerate));
            assert_eq!(
                derived,
                base.join("archive_files"),
                "degenerate archive name {degenerate:?} must not resolve to parent directory"
            );
        }
    }
}
