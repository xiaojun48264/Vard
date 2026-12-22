//! Multiplexed `SftpClient` opening an SFTP subsystem **Channel** over an existing authenticated
//! `ssh_core::PooledTransportHandle` (zero repeat authentication).

use std::io::SeekFrom;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use app_kernel::{
    HostId, SessionId, SftpEntry, SftpEntryKind, join_remote_path, normalize_remote_path,
};
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as RawSftpError;
use russh_sftp::client::fs::Metadata;
use russh_sftp::protocol::{FileType, OpenFlags, StatusCode};
use ssh_core::PooledTransportHandle;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::error::SftpError;

/// Default streaming chunk size (64 KiB) for resumable uploads and downloads.
pub const DEFAULT_TRANSFER_CHUNK_SIZE: usize = 64 * 1024;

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

/// Multiplexed SFTP subsystem client reusing an existing authenticated **Transport Session**.
#[derive(Clone)]
pub struct SftpClient {
    host_id: HostId,
    session_id: SessionId,
    transport: PooledTransportHandle,
    session: Arc<SftpSession>,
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

    pub async fn canonicalize(&self, path: &str) -> Result<String, SftpError> {
        let canonical = self.session.canonicalize(path).await?;
        Ok(normalize_remote_path(&canonical))
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<SftpEntry>, SftpError> {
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

    pub async fn create_dir(&self, path: &str) -> Result<(), SftpError> {
        let normalized = normalize_remote_path(path);
        self.session.create_dir(normalized.as_str()).await?;
        Ok(())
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
        mut on_progress: F,
    ) -> Result<TransferProgress, SftpError>
    where
        F: FnMut(TransferProgress),
    {
        if cancel.load(Ordering::Acquire) {
            return Err(SftpError::Cancelled);
        }

        let normalized_remote = normalize_remote_path(remote_path);
        let local_meta = tokio::fs::metadata(local_path).await?;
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

        let mut local_file = tokio::fs::File::open(local_path).await?;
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

        let existing_local_size = if options.resume {
            match tokio::fs::metadata(local_path).await {
                Ok(meta) => meta.len(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
                Err(err) => return Err(SftpError::Io(err)),
            }
        } else {
            0
        };

        if options.resume && existing_local_size == total_bytes && total_bytes > 0 {
            let done = TransferProgress {
                bytes_transferred: total_bytes,
                total_bytes,
                resumed_from_offset: total_bytes,
            };
            on_progress(done);
            return Ok(done);
        }

        if let Some(parent) = local_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let (start_offset, mut local_file) =
            if options.resume && existing_local_size > 0 && existing_local_size < total_bytes {
                let mut f = tokio::fs::OpenOptions::new()
                    .write(true)
                    .open(local_path)
                    .await?;
                f.seek(SeekFrom::Start(existing_local_size)).await?;
                (existing_local_size, f)
            } else {
                let f = tokio::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(local_path)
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
    }
}
