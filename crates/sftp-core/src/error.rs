use thiserror::Error;

/// Errors produced by `sftp-core` subsystem channels, remote operations, or transfers.
#[derive(Debug, Error)]
pub enum SftpError {
    #[error("ssh transport error: {0}")]
    Ssh(#[from] ssh_core::SshError),
    #[error("russh channel error: {0}")]
    Russh(#[from] russh::Error),
    #[error("sftp protocol error: {0}")]
    Protocol(#[from] russh_sftp::client::error::Error),
    #[error("local filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("transfer cancelled")]
    Cancelled,
    #[error("transfer not found: {0:?}")]
    TransferNotFound(app_kernel::SftpTransferId),
    #[error("transfer is not resumable in its current state")]
    TransferNotResumable,
    #[error("edit session not found: {0:?}")]
    EditSessionNotFound(app_kernel::SftpEditId),
    #[error("sftp channel closed: {0}")]
    ChannelClosed(String),
    #[error("file too large to preview: {size} bytes exceeds {max_bytes} byte cap")]
    PreviewTooLarge { size: u64, max_bytes: usize },
    #[error("file is not a previewable text file")]
    NotText,
}
