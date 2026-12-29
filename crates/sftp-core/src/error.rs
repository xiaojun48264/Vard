use thiserror::Error;

/// Errors produced by `sftp-core` subsystem channels, remote operations, or transfers.
#[derive(Debug, Error)]
pub enum SftpError {
    #[error("SSH 传输错误：{0}")]
    Ssh(#[from] ssh_core::SshError),
    #[error("SSH 通道错误：{0}")]
    Russh(#[from] russh::Error),
    #[error("SFTP 协议错误：{0}")]
    Protocol(#[from] russh_sftp::client::error::Error),
    #[error("本地文件系统错误：{0}")]
    Io(#[from] std::io::Error),
    #[error("无效路径：{0}")]
    InvalidPath(String),
    #[error("传输已取消")]
    Cancelled,
    #[error("未找到传输任务：{0:?}")]
    TransferNotFound(app_kernel::SftpTransferId),
    #[error("当前传输状态不支持断点续传")]
    TransferNotResumable,
    #[error("未找到安全编辑会话：{0:?}")]
    EditSessionNotFound(app_kernel::SftpEditId),
    #[error("SFTP 通道已关闭：{0}")]
    ChannelClosed(String),
    #[error("文件过大（{size} 字节），超过预览上限 {max_bytes} 字节")]
    PreviewTooLarge { size: u64, max_bytes: usize },
    #[error("该文件不是可预览的文本文件")]
    NotText,
}

impl SftpError {
    /// Returns `true` when this error is a remote SFTP `SSH_FX_NO_SUCH_FILE` status.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            Self::Protocol(russh_sftp::client::error::Error::Status(status))
                if status.status_code == russh_sftp::protocol::StatusCode::NoSuchFile
        )
    }

    /// Returns a Simplified Chinese user-facing error message free of internal crate or raw
    /// English transport jargon (`docs/ui-design-spec.md`, Red Line #9).
    pub fn user_message(&self) -> String {
        match self {
            Self::InvalidPath(msg) => {
                if ssh_core::error::is_clean_chinese_message_with_path_suffix(msg) {
                    msg.trim().to_owned()
                } else {
                    "目标路径无效或不支持访问".to_owned()
                }
            }
            Self::Cancelled => "操作已取消".to_owned(),
            Self::TransferNotFound(_) => "未找到对应的传输任务".to_owned(),
            Self::TransferNotResumable => "当前传输状态不支持断点续传".to_owned(),
            Self::EditSessionNotFound(_) => "未找到对应的远程编辑会话".to_owned(),
            Self::PreviewTooLarge { size, max_bytes } => format!(
                "文件过大（{size} 字节），超过预览上限 {} KiB",
                max_bytes.div_ceil(1024)
            ),
            Self::NotText => "该文件不是可预览的文本文件".to_owned(),
            Self::ChannelClosed(_) => "SFTP 连接通道已关闭，请重连后重试".to_owned(),
            Self::Russh(_) => "SSH 通道异常，请检查连接后重试".to_owned(),
            Self::Ssh(_) => "SSH 连接异常，请检查网络或认证状态后重试".to_owned(),
            Self::Protocol(proto) => match proto {
                russh_sftp::client::error::Error::Status(status) => match status.status_code {
                    russh_sftp::protocol::StatusCode::NoSuchFile => "远端路径不存在".to_owned(),
                    russh_sftp::protocol::StatusCode::PermissionDenied => "远端权限不足".to_owned(),
                    _ => "远端 SFTP 操作失败".to_owned(),
                },
                _ => "SFTP 协议通信异常，请重试".to_owned(),
            },
            Self::Io(io_err) => match io_err.kind() {
                std::io::ErrorKind::NotFound => "本地路径不存在".to_owned(),
                std::io::ErrorKind::PermissionDenied => "本地文件权限不足".to_owned(),
                _ => "本地文件读写失败".to_owned(),
            },
        }
    }
}
