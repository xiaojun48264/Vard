//! Multiplexed SFTP subsystem client, bounded-concurrency transfer queue, and resumable file
//! transfer engine built on `russh-sftp` reusing `ssh-core` **Transport Sessions**.

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod transfer;

pub use client::{SftpClient, TransferOptions, TransferProgress};
pub use error::SftpError;
pub use transfer::{DEFAULT_MAX_CONCURRENT_TRANSFERS, SftpTransferManager};
