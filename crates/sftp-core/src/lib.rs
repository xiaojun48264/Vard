//! Multiplexed SFTP subsystem client, bounded-concurrency transfer queue, and resumable file
//! transfer engine built on `russh-sftp` reusing `ssh-core` **Transport Sessions**.

#![forbid(unsafe_code)]

pub mod archive;
pub mod client;
pub mod error;
pub mod safe_edit;
pub mod sync;
pub mod transfer;

pub use archive::{
    ARCHIVE_BUFFER_CHUNKS, ARCHIVE_CHUNK_SIZE, ARCHIVE_MAX_BUFFERED_BYTES, ArchiveDownloadResult,
    ArchiveProgress,
};
pub use client::{
    BatchExecProbeOutcome, FileTypeProbeTarget, HOST_TO_HOST_BUFFER_CHUNKS,
    HOST_TO_HOST_CHUNK_SIZE, HOST_TO_HOST_MAX_BUFFERED_BYTES, HostToHostTransferMetrics,
    LINUX_SHELL_CWD_PROBE_CMD, MAX_LIST_DIR_TYPE_PROBES, REMOTE_BATCH_HEADER_PROBE_CMD,
    RecursiveTransferProgress, SFTP_FALLBACK_INITIAL_PROBES, SftpClient, TransferOptions,
    TransferProgress, parse_probed_cwd_output, probe_linux_shell_cwd_on_transport,
};
pub use error::SftpError;
pub use safe_edit::{
    DEFAULT_WATCH_INTERVAL, EditorLauncher, SafeEditConfig, SafeEditManager, SweepReport,
    default_safe_edit_root, spawn_startup_stale_edit_sweep, sweep_stale_edit_sessions,
    system_editor_launcher,
};
pub use sync::{
    SyncPlanOptions, SyncProgress, compute_sync_plan, execute_sync_plan, is_symlink_or_junction,
    local_path_has_symlink_component, safe_join_local_relative,
};
pub use transfer::{DEFAULT_MAX_CONCURRENT_TRANSFERS, SftpTransferManager};
