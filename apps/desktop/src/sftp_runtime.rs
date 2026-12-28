//! Non-blocking desktop SFTP runtime bridging `sftp-core` on Tokio to the Rune GPU UI thread.
//!
//! Architecture invariants:
//! - Red Line #4: zero sync I/O, zero `block_on`, and zero `blocking_send` on the Rune UI thread;
//!   all SFTP subsystem opens, directory listings, mutations, and resumable transfers run on the
//!   background Tokio runtime and publish `SftpEvent`s over a bounded channel drained via
//!   `try_recv` during Phase 1 (`Ingest`).
//! - Multiplexing: reuses `ssh_core::SessionPool` to open SFTP **Channels** over the already
//!   authenticated **Transport Session** (zero repeat authentication).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, HostId, PaneId, SFTP_QUICK_PREVIEW_MAX_BYTES, SFTP_SYNC_DIFF_MAX_BYTES, SftpEditId,
    SftpEvent, TabId, join_remote_path, normalize_remote_path, parent_remote_path,
};
use parking_lot::Mutex;
use rune::Waker;
use sftp_core::{
    DEFAULT_MAX_CONCURRENT_TRANSFERS, SafeEditConfig, SafeEditManager, SftpClient, SftpError,
    SftpTransferManager, SyncPlanOptions, TransferOptions, compute_sync_plan, execute_sync_plan,
    spawn_startup_stale_edit_sweep, system_editor_launcher,
};
use ssh_core::{PooledTransportHandle, SessionPool, SshConnectConfig};
use tokio::sync::mpsc;

const SFTP_EVENT_QUEUE_CAPACITY: usize = 256;

/// Per-**Host** async client slot so a slow handshake/subsystem open on Host A never blocks SFTP
/// operations on Host B.
type HostClientSlot = Arc<tokio::sync::Mutex<Option<SftpClient>>>;

/// In-flight streaming archive cancellations keyed by `(host_id, normalized_remote_path)`.
type ArchiveCancelMap = Arc<Mutex<HashMap<(HostId, String), Arc<AtomicBool>>>>;

/// Manages per-**Host** multiplexed `SftpClient`s and a bounded-concurrency `SftpTransferManager`
/// off the Rune UI thread.
pub struct DesktopSftpRuntime {
    rx_events: mpsc::Receiver<SftpEvent>,
    tx_events: mpsc::Sender<SftpEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
    transfer_manager: SftpTransferManager,
    safe_edit: SafeEditManager,
    tokio_handle: Option<tokio::runtime::Handle>,
    pool: Option<SessionPool>,
    host_configs: Arc<Mutex<HashMap<HostId, SshConnectConfig>>>,
    active_hosts: Arc<Mutex<HashSet<HostId>>>,
    clients: Arc<Mutex<HashMap<HostId, HostClientSlot>>>,
    archive_cancels: ArchiveCancelMap,
}

impl DesktopSftpRuntime {
    /// Creates an inactive SFTP runtime for loopback/offline hosts (no Tokio threads spawned).
    pub fn new_disconnected(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let (tx_events, rx_events) = mpsc::channel(SFTP_EVENT_QUEUE_CAPACITY);
        let wake = make_wake(waker_slot);
        let transfer_manager = SftpTransferManager::with_event_sender(
            DEFAULT_MAX_CONCURRENT_TRANSFERS,
            tx_events.clone(),
            Arc::clone(&wake),
        );
        let safe_edit = SafeEditManager::with_event_sender(
            SafeEditConfig::default(),
            tx_events.clone(),
            Arc::clone(&wake),
        );
        Self {
            rx_events,
            tx_events,
            wake,
            transfer_manager,
            safe_edit,
            tokio_handle: None,
            pool: None,
            host_configs: Arc::new(Mutex::new(HashMap::new())),
            active_hosts: Arc::new(Mutex::new(HashSet::new())),
            clients: Arc::new(Mutex::new(HashMap::new())),
            archive_cancels: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Creates a live SFTP runtime backed by `pool` on `rt` so SFTP **Channels** reuse active
    /// **Transport Sessions** with zero repeat authentication.
    pub fn new_with_pool(
        rt: tokio::runtime::Handle,
        pool: SessionPool,
        waker_slot: Arc<Mutex<Option<Waker>>>,
    ) -> Self {
        let (tx_events, rx_events) = mpsc::channel(SFTP_EVENT_QUEUE_CAPACITY);
        let wake = make_wake(waker_slot);
        let transfer_manager = SftpTransferManager::with_event_sender(
            DEFAULT_MAX_CONCURRENT_TRANSFERS,
            tx_events.clone(),
            Arc::clone(&wake),
        );
        let safe_edit = SafeEditManager::with_event_sender(
            SafeEditConfig::default(),
            tx_events.clone(),
            Arc::clone(&wake),
        );
        Self {
            rx_events,
            tx_events,
            wake,
            transfer_manager,
            safe_edit,
            tokio_handle: Some(rt),
            pool: Some(pool),
            host_configs: Arc::new(Mutex::new(HashMap::new())),
            active_hosts: Arc::new(Mutex::new(HashSet::new())),
            clients: Arc::new(Mutex::new(HashMap::new())),
            archive_cancels: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Attaches a live Tokio runtime and shared [`SessionPool`] when the first pooled SSH
    /// connection is lazily initialized (e.g. via Host Explorer / `Cmd/Ctrl+K`).
    pub fn attach_pool(&mut self, rt: tokio::runtime::Handle, pool: SessionPool) {
        if self.tokio_handle.is_none() || self.pool.is_none() {
            self.tokio_handle = Some(rt);
            self.pool = Some(pool);
        }
    }

    /// Registers an `SshConnectConfig` so SFTP commands for `config.host_id` can acquire or reuse
    /// the pooled **Transport Session** on demand.
    pub fn register_host_config(&self, config: SshConnectConfig) {
        self.host_configs.lock().insert(config.host_id, config);
    }

    /// Returns `true` when `host_id` already has a registered `SshConnectConfig` and attached pool.
    pub fn has_host_config(&self, host_id: HostId) -> bool {
        self.tokio_handle.is_some()
            && self.pool.is_some()
            && self.host_configs.lock().contains_key(&host_id)
    }

    /// Configures the isolated safe-edit manager (e.g. custom temp root & fast watch interval in
    /// tests).
    pub fn set_safe_edit_config(&self, config: SafeEditConfig) {
        self.safe_edit.set_config(config);
    }

    /// Enables launching the OS/user local editor when remote files are opened for safe editing.
    pub fn enable_system_editor_launcher(&self) {
        let mut cfg = SafeEditConfig {
            temp_root: self.safe_edit.temp_root(),
            ..SafeEditConfig::default()
        };
        cfg.editor_launcher = Some(system_editor_launcher());
        self.safe_edit.set_config(cfg);
    }

    /// Spawns a non-blocking background sweep to remove stale edit temp directories left behind by
    /// a prior crash (Red Line #4: zero sync I/O on the Rune UI thread).
    pub fn trigger_stale_sweep(&self) {
        spawn_startup_stale_edit_sweep(self.safe_edit.temp_root());
    }

    /// Non-blockingly closes and cleans up all safe-edit sessions owned by `tab_id`.
    pub fn close_edit_sessions_for_tab(&self, tab_id: TabId) {
        self.safe_edit
            .close_sessions_for_tab_nonblocking(self.tokio_handle.as_ref(), tab_id);
    }

    /// Non-blockingly closes and cleans up all safe-edit sessions owned by `pane_id`.
    pub fn close_edit_sessions_for_pane(&self, pane_id: PaneId) {
        self.safe_edit
            .close_sessions_for_pane_nonblocking(self.tokio_handle.as_ref(), pane_id);
    }

    /// Non-blockingly closes and cleans up all safe-edit sessions during app shutdown.
    pub fn close_all_edit_sessions_nonblocking(&self) {
        self.safe_edit
            .close_all_nonblocking(self.tokio_handle.as_ref());
    }

    /// Synchronously closes and cleans up all active safe-edit sessions for an off-UI caller.
    pub fn close_all_edit_sessions_blocking(&self) {
        self.safe_edit.close_all_blocking();
    }

    /// Reopens the multiplexed SFTP subsystem **Channel** over a freshly reconnected `transport`
    /// and automatically resumes all interrupted (in-flight or failed-due-to-disconnect) transfers
    /// for `host_id` without blocking the Rune UI thread (Red Line #4).
    ///
    /// No-ops if `host_id` has neither an active SFTP session nor any resumable transfers.
    pub fn recover_host_transport(
        &self,
        host_id: HostId,
        rt: tokio::runtime::Handle,
        transport: PooledTransportHandle,
    ) -> bool {
        let was_active = self.active_hosts.lock().contains(&host_id);
        let has_pending = self
            .transfer_manager
            .has_resumable_or_active_for_host(host_id);
        if !was_active && !has_pending {
            return false;
        }

        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let manager = self.transfer_manager.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            let slot = {
                let mut map = clients.lock();
                Arc::clone(
                    map.entry(host_id)
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None))),
                )
            };
            let mut guard = slot.lock().await;
            match SftpClient::open_from_transport(&transport).await {
                Ok(client) => {
                    let initial_path = client
                        .canonicalize(".")
                        .await
                        .unwrap_or_else(|_| "/".to_owned());
                    *guard = Some(client.clone());
                    drop(guard);
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Connected {
                            host_id,
                            initial_path,
                        },
                    )
                    .await;
                    let _ = manager.resume_interrupted_for_host(&rt_inner, host_id, client);
                }
                Err(err) => {
                    drop(guard);
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    /// Non-blocking drain of all queued `SftpEvent`s for Phase 1 (`Ingest`).
    pub fn drain_events(&mut self) -> Vec<SftpEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx_events.try_recv() {
            out.push(ev);
        }
        out
    }

    /// Injects a synthetic `SftpEvent` into the bounded queue (used by integration tests).
    pub fn inject_event_for_test(&self, event: SftpEvent) {
        let _ = self.tx_events.try_send(event);
    }

    /// Emits a non-blocking SFTP error event (for example when a dual-pane peer host cannot be resolved).
    pub fn emit_error(&self, host_id: HostId, message: String) {
        let _ = self
            .tx_events
            .try_send(SftpEvent::Error { host_id, message });
        (self.wake)();
    }

    /// Non-blocking dispatch of SFTP `AppCommand`s onto the Tokio runtime during Phase 3 (`React`).
    pub fn handle_command(&mut self, cmd: AppCommand) -> bool {
        self.handle_command_with_delete(cmd, || {})
    }

    pub(crate) fn handle_command_with_delete(
        &mut self,
        cmd: AppCommand,
        on_delete: impl FnOnce() + Send + 'static,
    ) -> bool {
        match cmd {
            AppCommand::SftpNavigate { host_id, path }
            | AppCommand::SftpRefresh { host_id, path } => self.spawn_list_dir(host_id, path),
            AppCommand::SftpCreateDir {
                host_id,
                parent_path,
                name,
            } => self.spawn_create_dir(host_id, parent_path, name),
            AppCommand::SftpRename {
                host_id,
                old_path,
                new_path,
            } => self.spawn_rename(host_id, old_path, new_path),
            AppCommand::SftpDelete {
                host_id,
                path,
                is_dir,
                recursive,
            } => self.spawn_delete(host_id, path, is_dir, recursive, on_delete),
            AppCommand::SftpChmod {
                host_id,
                path,
                mode,
                recursive,
            } => self.spawn_chmod(host_id, path, mode, recursive),
            AppCommand::SftpUploadFiles {
                host_id,
                local_paths,
                remote_dir,
            } => self.spawn_uploads(host_id, local_paths, remote_dir),
            AppCommand::SftpDownloadFile {
                host_id,
                remote_path,
                local_path,
            } => self.spawn_download(host_id, remote_path, local_path),
            AppCommand::SftpDownloadDir {
                host_id,
                remote_path,
                local_dir,
            } => self.spawn_download_dir(host_id, remote_path, local_dir),
            AppCommand::SftpTransferHostToHost {
                source_host_id,
                source_path,
                dest_host_id,
                dest_path,
            } => self.spawn_host_to_host_transfer(
                source_host_id,
                source_path,
                dest_host_id,
                dest_path,
            ),
            AppCommand::SftpListLocalDir { path } => self.spawn_list_local_dir(path),
            AppCommand::SftpResumeTransfer { transfer_id } => {
                let Some(item) = self
                    .transfer_manager
                    .incomplete_transfers()
                    .into_iter()
                    .find(|t| t.id == transfer_id)
                else {
                    return false;
                };
                if item.direction == app_kernel::SftpTransferDirection::HostToHost
                    && let Some(dest_host_id) = item.peer_host_id
                {
                    self.spawn_resume_host_to_host(item.host_id, dest_host_id, transfer_id)
                } else {
                    self.spawn_resume(item.host_id, transfer_id)
                }
            }
            AppCommand::SftpCancelTransfer { transfer_id } => {
                self.transfer_manager.cancel_transfer(transfer_id)
            }
            AppCommand::SftpOpenRemoteEdit {
                host_id,
                remote_path,
                tab_id,
                pane_id,
            } => self.spawn_open_remote_edit(host_id, remote_path, tab_id, pane_id),
            AppCommand::SftpConfirmEditUpload { edit_id } => self.spawn_edit_upload(edit_id, false),
            AppCommand::SftpForceEditUpload { edit_id } => self.spawn_edit_upload(edit_id, true),
            AppCommand::SftpReloadEditFromRemote { edit_id } => self.spawn_edit_reload(edit_id),
            AppCommand::SftpCloseEditSession { edit_id } => self
                .safe_edit
                .close_edit_session_nonblocking(self.tokio_handle.as_ref(), edit_id),
            AppCommand::SftpComputeSyncPlan {
                host_id,
                local_root,
                remote_root,
            } => self.spawn_compute_sync_plan(host_id, local_root, remote_root),
            AppCommand::SftpExecuteSyncPlan {
                host_id,
                local_root,
                remote_root,
                include_delete,
                confirmed_delete_paths,
                dry_run,
            } => self.spawn_execute_sync_plan(
                host_id,
                local_root,
                remote_root,
                include_delete,
                confirmed_delete_paths,
                dry_run,
            ),
            AppCommand::SftpQuickPreview {
                host_id,
                remote_path,
            } => self.spawn_quick_preview(host_id, remote_path),
            AppCommand::SftpSyncDiff {
                host_id,
                local_root,
                remote_root,
                relative_path,
            } => self.spawn_sync_diff(host_id, local_root, remote_root, relative_path),
            AppCommand::SftpDownloadDirArchive {
                host_id,
                remote_path,
                local_archive_path,
            } => self.spawn_download_dir_archive(host_id, remote_path, local_archive_path),
            AppCommand::SftpCancelArchiveDownload {
                host_id,
                remote_path,
            } => {
                let key = (host_id, normalize_remote_path(&remote_path));
                if let Some(flag) = self.archive_cancels.lock().get(&key) {
                    flag.store(true, Ordering::Release);
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn host_dispatch_context(
        &self,
        host_id: HostId,
    ) -> Option<(tokio::runtime::Handle, SessionPool, SshConnectConfig)> {
        let rt = self.tokio_handle.clone()?;
        let pool = self.pool.clone()?;
        let cfg = self.host_configs.lock().get(&host_id)?.clone();
        self.active_hosts.lock().insert(host_id);
        Some((rt, pool, cfg))
    }

    fn spawn_list_dir(&self, host_id: HostId, path: String) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        rt.spawn(async move {
            let normalized = normalize_remote_path(&path);
            let result = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                let entries = client.list_dir(&normalized).await?;
                Ok::<_, SftpError>(entries)
            }
            .await;

            match result {
                Ok(entries) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::DirectoryListed {
                            host_id,
                            path: normalized,
                            entries,
                        },
                    )
                    .await;
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_create_dir(&self, host_id: HostId, parent_path: String, name: String) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        rt.spawn(async move {
            let target = join_remote_path(&parent_path, &name);
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                client.create_dir(&target).await
            }
            .await;
            emit_mutation_result(
                &tx,
                &wake,
                host_id,
                normalize_remote_path(&parent_path),
                res,
            )
            .await;
        });
        true
    }

    fn spawn_rename(&self, host_id: HostId, old_path: String, new_path: String) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        rt.spawn(async move {
            let refresh_path = parent_remote_path(&new_path);
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                client.rename(&old_path, &new_path).await
            }
            .await;
            emit_mutation_result(&tx, &wake, host_id, refresh_path, res).await;
        });
        true
    }

    fn spawn_delete(
        &self,
        host_id: HostId,
        path: String,
        is_dir: bool,
        recursive: bool,
        on_delete: impl FnOnce() + Send + 'static,
    ) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        rt.spawn(async move {
            let refresh_path = parent_remote_path(&path);
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                if is_dir && recursive {
                    client.remove_dir_recursive(&path).await.map(|_| ())
                } else {
                    client.remove(&path, is_dir).await
                }
            }
            .await;
            if res.is_ok() {
                on_delete();
            }
            emit_mutation_result(&tx, &wake, host_id, refresh_path, res).await;
        });
        true
    }

    fn spawn_chmod(&self, host_id: HostId, path: String, mode: u32, recursive: bool) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        rt.spawn(async move {
            let refresh_path = parent_remote_path(&path);
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                if recursive {
                    client.chmod_recursive(&path, mode).await.map(|_| ())
                } else {
                    client.chmod(&path, mode).await
                }
            }
            .await;
            emit_mutation_result(&tx, &wake, host_id, refresh_path, res).await;
        });
        true
    }

    fn spawn_uploads(
        &self,
        host_id: HostId,
        local_paths: Vec<PathBuf>,
        remote_dir: String,
    ) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let manager = self.transfer_manager.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            match get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await {
                Ok(client) => {
                    for local_path in local_paths {
                        let Some(file_name) = local_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                        else {
                            continue;
                        };
                        let remote_path = join_remote_path(&remote_dir, &file_name);
                        // Detect local files vs directories asynchronously on Tokio (Red Line #4)
                        // using `symlink_metadata` so symlinks are never followed into subtrees.
                        match tokio::fs::symlink_metadata(&local_path).await {
                            Ok(meta) if meta.file_type().is_symlink() => {
                                emit_async(
                                    &tx,
                                    &wake,
                                    SftpEvent::Error {
                                        host_id,
                                        message: format!(
                                            "已跳过符号链接，不支持上传符号链接：{file_name}"
                                        ),
                                    },
                                )
                                .await;
                            }
                            Ok(meta) if meta.is_dir() => {
                                manager.enqueue_upload_dir(
                                    &rt_inner,
                                    client.clone(),
                                    local_path,
                                    remote_path,
                                    TransferOptions::fresh(),
                                );
                            }
                            Ok(meta) if meta.is_file() => {
                                manager.enqueue_upload(
                                    &rt_inner,
                                    client.clone(),
                                    local_path,
                                    remote_path,
                                    TransferOptions::fresh(),
                                );
                            }
                            Ok(_) => {
                                emit_async(
                                    &tx,
                                    &wake,
                                    SftpEvent::Error {
                                        host_id,
                                        message: format!("不支持上传该本地条目类型：{file_name}"),
                                    },
                                )
                                .await;
                            }
                            Err(err) => {
                                emit_async(
                                    &tx,
                                    &wake,
                                    SftpEvent::Error {
                                        host_id,
                                        message: format!("无法读取本地路径 {file_name}：{err}"),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_download(&self, host_id: HostId, remote_path: String, local_path: PathBuf) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let manager = self.transfer_manager.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            match get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await {
                Ok(client) => {
                    manager.enqueue_download(
                        &rt_inner,
                        client,
                        remote_path,
                        local_path,
                        TransferOptions::fresh(),
                    );
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_download_dir(&self, host_id: HostId, remote_path: String, local_dir: PathBuf) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let manager = self.transfer_manager.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            match get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await {
                Ok(client) => {
                    manager.enqueue_download_dir(
                        &rt_inner,
                        client,
                        remote_path,
                        local_dir,
                        TransferOptions::fresh(),
                    );
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_host_to_host_transfer(
        &self,
        source_host_id: HostId,
        source_path: String,
        dest_host_id: HostId,
        dest_path: String,
    ) -> bool {
        let Some((rt, pool, source_cfg)) = self.host_dispatch_context(source_host_id) else {
            return false;
        };
        let Some((_rt2, _pool2, dest_cfg)) = self.host_dispatch_context(dest_host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let manager = self.transfer_manager.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            let source_res = get_or_open_client(&clients, &pool, &source_cfg, &tx, &wake).await;
            let dest_res = get_or_open_client(&clients, &pool, &dest_cfg, &tx, &wake).await;
            match (source_res, dest_res) {
                (Ok(source_client), Ok(dest_client)) => {
                    manager.enqueue_remote_to_remote(
                        &rt_inner,
                        source_client,
                        source_path,
                        dest_client,
                        dest_path,
                        TransferOptions::fresh(),
                    );
                }
                (Err(err), _) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id: source_host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
                (_, Err(err)) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id: dest_host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_resume_host_to_host(
        &self,
        source_host_id: HostId,
        dest_host_id: HostId,
        transfer_id: app_kernel::SftpTransferId,
    ) -> bool {
        let Some((rt, pool, source_cfg)) = self.host_dispatch_context(source_host_id) else {
            return false;
        };
        let Some((_rt2, _pool2, dest_cfg)) = self.host_dispatch_context(dest_host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let manager = self.transfer_manager.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            match (
                get_or_open_client(&clients, &pool, &source_cfg, &tx, &wake).await,
                get_or_open_client(&clients, &pool, &dest_cfg, &tx, &wake).await,
            ) {
                (Ok(source_client), Ok(dest_client)) => {
                    if let Err(err) = manager.resume_remote_to_remote_transfer(
                        &rt_inner,
                        transfer_id,
                        source_client,
                        dest_client,
                    ) {
                        emit_async(
                            &tx,
                            &wake,
                            SftpEvent::Error {
                                host_id: source_host_id,
                                message: err.to_string(),
                            },
                        )
                        .await;
                    }
                }
                (Err(err), _) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id: source_host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
                (_, Err(err)) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id: dest_host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_list_local_dir(&self, path: PathBuf) -> bool {
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let run_blocking = move || {
            let result = read_local_dir_entries(&path);
            let event = match result {
                Ok(entries) => SftpEvent::LocalDirectoryListed { path, entries },
                Err(err) => SftpEvent::LocalError {
                    path,
                    message: format!("无法读取本地目录：{err}"),
                },
            };
            let _ = tx.try_send(event);
            (wake)();
        };
        if let Some(rt) = &self.tokio_handle {
            rt.spawn_blocking(run_blocking);
            true
        } else {
            std::thread::Builder::new()
                .name("vard-sftp-local-ls".into())
                .spawn(run_blocking)
                .is_ok()
        }
    }

    fn spawn_resume(&self, host_id: HostId, transfer_id: app_kernel::SftpTransferId) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let manager = self.transfer_manager.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            match get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await {
                Ok(client) => {
                    if let Err(err) = manager.resume_transfer(&rt_inner, transfer_id, client) {
                        emit_async(
                            &tx,
                            &wake,
                            SftpEvent::Error {
                                host_id,
                                message: err.to_string(),
                            },
                        )
                        .await;
                    }
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_open_remote_edit(
        &self,
        host_id: HostId,
        remote_path: String,
        tab_id: Option<TabId>,
        pane_id: Option<PaneId>,
    ) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let safe_edit = self.safe_edit.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                safe_edit
                    .open_edit_session(&rt_inner, client, remote_path.clone(), tab_id, pane_id)
                    .await
            }
            .await;
            if let Err(err) = res {
                emit_async(
                    &tx,
                    &wake,
                    SftpEvent::EditError {
                        edit_id: None,
                        host_id,
                        remote_path,
                        message: err.to_string(),
                    },
                )
                .await;
            }
        });
        true
    }

    fn spawn_edit_upload(&self, edit_id: SftpEditId, force: bool) -> bool {
        let Some(host_id) = self.safe_edit.session_host_id(edit_id) else {
            return false;
        };
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let safe_edit = self.safe_edit.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            match get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await {
                Ok(client) => {
                    if force {
                        safe_edit.force_upload(&rt_inner, edit_id, client);
                    } else {
                        safe_edit.confirm_upload(&rt_inner, edit_id, client);
                    }
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::EditError {
                            edit_id: Some(edit_id),
                            host_id,
                            remote_path: String::new(),
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_edit_reload(&self, edit_id: SftpEditId) -> bool {
        let Some(host_id) = self.safe_edit.session_host_id(edit_id) else {
            return false;
        };
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let safe_edit = self.safe_edit.clone();
        let rt_inner = rt.clone();
        rt.spawn(async move {
            match get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await {
                Ok(client) => {
                    safe_edit.reload_from_remote(&rt_inner, edit_id, client);
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::EditError {
                            edit_id: Some(edit_id),
                            host_id,
                            remote_path: String::new(),
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_compute_sync_plan(
        &self,
        host_id: HostId,
        local_root: PathBuf,
        remote_root: String,
    ) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        rt.spawn(async move {
            let cancel = AtomicBool::new(false);
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                compute_sync_plan(
                    &client,
                    &local_root,
                    &remote_root,
                    SyncPlanOptions::default(),
                    &cancel,
                )
                .await
            }
            .await;
            match res {
                Ok(plan) => {
                    emit_async(&tx, &wake, SftpEvent::SyncPlanReady { host_id, plan }).await;
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::SyncPlanFailed {
                            host_id,
                            message: format!("无法扫描同步目录：{err}"),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_execute_sync_plan(
        &self,
        host_id: HostId,
        local_root: PathBuf,
        remote_root: String,
        include_delete: bool,
        confirmed_delete_paths: Option<Vec<String>>,
        dry_run: bool,
    ) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        rt.spawn(async move {
            let cancel = AtomicBool::new(false);
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                let mut plan = compute_sync_plan(
                    &client,
                    &local_root,
                    &remote_root,
                    SyncPlanOptions::default(),
                    &cancel,
                )
                .await?;
                if include_delete && let Some(allowed) = confirmed_delete_paths.as_ref() {
                    // Only delete paths explicitly listed in the approved preview, even if the
                    // remote tree changed between preview and execution.
                    let allowed: HashSet<&str> = allowed.iter().map(String::as_str).collect();
                    plan.entries.retain(|entry| {
                        entry.action != app_kernel::SftpSyncAction::DeleteExtraneous
                            || allowed.contains(entry.remote_path.as_str())
                    });
                }
                execute_sync_plan(
                    &client,
                    &plan,
                    include_delete,
                    dry_run,
                    &cancel,
                    |_progress| {},
                )
                .await
            }
            .await;
            match res {
                Ok(report) => {
                    let executed_remote = !report.dry_run;
                    emit_async(&tx, &wake, SftpEvent::SyncExecuted { host_id, report }).await;
                    if executed_remote {
                        emit_async(
                            &tx,
                            &wake,
                            SftpEvent::MutationCompleted {
                                host_id,
                                refresh_path: normalize_remote_path(&remote_root),
                            },
                        )
                        .await;
                    }
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::SyncFailed {
                            host_id,
                            message: format!("同步失败：{err}"),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_quick_preview(&self, host_id: HostId, remote_path: String) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        rt.spawn(async move {
            let normalized = normalize_remote_path(&remote_path);
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                client
                    .read_file_preview(&normalized, SFTP_QUICK_PREVIEW_MAX_BYTES)
                    .await
            }
            .await;
            match res {
                Ok(preview) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::PreviewReady {
                            host_id,
                            remote_path: normalized,
                            content: preview.content,
                            byte_len: preview.byte_len,
                        },
                    )
                    .await;
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::PreviewFailed {
                            host_id,
                            remote_path: normalized,
                            message: preview_error_message(&err),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_sync_diff(
        &self,
        host_id: HostId,
        local_root: PathBuf,
        remote_root: String,
        relative_path: String,
    ) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        rt.spawn(async move {
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                let local_path = relative_path
                    .split('/')
                    .fold(local_root.clone(), |acc, seg| acc.join(seg));
                let local_meta = tokio::fs::metadata(&local_path).await?;
                if local_meta.len() > SFTP_SYNC_DIFF_MAX_BYTES as u64 {
                    return Err(SftpError::PreviewTooLarge {
                        size: local_meta.len(),
                        max_bytes: SFTP_SYNC_DIFF_MAX_BYTES,
                    });
                }
                let local_bytes = tokio::fs::read(&local_path).await?;
                let local_content =
                    String::from_utf8(local_bytes).map_err(|_| SftpError::NotText)?;
                let remote_path = join_remote_path(&remote_root, &relative_path);
                let remote_content = match client.symlink_metadata(&remote_path).await {
                    Ok(meta) if meta.kind == app_kernel::SftpEntryKind::File => {
                        client
                            .read_file_preview(&remote_path, SFTP_SYNC_DIFF_MAX_BYTES)
                            .await?
                            .content
                    }
                    Ok(_) => String::new(),
                    Err(_) => String::new(),
                };
                Ok::<_, SftpError>((local_content, remote_content))
            }
            .await;
            match res {
                Ok((local_content, remote_content)) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::SyncDiffReady {
                            host_id,
                            relative_path,
                            local_content,
                            remote_content,
                        },
                    )
                    .await;
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::SyncDiffFailed {
                            host_id,
                            relative_path,
                            message: format!("无法加载差异预览：{}", preview_error_message(&err)),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_download_dir_archive(
        &self,
        host_id: HostId,
        remote_path: String,
        local_archive_path: PathBuf,
    ) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let cancels = Arc::clone(&self.archive_cancels);
        rt.spawn(async move {
            let normalized = normalize_remote_path(&remote_path);
            let cancel = Arc::new(AtomicBool::new(false));
            cancels
                .lock()
                .insert((host_id, normalized.clone()), Arc::clone(&cancel));
            let res = async {
                let client = get_or_open_client(&clients, &pool, &cfg, &tx, &wake).await?;
                let mut last_emit = Instant::now() - Duration::from_secs(1);
                let progress_tx = tx.clone();
                let progress_wake = Arc::clone(&wake);
                let normalized_for_progress = normalized.clone();
                let local_for_progress = local_archive_path.clone();
                client
                    .download_dir_archive_streaming(
                        &normalized,
                        &local_archive_path,
                        &cancel,
                        move |progress| {
                            let now = Instant::now();
                            if now.duration_since(last_emit) < Duration::from_millis(50) {
                                return;
                            }
                            last_emit = now;
                            let _ = progress_tx.try_send(SftpEvent::ArchiveProgress {
                                host_id,
                                remote_path: normalized_for_progress.clone(),
                                local_path: local_for_progress.clone(),
                                bytes_transferred: progress.bytes_transferred,
                                used_fallback: progress.used_fallback,
                            });
                            (progress_wake)();
                        },
                    )
                    .await
            }
            .await;
            cancels.lock().remove(&(host_id, normalized.clone()));
            match res {
                Ok(result) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::ArchiveCompleted {
                            host_id,
                            remote_path: normalized,
                            local_path: result.local_path,
                            used_fallback: result.used_fallback,
                            bytes_written: result.bytes_written,
                            files_completed: result.files_completed,
                        },
                    )
                    .await;
                }
                Err(SftpError::Cancelled) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::ArchiveFailed {
                            host_id,
                            remote_path: normalized,
                            message: "已取消下载".to_owned(),
                        },
                    )
                    .await;
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::ArchiveFailed {
                            host_id,
                            remote_path: normalized,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }
}

fn preview_error_message(err: &SftpError) -> String {
    match err {
        SftpError::PreviewTooLarge { size, max_bytes } => format!(
            "文件过大（{size} 字节），超过预览上限 {} KiB",
            max_bytes / 1024
        ),
        SftpError::NotText => "该文件不是可预览的文本文件".to_owned(),
        other => format!("无法读取远端文件：{other}"),
    }
}

async fn get_or_open_client(
    clients: &Arc<Mutex<HashMap<HostId, HostClientSlot>>>,
    pool: &SessionPool,
    cfg: &SshConnectConfig,
    tx: &mpsc::Sender<SftpEvent>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Result<SftpClient, SftpError> {
    let slot = {
        let mut map = clients.lock();
        Arc::clone(
            map.entry(cfg.host_id)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None))),
        )
    };

    let mut guard = slot.lock().await;
    if let Some(existing) = guard.as_ref()
        && !existing.is_transport_closed()
    {
        return Ok(existing.clone());
    }

    let transport = pool.acquire_session(cfg).await?;
    let client = SftpClient::open_from_transport(&transport).await?;
    let initial_path = client
        .canonicalize(".")
        .await
        .unwrap_or_else(|_| "/".to_owned());
    *guard = Some(client.clone());
    drop(guard);

    emit_async(
        tx,
        wake,
        SftpEvent::Connected {
            host_id: cfg.host_id,
            initial_path,
        },
    )
    .await;

    Ok(client)
}

async fn emit_mutation_result(
    tx: &mpsc::Sender<SftpEvent>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    host_id: HostId,
    refresh_path: String,
    res: Result<(), SftpError>,
) {
    match res {
        Ok(()) => {
            emit_async(
                tx,
                wake,
                SftpEvent::MutationCompleted {
                    host_id,
                    refresh_path,
                },
            )
            .await;
        }
        Err(err) => {
            emit_async(
                tx,
                wake,
                SftpEvent::Error {
                    host_id,
                    message: err.to_string(),
                },
            )
            .await;
        }
    }
}

async fn emit_async(
    tx: &mpsc::Sender<SftpEvent>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    event: SftpEvent,
) {
    let _ = tx.send(event).await;
    wake();
}

fn read_local_dir_entries(path: &std::path::Path) -> std::io::Result<Vec<app_kernel::SftpEntry>> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let full_path = entry.path();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let kind = if meta.is_dir() {
            app_kernel::SftpEntryKind::Directory
        } else if meta.is_file() {
            app_kernel::SftpEntryKind::File
        } else {
            app_kernel::SftpEntryKind::Other
        };
        let modified_epoch_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        entries.push(app_kernel::SftpEntry {
            name,
            path: full_path.to_string_lossy().into_owned(),
            kind,
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified_epoch_secs,
            permissions: None,
            symlink_target: None,
            symlink_target_is_dir: None,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir().cmp(&a.is_dir()).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    Ok(entries)
}

fn make_wake(waker_slot: Arc<Mutex<Option<Waker>>>) -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(move || {
        if let Some(waker) = waker_slot.lock().as_ref() {
            waker();
        }
    })
}
