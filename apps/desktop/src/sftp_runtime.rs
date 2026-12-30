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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, Environment, HostId, PaneId, SFTP_QUICK_PREVIEW_MAX_BYTES,
    SFTP_SYNC_DIFF_MAX_BYTES, SftpEditId, SftpEvent, TabId, join_remote_path,
    normalize_remote_path, parent_remote_path,
};
use parking_lot::Mutex;
use rune::Waker;
use sftp_core::{
    DEFAULT_MAX_CONCURRENT_TRANSFERS, SafeEditConfig, SafeEditManager, SftpClient, SftpError,
    SftpTransferManager, SyncPlanOptions, TransferOptions, compute_sync_plan, execute_sync_plan,
    probe_linux_shell_cwd_on_transport, spawn_startup_stale_edit_sweep, system_editor_launcher,
};
use ssh_core::{PooledTransportHandle, SessionPool, SshConnectConfig};
use tokio::sync::mpsc;

const SFTP_EVENT_QUEUE_CAPACITY: usize = 256;

#[derive(Clone)]
struct CachedHostClient {
    client: SftpClient,
    home_dir: String,
}

/// Per-**Host** async client slot so a slow handshake/subsystem open on Host A never blocks SFTP
/// operations on Host B.
type HostClientSlot = Arc<tokio::sync::Mutex<Option<CachedHostClient>>>;

/// In-flight streaming archive cancellations keyed by `(host_id, normalized_remote_path)`.
type ArchiveCancelMap = Arc<Mutex<HashMap<(HostId, String), Arc<AtomicBool>>>>;

/// Per-`(host_id, pane_id)` generation counters coalescing async terminal CWD probes.
type CwdProbeGenerationMap = Arc<Mutex<HashMap<(HostId, PaneId), Arc<AtomicU64>>>>;

struct SyncExecuteSpec {
    host_id: HostId,
    direction: app_kernel::SftpSyncDirection,
    local_root: PathBuf,
    remote_root: String,
    include_delete: bool,
    confirmed_delete_paths: Option<Vec<String>>,
    dry_run: bool,
}

/// Runtime-owned snapshot of the active sync preview plan and its explicit `prod` deletion
/// authorization. Used to re-validate deletion requests fail-closed without trusting the
/// `SftpExecuteSyncPlan` payload alone.
#[derive(Clone, Debug, Default)]
struct RuntimeSyncPreview {
    generation: u64,
    direction: app_kernel::SftpSyncDirection,
    local_root: PathBuf,
    remote_root: String,
    delete_paths: Option<Vec<String>>,
    confirmed_delete_paths: Option<Vec<String>>,
}

type SyncPreviewMap = Arc<Mutex<HashMap<HostId, RuntimeSyncPreview>>>;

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
    host_environments: Arc<Mutex<HashMap<HostId, Environment>>>,
    active_hosts: Arc<Mutex<HashSet<HostId>>>,
    clients: Arc<Mutex<HashMap<HostId, HostClientSlot>>>,
    list_generations: Arc<Mutex<HashMap<HostId, Arc<AtomicU64>>>>,
    cwd_probe_generations: CwdProbeGenerationMap,
    archive_cancels: ArchiveCancelMap,
    sync_cancels: Arc<Mutex<HashMap<HostId, Arc<AtomicBool>>>>,
    sync_previews: SyncPreviewMap,
    vault_lock_epoch: Arc<AtomicU64>,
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
            host_environments: Arc::new(Mutex::new(HashMap::new())),
            active_hosts: Arc::new(Mutex::new(HashSet::new())),
            clients: Arc::new(Mutex::new(HashMap::new())),
            list_generations: Arc::new(Mutex::new(HashMap::new())),
            cwd_probe_generations: Arc::new(Mutex::new(HashMap::new())),
            archive_cancels: Arc::new(Mutex::new(HashMap::new())),
            sync_cancels: Arc::new(Mutex::new(HashMap::new())),
            sync_previews: Arc::new(Mutex::new(HashMap::new())),
            vault_lock_epoch: Arc::new(AtomicU64::new(0)),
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
            host_environments: Arc::new(Mutex::new(HashMap::new())),
            active_hosts: Arc::new(Mutex::new(HashSet::new())),
            clients: Arc::new(Mutex::new(HashMap::new())),
            list_generations: Arc::new(Mutex::new(HashMap::new())),
            cwd_probe_generations: Arc::new(Mutex::new(HashMap::new())),
            archive_cancels: Arc::new(Mutex::new(HashMap::new())),
            sync_cancels: Arc::new(Mutex::new(HashMap::new())),
            sync_previews: Arc::new(Mutex::new(HashMap::new())),
            vault_lock_epoch: Arc::new(AtomicU64::new(0)),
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

    /// Registers the trusted **Environment** of `host_id` for runtime-side `prod` safety
    /// re-validation. Unknown hosts fail closed as `prod` for deletion authorization.
    pub fn register_host_environment(&self, host_id: HostId, environment: Environment) {
        self.host_environments.lock().insert(host_id, environment);
    }

    fn host_environment(&self, host_id: HostId) -> Environment {
        self.host_environments
            .lock()
            .get(&host_id)
            .copied()
            .unwrap_or(Environment::Prod)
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
    ///
    /// Passes `None` for the Tokio handle so directory removal runs on a detached OS thread
    /// rather than being cancelled when `DesktopSessionBridge::drop` calls `shutdown_background`.
    pub fn close_all_edit_sessions_nonblocking(&self) {
        self.safe_edit.close_all_nonblocking(None);
    }

    /// Non-blockingly cancels all in-flight sync runs, streaming archive downloads, queued or
    /// pending transfers, pending `prod` delete confirmations, and active safe-edit sessions on
    /// **Vault** lock.
    pub fn cancel_all_on_vault_lock_nonblocking(&self) {
        self.vault_lock_epoch.fetch_add(1, Ordering::AcqRel);
        self.transfer_manager.cancel_all_nonblocking();
        self.safe_edit
            .close_all_nonblocking(self.tokio_handle.as_ref());
        for flag in self.archive_cancels.lock().values() {
            flag.store(true, Ordering::Release);
        }
        for flag in self.sync_cancels.lock().values() {
            flag.store(true, Ordering::Release);
        }
        self.sync_previews.lock().clear();
        self.active_hosts.lock().clear();
        self.list_generations.lock().clear();
        self.cwd_probe_generations.lock().clear();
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
            let slot = {
                let mut map = clients.lock();
                Arc::clone(
                    map.entry(host_id)
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None))),
                )
            };
            let mut guard = slot.lock().await;
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
            match SftpClient::open_from_transport(&transport).await {
                Ok(client) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    let initial_path = client
                        .canonicalize(".")
                        .await
                        .unwrap_or_else(|_| "/".to_owned());
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    *guard = Some(CachedHostClient {
                        client: client.clone(),
                        home_dir: initial_path.clone(),
                    });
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
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    let _ = manager.resume_interrupted_for_host(&rt_inner, host_id, client);
                }
                Err(err) => {
                    drop(guard);
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.user_message(),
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
            AppCommand::SftpClearTransfers { host_id } => {
                self.transfer_manager.clear_inactive_for_host(host_id);
                true
            }
            AppCommand::SftpProbeTerminalCwd { host_id, pane_id } => {
                self.spawn_probe_terminal_cwd(host_id, pane_id)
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
                direction,
                local_root,
                remote_root,
            } => self.spawn_compute_sync_plan(host_id, direction, local_root, remote_root),
            AppCommand::SftpExecuteSyncPlan {
                host_id,
                direction,
                local_root,
                remote_root,
                include_delete,
                confirmed_delete_paths,
                dry_run,
            } => self.spawn_execute_sync_plan(SyncExecuteSpec {
                host_id,
                direction,
                local_root,
                remote_root,
                include_delete,
                confirmed_delete_paths,
                dry_run,
            }),
            AppCommand::SftpConfirmSyncDelete {
                host_id,
                local_root,
                remote_root,
                delete_paths,
            } => self.register_sync_delete_confirmation(
                host_id,
                &local_root,
                &remote_root,
                &delete_paths,
            ),
            AppCommand::SftpRevokeSyncDelete { host_id } => {
                self.revoke_sync_delete_confirmation(host_id)
            }
            AppCommand::SftpCancelSync { host_id } => {
                if let Some(flag) = self.sync_cancels.lock().get(&host_id) {
                    flag.store(true, Ordering::Release);
                }
                true
            }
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
        let gen_counter = {
            let mut map = self.list_generations.lock();
            Arc::clone(
                map.entry(host_id)
                    .or_insert_with(|| Arc::new(AtomicU64::new(0))),
            )
        };
        let my_gen = gen_counter.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let result = async {
                let (client, home_dir) = get_or_open_client_with_home(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch
                    || gen_counter.load(Ordering::Acquire) != my_gen
                {
                    return Err(SftpError::Cancelled);
                }

                let trimmed = path.trim();
                let resolved_path = if trimmed.is_empty() || trimmed == "." || trimmed == "~" {
                    home_dir
                } else if let Some(rest) = trimmed.strip_prefix("~/") {
                    join_remote_path(&home_dir, rest)
                } else {
                    normalize_remote_path(trimmed)
                };

                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch
                    || gen_counter.load(Ordering::Acquire) != my_gen
                {
                    return Err(SftpError::Cancelled);
                }

                let entries = client.list_dir_raw(&resolved_path).await?;
                Ok::<_, SftpError>((client, resolved_path, entries))
            }
            .await;

            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch
                || gen_counter.load(Ordering::Acquire) != my_gen
            {
                return;
            }
            match result {
                Ok((client, resolved_path, mut entries)) => {
                    let has_symlinks = entries
                        .iter()
                        .any(|e| e.kind == app_kernel::SftpEntryKind::Symlink);
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::DirectoryListed {
                            host_id,
                            path: resolved_path.clone(),
                            entries: entries.clone(),
                        },
                    )
                    .await;

                    if has_symlinks
                        && vault_lock_epoch.load(Ordering::Acquire) == lock_epoch
                        && gen_counter.load(Ordering::Acquire) == my_gen
                        && client.resolve_symlinks_concurrent(&mut entries).await
                        && vault_lock_epoch.load(Ordering::Acquire) == lock_epoch
                        && gen_counter.load(Ordering::Acquire) == my_gen
                    {
                        emit_async(
                            &tx,
                            &wake,
                            SftpEvent::DirectoryListed {
                                host_id,
                                path: resolved_path,
                                entries,
                            },
                        )
                        .await;
                    }
                }
                Err(SftpError::Cancelled) => {}
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.user_message(),
                        },
                    )
                    .await;
                }
            }
        });
        true
    }

    fn spawn_probe_terminal_cwd(&self, host_id: HostId, pane_id: PaneId) -> bool {
        let Some(rt) = self.tokio_handle.clone() else {
            return false;
        };
        let Some(pool) = self.pool.clone() else {
            return false;
        };
        let Some(cfg) = self.host_configs.lock().get(&host_id).cloned() else {
            return false;
        };
        let gen_counter = {
            let mut map = self.cwd_probe_generations.lock();
            Arc::clone(
                map.entry((host_id, pane_id))
                    .or_insert_with(|| Arc::new(AtomicU64::new(0))),
            )
        };
        let my_gen = gen_counter.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch
                || gen_counter.load(Ordering::Acquire) != my_gen
            {
                return;
            }
            let Ok(transport) = pool.acquire_session(&cfg).await else {
                return;
            };
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch
                || gen_counter.load(Ordering::Acquire) != my_gen
            {
                return;
            }
            let Some(cwd) = probe_linux_shell_cwd_on_transport(&transport).await else {
                return;
            };
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch
                || gen_counter.load(Ordering::Acquire) != my_gen
            {
                return;
            }
            emit_async(
                &tx,
                &wake,
                SftpEvent::TerminalCwdProbed {
                    host_id,
                    pane_id,
                    cwd,
                },
            )
            .await;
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let target = join_remote_path(&parent_path, &name);
            let res = async {
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return Err(SftpError::Cancelled);
                }
                client.create_dir(&target).await
            }
            .await;
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let refresh_path = parent_remote_path(&new_path);
            let res = async {
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return Err(SftpError::Cancelled);
                }
                client.rename(&old_path, &new_path).await
            }
            .await;
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let refresh_path = parent_remote_path(&path);
            let res = async {
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return Err(SftpError::Cancelled);
                }
                if is_dir && recursive {
                    client.remove_dir_recursive(&path).await.map(|_| ())
                } else {
                    client.remove(&path, is_dir).await
                }
            }
            .await;
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let refresh_path = parent_remote_path(&path);
            let res = async {
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return Err(SftpError::Cancelled);
                }
                if recursive {
                    client.chmod_recursive(&path, mode).await.map(|_| ())
                } else {
                    client.chmod(&path, mode).await
                }
            }
            .await;
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            match get_or_open_client(
                &clients,
                &pool,
                &cfg,
                &tx,
                &wake,
                &vault_lock_epoch,
                lock_epoch,
            )
            .await
            {
                Ok(client) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    for local_path in local_paths {
                        if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                            return;
                        }
                        let Some(file_name) = local_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                        else {
                            continue;
                        };
                        let remote_path = join_remote_path(&remote_dir, &file_name);
                        // Detect local files vs directories asynchronously on Tokio (Red Line #4)
                        // using `symlink_metadata` so symlinks are never followed into subtrees.
                        let meta_res = tokio::fs::symlink_metadata(&local_path).await;
                        if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                            return;
                        }
                        match meta_res {
                            Ok(meta) if sftp_core::is_symlink_or_junction(&meta) => {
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
                                        message: format!(
                                            "无法读取本地路径 {file_name}：{}",
                                            SftpError::Io(err).user_message()
                                        ),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                }
                Err(err) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.user_message(),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            match get_or_open_client(
                &clients,
                &pool,
                &cfg,
                &tx,
                &wake,
                &vault_lock_epoch,
                lock_epoch,
            )
            .await
            {
                Ok(client) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    manager.enqueue_download(
                        &rt_inner,
                        client,
                        remote_path,
                        local_path,
                        TransferOptions::fresh(),
                    );
                }
                Err(err) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.user_message(),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            match get_or_open_client(
                &clients,
                &pool,
                &cfg,
                &tx,
                &wake,
                &vault_lock_epoch,
                lock_epoch,
            )
            .await
            {
                Ok(client) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    manager.enqueue_download_dir(
                        &rt_inner,
                        client,
                        remote_path,
                        local_dir,
                        TransferOptions::fresh(),
                    );
                }
                Err(err) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.user_message(),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let source_res = get_or_open_client(
                &clients,
                &pool,
                &source_cfg,
                &tx,
                &wake,
                &vault_lock_epoch,
                lock_epoch,
            )
            .await;
            let dest_res = get_or_open_client(
                &clients,
                &pool,
                &dest_cfg,
                &tx,
                &wake,
                &vault_lock_epoch,
                lock_epoch,
            )
            .await;
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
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
                            message: err.user_message(),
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
                            message: err.user_message(),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            match (
                get_or_open_client(
                    &clients,
                    &pool,
                    &source_cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await,
                get_or_open_client(
                    &clients,
                    &pool,
                    &dest_cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await,
            ) {
                (Ok(source_client), Ok(dest_client)) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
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
                                message: err.user_message(),
                            },
                        )
                        .await;
                    }
                }
                (Err(err), _) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id: source_host_id,
                            message: err.user_message(),
                        },
                    )
                    .await;
                }
                (_, Err(err)) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id: dest_host_id,
                            message: err.user_message(),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        let run_blocking = move || {
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
            let result = read_local_dir_entries(&path);
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
            let event = match result {
                Ok(entries) => SftpEvent::LocalDirectoryListed { path, entries },
                Err(err) => SftpEvent::LocalError {
                    path,
                    message: format!("无法读取本地目录：{}", SftpError::Io(err).user_message()),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            match get_or_open_client(
                &clients,
                &pool,
                &cfg,
                &tx,
                &wake,
                &vault_lock_epoch,
                lock_epoch,
            )
            .await
            {
                Ok(client) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    if let Err(err) = manager.resume_transfer(&rt_inner, transfer_id, client) {
                        emit_async(
                            &tx,
                            &wake,
                            SftpEvent::Error {
                                host_id,
                                message: err.user_message(),
                            },
                        )
                        .await;
                    }
                }
                Err(err) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::Error {
                            host_id,
                            message: err.user_message(),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let res = async {
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return Ok(());
                }
                let epoch_check = Arc::clone(&vault_lock_epoch);
                safe_edit
                    .open_edit_session_with_cancel(
                        &rt_inner,
                        client,
                        remote_path.clone(),
                        tab_id,
                        pane_id,
                        move || epoch_check.load(Ordering::Acquire) != lock_epoch,
                    )
                    .await
                    .map(|_| ())
            }
            .await;
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
            if let Err(err) = res {
                emit_async(
                    &tx,
                    &wake,
                    SftpEvent::EditError {
                        edit_id: None,
                        host_id,
                        remote_path,
                        message: err.user_message(),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            match get_or_open_client(
                &clients,
                &pool,
                &cfg,
                &tx,
                &wake,
                &vault_lock_epoch,
                lock_epoch,
            )
            .await
            {
                Ok(client) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    if force {
                        safe_edit.force_upload(&rt_inner, edit_id, client);
                    } else {
                        safe_edit.confirm_upload(&rt_inner, edit_id, client);
                    }
                }
                Err(err) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::EditError {
                            edit_id: Some(edit_id),
                            host_id,
                            remote_path: String::new(),
                            message: err.user_message(),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            match get_or_open_client(
                &clients,
                &pool,
                &cfg,
                &tx,
                &wake,
                &vault_lock_epoch,
                lock_epoch,
            )
            .await
            {
                Ok(client) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    safe_edit.reload_from_remote(&rt_inner, edit_id, client);
                }
                Err(err) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::EditError {
                            edit_id: Some(edit_id),
                            host_id,
                            remote_path: String::new(),
                            message: err.user_message(),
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
        direction: app_kernel::SftpSyncDirection,
        local_root: PathBuf,
        remote_root: String,
    ) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(host_id) else {
            return false;
        };
        let generation = {
            let mut previews = self.sync_previews.lock();
            let generation = previews
                .get(&host_id)
                .map_or(1, |preview| preview.generation.saturating_add(1));
            previews.insert(
                host_id,
                RuntimeSyncPreview {
                    generation,
                    direction,
                    local_root: local_root.clone(),
                    remote_root: remote_root.clone(),
                    delete_paths: None,
                    confirmed_delete_paths: None,
                },
            );
            generation
        };
        let clients = Arc::clone(&self.clients);
        let sync_previews = Arc::clone(&self.sync_previews);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let cancel = Arc::new(AtomicBool::new(false));
        let sync_cancels = Arc::clone(&self.sync_cancels);
        if let Some(prev) = sync_cancels.lock().insert(host_id, Arc::clone(&cancel)) {
            prev.store(true, Ordering::Release);
        }
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let res = async {
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if cancel.load(Ordering::Acquire)
                    || vault_lock_epoch.load(Ordering::Acquire) != lock_epoch
                {
                    return Err(SftpError::Cancelled);
                }
                compute_sync_plan(
                    &client,
                    &local_root,
                    &remote_root,
                    SyncPlanOptions {
                        direction,
                        ..SyncPlanOptions::default()
                    },
                    &cancel,
                )
                .await
            }
            .await;
            {
                let mut cancels = sync_cancels.lock();
                if cancels
                    .get(&host_id)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &cancel))
                {
                    cancels.remove(&host_id);
                }
            }
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
            match res {
                Ok(plan) => {
                    let current = {
                        let mut previews = sync_previews.lock();
                        match previews.get_mut(&host_id) {
                            Some(preview)
                                if preview.generation == generation
                                    && preview.direction == direction
                                    && preview.local_root == local_root
                                    && preview.remote_root == remote_root =>
                            {
                                preview.delete_paths = Some(plan.delete_paths());
                                preview.confirmed_delete_paths = None;
                                true
                            }
                            _ => false,
                        }
                    };
                    if current {
                        emit_async(&tx, &wake, SftpEvent::SyncPlanReady { host_id, plan }).await;
                    }
                }
                Err(err) => {
                    let current = sync_previews.lock().get(&host_id).is_some_and(|preview| {
                        preview.generation == generation
                            && preview.direction == direction
                            && preview.local_root == local_root
                            && preview.remote_root == remote_root
                    });
                    if current {
                        emit_async(
                            &tx,
                            &wake,
                            SftpEvent::SyncPlanFailed {
                                host_id,
                                message: format!("无法扫描同步目录：{}", err.user_message()),
                            },
                        )
                        .await;
                    }
                }
            }
        });
        true
    }

    /// Records an explicit second-step `prod --delete` confirmation only when it exactly matches
    /// the runtime-owned active preview plan's roots and delete paths.
    fn register_sync_delete_confirmation(
        &self,
        host_id: HostId,
        local_root: &PathBuf,
        remote_root: &str,
        delete_paths: &[String],
    ) -> bool {
        let mut previews = self.sync_previews.lock();
        let Some(preview) = previews.get_mut(&host_id) else {
            return false;
        };
        if preview.local_root != *local_root
            || preview.remote_root != remote_root
            || preview.delete_paths.as_deref() != Some(delete_paths)
        {
            return false;
        }
        preview.confirmed_delete_paths = Some(delete_paths.to_vec());
        true
    }

    fn revoke_sync_delete_confirmation(&self, host_id: HostId) -> bool {
        let mut previews = self.sync_previews.lock();
        let Some(preview) = previews.get_mut(&host_id) else {
            return false;
        };
        preview.confirmed_delete_paths.take().is_some()
    }

    /// Runtime-side fail-closed authorization for deletion. Even if a caller forges
    /// `include_delete` / `confirmed_delete_paths` in the execute command, a `prod` (or unknown)
    /// **Host** may only delete when an explicit second-step confirmation was registered for the
    /// exact active preview plan paths, and the execute payload matches those paths exactly.
    fn authorize_sync_delete(
        &self,
        spec: &SyncExecuteSpec,
    ) -> Result<(bool, Option<Vec<String>>), String> {
        if !spec.include_delete {
            return Ok((false, None));
        }
        let host_environment = self.host_environment(spec.host_id);
        if host_environment != Environment::Prod {
            return Ok((true, spec.confirmed_delete_paths.clone()));
        }
        let mut previews = self.sync_previews.lock();
        let Some(preview) = previews.get_mut(&spec.host_id) else {
            return Err("生产环境删除缺少当前同步预览计划，已阻止执行".to_owned());
        };
        let Some(preview_paths) = preview.delete_paths.clone() else {
            return Err("生产环境同步预览计划尚未就绪，已阻止删除".to_owned());
        };
        let roots_match = preview.direction == spec.direction
            && preview.local_root == spec.local_root
            && preview.remote_root == spec.remote_root;
        if roots_match && preview_paths.is_empty() {
            if !spec
                .confirmed_delete_paths
                .as_deref()
                .is_none_or(|paths| paths.is_empty())
            {
                return Err("生产环境删除路径与当前预览计划不一致，已阻止执行".to_owned());
            }
            if !spec.dry_run {
                preview.confirmed_delete_paths = None;
            }
            return Ok((false, None));
        }
        let confirmed = preview.confirmed_delete_paths.as_deref();
        let payload_paths = spec.confirmed_delete_paths.as_deref();
        let authorized = roots_match
            && confirmed == Some(preview_paths.as_slice())
            && payload_paths == Some(preview_paths.as_slice());
        if !authorized {
            return Err(
                "生产环境删除未通过二次确认或路径与当前预览计划不一致，已阻止执行".to_owned(),
            );
        }
        if !spec.dry_run {
            preview.confirmed_delete_paths = None;
        }
        Ok((true, Some(preview_paths)))
    }

    fn spawn_execute_sync_plan(&self, spec: SyncExecuteSpec) -> bool {
        let Some((rt, pool, cfg)) = self.host_dispatch_context(spec.host_id) else {
            return false;
        };
        let (include_delete, confirmed_delete_paths) = match self.authorize_sync_delete(&spec) {
            Ok(authorized) => authorized,
            Err(message) => {
                let _ = self.tx_events.try_send(SftpEvent::SyncFailed {
                    host_id: spec.host_id,
                    message,
                });
                (self.wake)();
                return true;
            }
        };
        let SyncExecuteSpec {
            host_id,
            direction,
            local_root,
            remote_root,
            dry_run,
            ..
        } = spec;
        let clients = Arc::clone(&self.clients);
        let tx = self.tx_events.clone();
        let wake = Arc::clone(&self.wake);
        let cancel = Arc::new(AtomicBool::new(false));
        let sync_cancels = Arc::clone(&self.sync_cancels);
        if let Some(prev) = sync_cancels.lock().insert(host_id, Arc::clone(&cancel)) {
            prev.store(true, Ordering::Release);
        }
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let res = async {
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if cancel.load(Ordering::Acquire)
                    || vault_lock_epoch.load(Ordering::Acquire) != lock_epoch
                {
                    return Err(SftpError::Cancelled);
                }
                let mut plan = compute_sync_plan(
                    &client,
                    &local_root,
                    &remote_root,
                    SyncPlanOptions {
                        direction,
                        ..SyncPlanOptions::default()
                    },
                    &cancel,
                )
                .await?;
                if include_delete && let Some(allowed) = confirmed_delete_paths.as_ref() {
                    // Only delete paths explicitly listed in the approved preview, even if the
                    // target tree changed between preview and execution.
                    let allowed: HashSet<&str> = allowed.iter().map(String::as_str).collect();
                    plan.entries.retain(|entry| {
                        entry.action != app_kernel::SftpSyncAction::DeleteExtraneous
                            || allowed.contains(match direction {
                                app_kernel::SftpSyncDirection::LocalToRemote => {
                                    entry.remote_path.as_str()
                                }
                                app_kernel::SftpSyncDirection::RemoteToLocal => {
                                    entry.relative_path.as_str()
                                }
                            })
                    });
                }
                let mut last_emit = std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_millis(200))
                    .unwrap_or_else(std::time::Instant::now);
                let mut last_files_completed = u64::MAX;
                let tx_progress = tx.clone();
                let wake_progress = Arc::clone(&wake);
                let epoch_progress = Arc::clone(&vault_lock_epoch);
                execute_sync_plan(
                    &client,
                    &plan,
                    include_delete,
                    dry_run,
                    &cancel,
                    |progress| {
                        if epoch_progress.load(Ordering::Acquire) != lock_epoch {
                            return;
                        }
                        let now = std::time::Instant::now();
                        let finished_file = progress.files_completed != last_files_completed;
                        let is_done = progress.files_completed >= progress.total_files
                            && progress.bytes_transferred >= progress.total_bytes;
                        if finished_file
                            || is_done
                            || now.duration_since(last_emit)
                                >= std::time::Duration::from_millis(100)
                        {
                            last_emit = now;
                            last_files_completed = progress.files_completed;
                            let _ = tx_progress.try_send(SftpEvent::SyncProgress {
                                host_id,
                                progress: app_kernel::SftpSyncProgress {
                                    bytes_transferred: progress.bytes_transferred,
                                    total_bytes: progress.total_bytes,
                                    files_completed: progress.files_completed,
                                    total_files: progress.total_files,
                                    deleted: progress.deleted,
                                    current_file: progress.current_file,
                                },
                            });
                            (wake_progress)();
                        }
                    },
                )
                .await
            }
            .await;
            {
                let mut guard = sync_cancels.lock();
                if guard
                    .get(&host_id)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &cancel))
                {
                    guard.remove(&host_id);
                }
            }
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
            match res {
                Ok(report) => {
                    let executed_remote = !report.dry_run
                        && direction == app_kernel::SftpSyncDirection::LocalToRemote;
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
                Err(SftpError::Cancelled) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::SyncFailed {
                            host_id,
                            message: "已取消同步。".to_owned(),
                        },
                    )
                    .await;
                }
                Err(err) => {
                    emit_async(
                        &tx,
                        &wake,
                        SftpEvent::SyncFailed {
                            host_id,
                            message: format!("同步失败：{}", err.user_message()),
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let normalized = normalize_remote_path(&remote_path);
            let res = async {
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return Err(SftpError::Cancelled);
                }
                client
                    .read_file_preview(&normalized, SFTP_QUICK_PREVIEW_MAX_BYTES)
                    .await
            }
            .await;
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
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
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let res = async {
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return Err(SftpError::Cancelled);
                }
                let local_path = sftp_core::safe_join_local_relative(&local_root, &relative_path)?;
                if sftp_core::local_path_has_symlink_component(&local_root, &relative_path).await? {
                    return Err(SftpError::InvalidPath(format!(
                        "已跳过符号链接或目录联接：{relative_path}"
                    )));
                }
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return Err(SftpError::Cancelled);
                }
                let local_content = {
                    let root_for_read = local_root.clone();
                    let path_for_read = local_path.clone();
                    let rel_for_read = relative_path.clone();
                    tokio::task::spawn_blocking(move || {
                        read_local_sync_diff_bounded(&root_for_read, &path_for_read, &rel_for_read)
                    })
                    .await
                    .map_err(|err| SftpError::Io(std::io::Error::other(err.to_string())))??
                };
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return Err(SftpError::Cancelled);
                }
                let remote_path = join_remote_path(&remote_root, &relative_path);
                let remote_content = match client.symlink_metadata(&remote_path).await {
                    Ok(meta) if meta.kind == app_kernel::SftpEntryKind::File => {
                        client
                            .read_file_preview(&remote_path, SFTP_SYNC_DIFF_MAX_BYTES)
                            .await?
                            .content
                    }
                    Ok(_) => {
                        return Err(SftpError::InvalidPath(format!(
                            "已跳过远端符号链接或非常规文件：{relative_path}"
                        )));
                    }
                    Err(err) if err.is_not_found() => String::new(),
                    Err(err) => return Err(err),
                };
                Ok::<_, SftpError>((local_content, remote_content))
            }
            .await;
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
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
                            message: format!("无法加载差异预览：{}", err.user_message()),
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
        let normalized = normalize_remote_path(&remote_path);
        let cancel = Arc::new(AtomicBool::new(false));
        if let Some(prev) = self
            .archive_cancels
            .lock()
            .insert((host_id, normalized.clone()), Arc::clone(&cancel))
        {
            prev.store(true, Ordering::Release);
        }
        let cancels = Arc::clone(&self.archive_cancels);
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        rt.spawn(async move {
            let res = async {
                let client = get_or_open_client(
                    &clients,
                    &pool,
                    &cfg,
                    &tx,
                    &wake,
                    &vault_lock_epoch,
                    lock_epoch,
                )
                .await?;
                if cancel.load(Ordering::Acquire)
                    || vault_lock_epoch.load(Ordering::Acquire) != lock_epoch
                {
                    return Err(SftpError::Cancelled);
                }
                let mut last_emit = Instant::now()
                    .checked_sub(Duration::from_secs(1))
                    .unwrap_or_else(Instant::now);
                let progress_tx = tx.clone();
                let progress_wake = Arc::clone(&wake);
                let progress_epoch = Arc::clone(&vault_lock_epoch);
                let normalized_for_progress = normalized.clone();
                let local_for_progress = local_archive_path.clone();
                client
                    .download_dir_archive_streaming(
                        &normalized,
                        &local_archive_path,
                        &cancel,
                        move |progress| {
                            if progress_epoch.load(Ordering::Acquire) != lock_epoch {
                                return;
                            }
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
            {
                let mut map = cancels.lock();
                let key = (host_id, normalized.clone());
                if map.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &cancel)) {
                    map.remove(&key);
                }
            }
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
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
                            message: err.user_message(),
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
        SftpError::PreviewTooLarge { .. } | SftpError::NotText => err.user_message(),
        other => format!("无法读取远端文件：{}", other.user_message()),
    }
}

async fn get_or_open_client(
    clients: &Arc<Mutex<HashMap<HostId, HostClientSlot>>>,
    pool: &SessionPool,
    cfg: &SshConnectConfig,
    tx: &mpsc::Sender<SftpEvent>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    vault_lock_epoch: &Arc<AtomicU64>,
    lock_epoch: u64,
) -> Result<SftpClient, SftpError> {
    get_or_open_client_with_home(clients, pool, cfg, tx, wake, vault_lock_epoch, lock_epoch)
        .await
        .map(|(client, _)| client)
}

async fn get_or_open_client_with_home(
    clients: &Arc<Mutex<HashMap<HostId, HostClientSlot>>>,
    pool: &SessionPool,
    cfg: &SshConnectConfig,
    tx: &mpsc::Sender<SftpEvent>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    vault_lock_epoch: &Arc<AtomicU64>,
    lock_epoch: u64,
) -> Result<(SftpClient, String), SftpError> {
    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
        return Err(SftpError::Cancelled);
    }
    let slot = {
        let mut map = clients.lock();
        Arc::clone(
            map.entry(cfg.host_id)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None))),
        )
    };

    let mut guard = slot.lock().await;
    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
        return Err(SftpError::Cancelled);
    }
    if let Some(existing) = guard.as_ref()
        && !existing.client.is_transport_closed()
    {
        return Ok((existing.client.clone(), existing.home_dir.clone()));
    }

    let transport = pool.acquire_session(cfg).await?;
    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
        return Err(SftpError::Cancelled);
    }
    let client = SftpClient::open_from_transport(&transport).await?;
    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
        return Err(SftpError::Cancelled);
    }
    let initial_path = client
        .canonicalize(".")
        .await
        .unwrap_or_else(|_| "/".to_owned());
    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
        return Err(SftpError::Cancelled);
    }
    *guard = Some(CachedHostClient {
        client: client.clone(),
        home_dir: initial_path.clone(),
    });
    drop(guard);

    emit_async(
        tx,
        wake,
        SftpEvent::Connected {
            host_id: cfg.host_id,
            initial_path: initial_path.clone(),
        },
    )
    .await;

    Ok((client, initial_path))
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
                    message: err.user_message(),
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

fn read_local_sync_diff_bounded(
    local_root: &std::path::Path,
    local_path: &std::path::Path,
    relative_path: &str,
) -> Result<String, SftpError> {
    use std::io::Read as _;

    let (file, local_meta) = match app_kernel::fs_guard::open_regular_file_no_follow_within(
        Some(local_root),
        local_path,
    ) {
        Ok(pair) => pair,
        Err(app_kernel::fs_guard::FsGuardError::Io(err))
            if err.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(String::new());
        }
        Err(app_kernel::fs_guard::FsGuardError::SymlinkOrSpecial) => {
            return Err(SftpError::InvalidPath(format!(
                "已跳过符号链接或非常规文件：{relative_path}"
            )));
        }
        Err(app_kernel::fs_guard::FsGuardError::EscapesRoot) => {
            return Err(SftpError::InvalidPath(format!(
                "目标路径经符号链接越出允许目录：{relative_path}"
            )));
        }
        Err(app_kernel::fs_guard::FsGuardError::Io(err)) => return Err(SftpError::Io(err)),
    };
    if local_meta.len() > SFTP_SYNC_DIFF_MAX_BYTES as u64 {
        return Err(SftpError::PreviewTooLarge {
            size: local_meta.len(),
            max_bytes: SFTP_SYNC_DIFF_MAX_BYTES,
        });
    }
    let mut local_bytes = Vec::with_capacity((local_meta.len() as usize).min(64 * 1024));
    file.take(SFTP_SYNC_DIFF_MAX_BYTES as u64 + 1)
        .read_to_end(&mut local_bytes)
        .map_err(SftpError::Io)?;
    if local_bytes.len() > SFTP_SYNC_DIFF_MAX_BYTES {
        return Err(SftpError::PreviewTooLarge {
            size: local_bytes.len() as u64,
            max_bytes: SFTP_SYNC_DIFF_MAX_BYTES,
        });
    }
    if local_bytes.contains(&0) {
        return Err(SftpError::NotText);
    }
    String::from_utf8(local_bytes).map_err(|_| SftpError::NotText)
}

fn make_wake(waker_slot: Arc<Mutex<Option<Waker>>>) -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(move || {
        if let Some(waker) = waker_slot.lock().as_ref() {
            waker();
        }
    })
}
