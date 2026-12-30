//! Bounded-concurrency SFTP transfer queue with non-blocking `SftpEvent` progress reporting and
//! resumable transfer tracking.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    HostId, SftpEvent, SftpTransferDirection, SftpTransferId, SftpTransferItem, SftpTransferStatus,
    normalize_remote_path, parent_remote_path,
};
use parking_lot::Mutex;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::client::{RecursiveTransferProgress, SftpClient, TransferOptions, TransferProgress};
use crate::error::SftpError;

/// Default maximum concurrent SFTP file transfers per manager.
pub const DEFAULT_MAX_CONCURRENT_TRANSFERS: usize = 4;
const EVENT_CHANNEL_CAPACITY: usize = 256;
/// Minimum interval between non-terminal chunk progress events on the bounded channel so rapid
/// chunks never starve terminal `Completed` / `Cancelled` / `Failed` events.
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(40);

struct EnqueueRequest {
    direction: SftpTransferDirection,
    local_path: PathBuf,
    remote_path: String,
    peer_client: Option<SftpClient>,
    peer_remote_path: Option<String>,
    options: TransferOptions,
    is_recursive: bool,
}

struct TrackedTransfer {
    item: SftpTransferItem,
    peer_client: Option<SftpClient>,
    options: TransferOptions,
    cancel: Arc<AtomicBool>,
    user_cancelled: bool,
    task: Option<JoinHandle<()>>,
}

struct TransferManagerInner {
    semaphore: Arc<Semaphore>,
    next_id: AtomicU64,
    active_count: AtomicUsize,
    peak_concurrent: AtomicUsize,
    transfers: Mutex<HashMap<SftpTransferId, TrackedTransfer>>,
    tx_events: mpsc::Sender<SftpEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl TransferManagerInner {
    fn emit_event_nonblocking(&self, event: SftpEvent) {
        let _ = self.tx_events.try_send(event);
        (self.wake)();
    }

    async fn emit_event_async(&self, event: SftpEvent) {
        let _ = self.tx_events.send(event).await;
        (self.wake)();
    }

    fn record_active_start(&self) {
        let now = self.active_count.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_concurrent.fetch_max(now, Ordering::SeqCst);
    }

    fn record_active_end(&self) {
        self.active_count.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Bounded-concurrency SFTP transfer queue emitting `SftpEvent`s for UI `Ingest`.
#[derive(Clone)]
pub struct SftpTransferManager {
    inner: Arc<TransferManagerInner>,
}

impl SftpTransferManager {
    /// Creates a new transfer manager with at most `max_concurrent` active transfers and a bounded
    /// `SftpEvent` channel invoking `wake` on every published event.
    pub fn new<W>(max_concurrent: usize, wake: W) -> (Self, mpsc::Receiver<SftpEvent>)
    where
        W: Fn() + Send + Sync + 'static,
    {
        let (tx_events, rx_events) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let manager = Self {
            inner: Arc::new(TransferManagerInner {
                semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
                next_id: AtomicU64::new(1),
                active_count: AtomicUsize::new(0),
                peak_concurrent: AtomicUsize::new(0),
                transfers: Mutex::new(HashMap::new()),
                tx_events,
                wake: Arc::new(wake),
            }),
        };
        (manager, rx_events)
    }

    /// Creates a transfer manager reusing an externally owned bounded `SftpEvent` sender (used by
    /// `DesktopSftpRuntime` to unify directory and transfer events into a single `Ingest` queue).
    pub fn with_event_sender(
        max_concurrent: usize,
        tx_events: mpsc::Sender<SftpEvent>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            inner: Arc::new(TransferManagerInner {
                semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
                next_id: AtomicU64::new(1),
                active_count: AtomicUsize::new(0),
                peak_concurrent: AtomicUsize::new(0),
                transfers: Mutex::new(HashMap::new()),
                tx_events,
                wake,
            }),
        }
    }

    /// Non-blocking enqueue of an upload task onto `rt`.
    pub fn enqueue_upload(
        &self,
        rt: &tokio::runtime::Handle,
        client: SftpClient,
        local_path: PathBuf,
        remote_path: String,
        options: TransferOptions,
    ) -> SftpTransferId {
        self.enqueue_transfer(
            rt,
            client,
            EnqueueRequest {
                direction: SftpTransferDirection::Upload,
                local_path,
                remote_path: normalize_remote_path(&remote_path),
                peer_client: None,
                peer_remote_path: None,
                options,
                is_recursive: false,
            },
        )
    }

    /// Non-blocking enqueue of a recursive directory upload task onto `rt`.
    pub fn enqueue_upload_dir(
        &self,
        rt: &tokio::runtime::Handle,
        client: SftpClient,
        local_dir: PathBuf,
        remote_dir: String,
        options: TransferOptions,
    ) -> SftpTransferId {
        self.enqueue_transfer(
            rt,
            client,
            EnqueueRequest {
                direction: SftpTransferDirection::Upload,
                local_path: local_dir,
                remote_path: normalize_remote_path(&remote_dir),
                peer_client: None,
                peer_remote_path: None,
                options,
                is_recursive: true,
            },
        )
    }

    /// Non-blocking enqueue of a download task onto `rt`.
    pub fn enqueue_download(
        &self,
        rt: &tokio::runtime::Handle,
        client: SftpClient,
        remote_path: String,
        local_path: PathBuf,
        options: TransferOptions,
    ) -> SftpTransferId {
        self.enqueue_transfer(
            rt,
            client,
            EnqueueRequest {
                direction: SftpTransferDirection::Download,
                local_path,
                remote_path: normalize_remote_path(&remote_path),
                peer_client: None,
                peer_remote_path: None,
                options,
                is_recursive: false,
            },
        )
    }

    /// Non-blocking enqueue of a recursive directory download task onto `rt`.
    pub fn enqueue_download_dir(
        &self,
        rt: &tokio::runtime::Handle,
        client: SftpClient,
        remote_dir: String,
        local_dir: PathBuf,
        options: TransferOptions,
    ) -> SftpTransferId {
        self.enqueue_transfer(
            rt,
            client,
            EnqueueRequest {
                direction: SftpTransferDirection::Download,
                local_path: local_dir,
                remote_path: normalize_remote_path(&remote_dir),
                peer_client: None,
                peer_remote_path: None,
                options,
                is_recursive: true,
            },
        )
    }

    /// Non-blocking enqueue of a direct Host-to-Host streaming transfer using strictly bounded
    /// in-memory chunk buffers (`<= 64 × 16 KiB`, Red Line #3) and zero local disk staging.
    pub fn enqueue_remote_to_remote(
        &self,
        rt: &tokio::runtime::Handle,
        source_client: SftpClient,
        source_path: String,
        dest_client: SftpClient,
        dest_path: String,
        options: TransferOptions,
    ) -> SftpTransferId {
        self.enqueue_transfer(
            rt,
            source_client,
            EnqueueRequest {
                direction: SftpTransferDirection::HostToHost,
                local_path: PathBuf::new(),
                remote_path: normalize_remote_path(&source_path),
                peer_client: Some(dest_client),
                peer_remote_path: Some(normalize_remote_path(&dest_path)),
                options,
                is_recursive: false,
            },
        )
    }

    /// Signals cancellation for a queued or running transfer without blocking.
    pub fn cancel_transfer(&self, id: SftpTransferId) -> bool {
        let maybe_item = {
            let mut map = self.inner.transfers.lock();
            if let Some(entry) = map.get_mut(&id) {
                entry.cancel.store(true, Ordering::Release);
                entry.user_cancelled = true;
                if entry.item.status == SftpTransferStatus::Queued {
                    entry.item.status = SftpTransferStatus::Cancelled;
                    Some(entry.item.clone())
                } else {
                    None
                }
            } else {
                return false;
            }
        };
        if let Some(item) = maybe_item {
            self.inner
                .emit_event_nonblocking(SftpEvent::TransferUpdated(item));
        }
        true
    }

    /// Signals cancellation for all queued, running, or resumable transfers without blocking
    /// (called on **Vault** lock so neither active nor reconnect-resumable transfers continue
    /// while locked).
    pub fn cancel_all_nonblocking(&self) {
        let mut aborted_tasks = Vec::new();
        {
            let mut map = self.inner.transfers.lock();
            for entry in map.values_mut() {
                entry.cancel.store(true, Ordering::Release);
                entry.user_cancelled = true;
                if entry.item.status.is_active() {
                    entry.item.status = SftpTransferStatus::Cancelled;
                    if let Some(task) = entry.task.take() {
                        aborted_tasks.push(task);
                    }
                }
            }
        }
        for task in aborted_tasks {
            task.abort();
        }
    }

    /// Removes all non-active (`Completed`, `Failed`, `Cancelled`, `Paused`) transfers belonging
    /// to `host_id` (as primary or peer host). Active (`Queued` / `Running`) transfers remain
    /// untouched so clearing the transfer list never interrupts in-flight transfers.
    pub fn clear_inactive_for_host(&self, host_id: HostId) -> usize {
        let mut map = self.inner.transfers.lock();
        let before = map.len();
        map.retain(|_, entry| {
            let matches_host =
                entry.item.host_id == host_id || entry.item.peer_host_id == Some(host_id);
            !(matches_host && !entry.item.status.is_active())
        });
        before.saturating_sub(map.len())
    }

    /// Re-enqueues a paused, cancelled, or failed transfer with `resume = true` using the same
    /// [`SftpTransferId`] (also reusable by reconnect recovery).
    pub fn resume_transfer(
        &self,
        rt: &tokio::runtime::Handle,
        id: SftpTransferId,
        client: SftpClient,
    ) -> Result<(), SftpError> {
        let (item, peer_client, options, cancel, prev_task) = {
            let mut map = self.inner.transfers.lock();
            let entry = map.get_mut(&id).ok_or(SftpError::TransferNotFound(id))?;
            if !entry.item.status.is_resumable() {
                return Err(SftpError::TransferNotResumable);
            }
            let new_cancel = Arc::new(AtomicBool::new(false));
            entry.cancel.store(true, Ordering::Release);
            entry.cancel = Arc::clone(&new_cancel);
            entry.user_cancelled = false;
            entry.options.resume = true;
            entry.item.status = SftpTransferStatus::Queued;
            let prev_task = entry.task.take();
            (
                entry.item.clone(),
                entry.peer_client.clone(),
                entry.options.clone(),
                new_cancel,
                prev_task,
            )
        };
        if let Some(prev) = prev_task {
            prev.abort();
        }

        self.inner
            .emit_event_nonblocking(SftpEvent::TransferUpdated(item.clone()));
        let handle =
            self.spawn_transfer_task(rt, client, peer_client, item, options, Arc::clone(&cancel));
        self.store_task_if_current(id, &cancel, handle);
        Ok(())
    }

    /// Resumes a paused, cancelled, or failed Host-to-Host transfer using fresh source and
    /// destination [`SftpClient`] handles while preserving its [`SftpTransferId`].
    pub fn resume_remote_to_remote_transfer(
        &self,
        rt: &tokio::runtime::Handle,
        id: SftpTransferId,
        source_client: SftpClient,
        dest_client: SftpClient,
    ) -> Result<(), SftpError> {
        let (item, options, cancel, prev_task) = {
            let mut map = self.inner.transfers.lock();
            let entry = map.get_mut(&id).ok_or(SftpError::TransferNotFound(id))?;
            if !entry.item.status.is_resumable() {
                return Err(SftpError::TransferNotResumable);
            }
            let new_cancel = Arc::new(AtomicBool::new(false));
            entry.cancel.store(true, Ordering::Release);
            entry.cancel = Arc::clone(&new_cancel);
            entry.user_cancelled = false;
            entry.options.resume = true;
            entry.peer_client = Some(dest_client.clone());
            entry.item.status = SftpTransferStatus::Queued;
            let prev_task = entry.task.take();
            (
                entry.item.clone(),
                entry.options.clone(),
                new_cancel,
                prev_task,
            )
        };
        if let Some(prev) = prev_task {
            prev.abort();
        }

        self.inner
            .emit_event_nonblocking(SftpEvent::TransferUpdated(item.clone()));
        let handle = self.spawn_transfer_task(
            rt,
            source_client,
            Some(dest_client),
            item,
            options,
            Arc::clone(&cancel),
        );
        self.store_task_if_current(id, &cancel, handle);
        Ok(())
    }

    /// Returns `true` if `host_id` has any non-completed transfer that was not explicitly cancelled
    /// by the user (and should therefore be resumed once the **Transport Session** reconnects).
    pub fn has_resumable_or_active_for_host(&self, host_id: HostId) -> bool {
        let map = self.inner.transfers.lock();
        map.values().any(|entry| {
            entry.item.host_id == host_id
                && !entry.user_cancelled
                && entry.item.status != SftpTransferStatus::Completed
        })
    }

    /// Automatically resumes all interrupted (in-flight or failed-due-to-disconnect) transfers for
    /// `host_id` onto a freshly opened post-reconnect [`SftpClient`], skipping any transfer that
    /// was explicitly cancelled by the user.
    pub fn resume_interrupted_for_host(
        &self,
        rt: &tokio::runtime::Handle,
        host_id: HostId,
        client: SftpClient,
    ) -> Vec<SftpTransferId> {
        let mut to_resume = Vec::new();
        {
            let mut map = self.inner.transfers.lock();
            let mut matching_ids: Vec<SftpTransferId> = map
                .values()
                .filter(|entry| {
                    entry.item.host_id == host_id
                        && !entry.user_cancelled
                        && entry.item.status != SftpTransferStatus::Completed
                })
                .map(|entry| entry.item.id)
                .collect();
            matching_ids.sort_by_key(|id| id.0);

            for id in matching_ids {
                if let Some(entry) = map.get_mut(&id) {
                    entry.cancel.store(true, Ordering::Release);
                    let prev_task = entry.task.take();
                    let new_cancel = Arc::new(AtomicBool::new(false));
                    entry.cancel = Arc::clone(&new_cancel);
                    entry.options.resume = true;
                    entry.item.status = SftpTransferStatus::Queued;
                    to_resume.push((
                        id,
                        entry.item.clone(),
                        entry.peer_client.clone(),
                        entry.options.clone(),
                        new_cancel,
                        prev_task,
                    ));
                }
            }
        }

        let mut resumed_ids = Vec::with_capacity(to_resume.len());
        for (id, item, peer_client, options, cancel, prev_task) in to_resume {
            if let Some(prev) = prev_task {
                prev.abort();
            }
            self.inner
                .emit_event_nonblocking(SftpEvent::TransferUpdated(item.clone()));
            let handle = self.spawn_transfer_task(
                rt,
                client.clone(),
                peer_client,
                item,
                options,
                Arc::clone(&cancel),
            );
            self.store_task_if_current(id, &cancel, handle);
            resumed_ids.push(id);
        }
        resumed_ids
    }

    /// Returns all currently incomplete (queued, running, paused, failed, or cancelled) transfers.
    pub fn incomplete_transfers(&self) -> Vec<SftpTransferItem> {
        let map = self.inner.transfers.lock();
        map.values()
            .filter(|e| e.item.status != SftpTransferStatus::Completed)
            .map(|e| e.item.clone())
            .collect()
    }

    pub fn active_transfer_count(&self) -> usize {
        self.inner.active_count.load(Ordering::SeqCst)
    }

    pub fn peak_concurrent_transfers(&self) -> usize {
        self.inner.peak_concurrent.load(Ordering::SeqCst)
    }

    fn enqueue_transfer(
        &self,
        rt: &tokio::runtime::Handle,
        client: SftpClient,
        req: EnqueueRequest,
    ) -> SftpTransferId {
        let id = SftpTransferId(self.inner.next_id.fetch_add(1, Ordering::Relaxed));
        let cancel = Arc::new(AtomicBool::new(false));
        let peer_host_id = req.peer_client.as_ref().map(SftpClient::host_id);
        let item = SftpTransferItem {
            id,
            host_id: client.host_id(),
            direction: req.direction,
            local_path: req.local_path,
            remote_path: req.remote_path,
            peer_host_id,
            peer_remote_path: req.peer_remote_path,
            bytes_transferred: 0,
            total_bytes: None,
            resumed_from_offset: 0,
            status: SftpTransferStatus::Queued,
            is_recursive: req.is_recursive,
            files_completed: 0,
            total_files: None,
            current_file: None,
        };

        {
            let mut map = self.inner.transfers.lock();
            map.insert(
                id,
                TrackedTransfer {
                    item: item.clone(),
                    peer_client: req.peer_client.clone(),
                    options: req.options.clone(),
                    cancel: Arc::clone(&cancel),
                    user_cancelled: false,
                    task: None,
                },
            );
        }

        self.inner
            .emit_event_nonblocking(SftpEvent::TransferUpdated(item.clone()));
        let handle = self.spawn_transfer_task(
            rt,
            client,
            req.peer_client,
            item,
            req.options,
            Arc::clone(&cancel),
        );
        self.store_task_if_current(id, &cancel, handle);
        id
    }

    fn store_task_if_current(
        &self,
        id: SftpTransferId,
        cancel: &Arc<AtomicBool>,
        handle: JoinHandle<()>,
    ) {
        let mut map = self.inner.transfers.lock();
        if let Some(entry) = map.get_mut(&id)
            && Arc::ptr_eq(&entry.cancel, cancel)
        {
            entry.task = Some(handle);
        } else {
            handle.abort();
        }
    }

    fn spawn_transfer_task(
        &self,
        rt: &tokio::runtime::Handle,
        client: SftpClient,
        peer_client: Option<SftpClient>,
        initial_item: SftpTransferItem,
        options: TransferOptions,
        cancel: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        let inner = Arc::clone(&self.inner);
        rt.spawn(async move {
            let Ok(_permit) = inner.semaphore.acquire().await else {
                return;
            };

            if cancel.load(Ordering::Acquire) {
                let cancelled = update_status_if_current(&inner, initial_item.id, &cancel, |it| {
                    if it.status == SftpTransferStatus::Cancelled {
                        return false;
                    }
                    it.status = SftpTransferStatus::Cancelled;
                    true
                });
                if let Some(it) = cancelled {
                    inner.emit_event_async(SftpEvent::TransferUpdated(it)).await;
                }
                return;
            }

            let _active_guard = ActiveTransferGuard::enter(&inner);

            if let Some(running) =
                update_status_if_current(&inner, initial_item.id, &cancel, |it| {
                    it.status = SftpTransferStatus::Running;
                    true
                })
            {
                inner
                    .emit_event_async(SftpEvent::TransferUpdated(running))
                    .await;
            }

            let id = initial_item.id;
            let final_item = if initial_item.is_recursive {
                let inner_for_progress = Arc::clone(&inner);
                let cancel_for_progress = Arc::clone(&cancel);
                let mut last_emit: Option<Instant> = None;
                let mut last_files_completed: u64 = u64::MAX;
                let mut last_current_file: Option<String> = None;
                let on_recursive_progress = move |progress: RecursiveTransferProgress| {
                    let should_emit = last_emit
                        .is_none_or(|t| t.elapsed() >= PROGRESS_EMIT_INTERVAL)
                        || progress.files_completed != last_files_completed
                        || progress.current_file != last_current_file
                        || progress.bytes_transferred >= progress.total_bytes;
                    if let Some(updated) = update_status_if_current(
                        &inner_for_progress,
                        id,
                        &cancel_for_progress,
                        |it| {
                            it.bytes_transferred = progress.bytes_transferred;
                            it.total_bytes = Some(progress.total_bytes);
                            it.files_completed = progress.files_completed;
                            it.total_files = Some(progress.total_files);
                            it.current_file = progress.current_file.clone();
                            it.status = SftpTransferStatus::Running;
                            true
                        },
                    ) && should_emit
                    {
                        last_emit = Some(Instant::now());
                        last_files_completed = progress.files_completed;
                        last_current_file = progress.current_file;
                        inner_for_progress
                            .emit_event_nonblocking(SftpEvent::TransferUpdated(updated));
                    }
                };

                let result = match initial_item.direction {
                    SftpTransferDirection::Upload => {
                        client
                            .upload_dir_recursive(
                                &initial_item.local_path,
                                &initial_item.remote_path,
                                options,
                                &cancel,
                                on_recursive_progress,
                            )
                            .await
                    }
                    SftpTransferDirection::Download => {
                        client
                            .download_dir_recursive(
                                &initial_item.remote_path,
                                &initial_item.local_path,
                                options,
                                &cancel,
                                on_recursive_progress,
                            )
                            .await
                    }
                    SftpTransferDirection::HostToHost => Err(SftpError::InvalidPath(
                        "暂不支持跨主机递归目录传输".to_owned(),
                    )),
                };

                drop(_active_guard);

                match result {
                    Ok(progress) => update_status_if_current(&inner, id, &cancel, |it| {
                        it.bytes_transferred = progress.bytes_transferred;
                        it.total_bytes = Some(progress.total_bytes);
                        it.files_completed = progress.files_completed;
                        it.total_files = Some(progress.total_files);
                        it.current_file = None;
                        it.status = SftpTransferStatus::Completed;
                        true
                    }),
                    Err(SftpError::Cancelled) => {
                        update_status_if_current(&inner, id, &cancel, |it| {
                            it.current_file = None;
                            it.status = SftpTransferStatus::Cancelled;
                            true
                        })
                    }
                    Err(err) => update_status_if_current(&inner, id, &cancel, |it| {
                        it.current_file = None;
                        it.status = SftpTransferStatus::Failed(err.user_message());
                        true
                    }),
                }
            } else {
                let inner_for_progress = Arc::clone(&inner);
                let cancel_for_progress = Arc::clone(&cancel);
                let mut last_emit: Option<Instant> = None;
                let on_progress = move |progress: TransferProgress| {
                    let should_emit = last_emit
                        .is_none_or(|t| t.elapsed() >= PROGRESS_EMIT_INTERVAL)
                        || progress.bytes_transferred >= progress.total_bytes;
                    if let Some(updated) = update_status_if_current(
                        &inner_for_progress,
                        id,
                        &cancel_for_progress,
                        |it| {
                            it.bytes_transferred = progress.bytes_transferred;
                            it.total_bytes = Some(progress.total_bytes);
                            it.resumed_from_offset = progress.resumed_from_offset;
                            it.status = SftpTransferStatus::Running;
                            true
                        },
                    ) && should_emit
                    {
                        last_emit = Some(Instant::now());
                        inner_for_progress
                            .emit_event_nonblocking(SftpEvent::TransferUpdated(updated));
                    }
                };

                let result = match initial_item.direction {
                    SftpTransferDirection::Upload => {
                        client
                            .upload_file_resumable(
                                &initial_item.local_path,
                                &initial_item.remote_path,
                                options,
                                &cancel,
                                on_progress,
                            )
                            .await
                    }
                    SftpTransferDirection::Download => {
                        client
                            .download_file_resumable(
                                &initial_item.remote_path,
                                &initial_item.local_path,
                                options,
                                &cancel,
                                on_progress,
                            )
                            .await
                    }
                    SftpTransferDirection::HostToHost => match (
                        peer_client.as_ref(),
                        initial_item.peer_remote_path.as_deref(),
                    ) {
                        (Some(dest_client), Some(dest_path)) => {
                            client
                                .transfer_to_remote(
                                    &initial_item.remote_path,
                                    dest_client,
                                    dest_path,
                                    options,
                                    &cancel,
                                    on_progress,
                                )
                                .await
                        }
                        _ => Err(SftpError::InvalidPath(
                            "跨主机传输缺少目标主机或远端路径".to_owned(),
                        )),
                    },
                };

                drop(_active_guard);

                match result {
                    Ok(progress) => update_status_if_current(&inner, id, &cancel, |it| {
                        it.bytes_transferred = progress.bytes_transferred;
                        it.total_bytes = Some(progress.total_bytes);
                        it.resumed_from_offset = progress.resumed_from_offset;
                        it.status = SftpTransferStatus::Completed;
                        true
                    }),
                    Err(SftpError::Cancelled) => {
                        update_status_if_current(&inner, id, &cancel, |it| {
                            it.status = SftpTransferStatus::Cancelled;
                            true
                        })
                    }
                    Err(err) => update_status_if_current(&inner, id, &cancel, |it| {
                        it.status = SftpTransferStatus::Failed(err.user_message());
                        true
                    }),
                }
            };

            if let Some(item) = final_item {
                let completed_refresh = if item.status == SftpTransferStatus::Completed {
                    match item.direction {
                        SftpTransferDirection::Upload => {
                            Some((item.host_id, parent_remote_path(&item.remote_path)))
                        }
                        SftpTransferDirection::HostToHost => {
                            item.peer_host_id.zip(item.peer_remote_path.as_deref()).map(
                                |(dest_host, dest_path)| (dest_host, parent_remote_path(dest_path)),
                            )
                        }
                        SftpTransferDirection::Download => None,
                    }
                } else {
                    None
                };
                inner
                    .emit_event_async(SftpEvent::TransferUpdated(item))
                    .await;
                if let Some((host_id, refresh_path)) = completed_refresh {
                    inner
                        .emit_event_async(SftpEvent::MutationCompleted {
                            host_id,
                            refresh_path,
                        })
                        .await;
                }
            }
        })
    }
}

struct ActiveTransferGuard {
    inner: Arc<TransferManagerInner>,
}

impl ActiveTransferGuard {
    fn enter(inner: &Arc<TransferManagerInner>) -> Self {
        inner.record_active_start();
        Self {
            inner: Arc::clone(inner),
        }
    }
}

impl Drop for ActiveTransferGuard {
    fn drop(&mut self) {
        self.inner.record_active_end();
    }
}

fn update_status_if_current(
    inner: &TransferManagerInner,
    id: SftpTransferId,
    cancel: &Arc<AtomicBool>,
    mutate: impl FnOnce(&mut SftpTransferItem) -> bool,
) -> Option<SftpTransferItem> {
    let mut map = inner.transfers.lock();
    let entry = map.get_mut(&id)?;
    // Ignore stale tasks whose cancellation token was superseded by a subsequent `resume_transfer`.
    if !Arc::ptr_eq(&entry.cancel, cancel) {
        return None;
    }
    if !mutate(&mut entry.item) {
        return None;
    }
    Some(entry.item.clone())
}
