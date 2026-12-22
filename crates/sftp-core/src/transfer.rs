//! Bounded-concurrency SFTP transfer queue with non-blocking `SftpEvent` progress reporting and
//! resumable transfer tracking.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use app_kernel::{
    SftpEvent, SftpTransferDirection, SftpTransferId, SftpTransferItem, SftpTransferStatus,
    normalize_remote_path, parent_remote_path,
};
use parking_lot::Mutex;
use tokio::sync::{Semaphore, mpsc};

use crate::client::{SftpClient, TransferOptions};
use crate::error::SftpError;

/// Default maximum concurrent SFTP file transfers per manager.
pub const DEFAULT_MAX_CONCURRENT_TRANSFERS: usize = 4;
const EVENT_CHANNEL_CAPACITY: usize = 256;

struct TrackedTransfer {
    item: SftpTransferItem,
    options: TransferOptions,
    cancel: Arc<AtomicBool>,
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
            SftpTransferDirection::Upload,
            local_path,
            normalize_remote_path(&remote_path),
            options,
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
            SftpTransferDirection::Download,
            local_path,
            normalize_remote_path(&remote_path),
            options,
        )
    }

    /// Signals cancellation for a queued or running transfer without blocking.
    pub fn cancel_transfer(&self, id: SftpTransferId) -> bool {
        let maybe_item = {
            let mut map = self.inner.transfers.lock();
            if let Some(entry) = map.get_mut(&id) {
                entry.cancel.store(true, Ordering::Release);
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

    /// Re-enqueues a paused, cancelled, or failed transfer with `resume = true` using the same
    /// [`SftpTransferId`] (also reusable by reconnect recovery).
    pub fn resume_transfer(
        &self,
        rt: &tokio::runtime::Handle,
        id: SftpTransferId,
        client: SftpClient,
    ) -> Result<(), SftpError> {
        let (item, options, cancel) = {
            let mut map = self.inner.transfers.lock();
            let entry = map.get_mut(&id).ok_or(SftpError::TransferNotFound(id))?;
            if !entry.item.status.is_resumable() {
                return Err(SftpError::TransferNotResumable);
            }
            let new_cancel = Arc::new(AtomicBool::new(false));
            entry.cancel = Arc::clone(&new_cancel);
            entry.options.resume = true;
            entry.item.status = SftpTransferStatus::Queued;
            (entry.item.clone(), entry.options.clone(), new_cancel)
        };

        self.inner
            .emit_event_nonblocking(SftpEvent::TransferUpdated(item.clone()));
        self.spawn_transfer_task(rt, client, item, options, cancel);
        Ok(())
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
        direction: SftpTransferDirection,
        local_path: PathBuf,
        remote_path: String,
        options: TransferOptions,
    ) -> SftpTransferId {
        let id = SftpTransferId(self.inner.next_id.fetch_add(1, Ordering::Relaxed));
        let cancel = Arc::new(AtomicBool::new(false));
        let item = SftpTransferItem {
            id,
            host_id: client.host_id(),
            direction,
            local_path,
            remote_path,
            bytes_transferred: 0,
            total_bytes: None,
            resumed_from_offset: 0,
            status: SftpTransferStatus::Queued,
        };

        {
            let mut map = self.inner.transfers.lock();
            map.insert(
                id,
                TrackedTransfer {
                    item: item.clone(),
                    options: options.clone(),
                    cancel: Arc::clone(&cancel),
                },
            );
        }

        self.inner
            .emit_event_nonblocking(SftpEvent::TransferUpdated(item.clone()));
        self.spawn_transfer_task(rt, client, item, options, cancel);
        id
    }

    fn spawn_transfer_task(
        &self,
        rt: &tokio::runtime::Handle,
        client: SftpClient,
        initial_item: SftpTransferItem,
        options: TransferOptions,
        cancel: Arc<AtomicBool>,
    ) {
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

            inner.record_active_start();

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

            let inner_for_progress = Arc::clone(&inner);
            let cancel_for_progress = Arc::clone(&cancel);
            let id = initial_item.id;
            let on_progress = move |progress: crate::client::TransferProgress| {
                if let Some(updated) =
                    update_status_if_current(&inner_for_progress, id, &cancel_for_progress, |it| {
                        it.bytes_transferred = progress.bytes_transferred;
                        it.total_bytes = Some(progress.total_bytes);
                        it.resumed_from_offset = progress.resumed_from_offset;
                        it.status = SftpTransferStatus::Running;
                        true
                    })
                {
                    inner_for_progress.emit_event_nonblocking(SftpEvent::TransferUpdated(updated));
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
            };

            inner.record_active_end();

            let final_item = match result {
                Ok(progress) => update_status_if_current(&inner, id, &cancel, |it| {
                    it.bytes_transferred = progress.bytes_transferred;
                    it.total_bytes = Some(progress.total_bytes);
                    it.resumed_from_offset = progress.resumed_from_offset;
                    it.status = SftpTransferStatus::Completed;
                    true
                }),
                Err(SftpError::Cancelled) => update_status_if_current(&inner, id, &cancel, |it| {
                    it.status = SftpTransferStatus::Cancelled;
                    true
                }),
                Err(err) => update_status_if_current(&inner, id, &cancel, |it| {
                    it.status = SftpTransferStatus::Failed(err.to_string());
                    true
                }),
            };

            if let Some(item) = final_item {
                let completed_upload_refresh = (item.direction == SftpTransferDirection::Upload
                    && item.status == SftpTransferStatus::Completed)
                    .then(|| (item.host_id, parent_remote_path(&item.remote_path)));
                inner
                    .emit_event_async(SftpEvent::TransferUpdated(item))
                    .await;
                if let Some((host_id, refresh_path)) = completed_upload_refresh {
                    inner
                        .emit_event_async(SftpEvent::MutationCompleted {
                            host_id,
                            refresh_path,
                        })
                        .await;
                }
            }
        });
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
