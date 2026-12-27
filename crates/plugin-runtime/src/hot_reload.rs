//! Off-UI-thread background `--plugin-hot` watcher and dynamic `~/.vard/plugins` manifest
//! discovery scanner (`docs/architecture.md` Red Line #4, `ADR-0006`).
//!
//! All disk reads, manifest validation, and SHA-256 hashing happen exclusively on the
//! `vard-plugin-hot` background OS thread. Reloaded built-in JS sources and discovered external
//! plugin metadata are delivered to the Rune UI thread over a bounded `crossbeam_channel` drained
//! via non-blocking `try_recv` during Phase 1 (`Ingest`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crossbeam_channel::{Receiver, Sender, TrySendError};

use crate::manifest::{DiscoveredPlugin, scan_all_plugin_roots};
use crate::{PluginKind, resolve_plugin_entry_path};

/// Bounded channel capacity for hot-reload and discovery events delivered to UI `Ingest`.
const HOT_RELOAD_CHANNEL_CAPACITY: usize = 16;
/// Bounded channel capacity for manual reload requests sent from the UI thread.
const MANUAL_RELOAD_TRIGGER_CAPACITY: usize = 4;

/// Reloaded built-in plugin JS source delivered from the background thread to UI `Ingest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReloadedPluginSource {
    pub kind: PluginKind,
    pub path: PathBuf,
    pub source: String,
}

/// Result of a single background scan pass (initial discovery, automatic poll, or explicit manual
/// reload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReloadScanBatch {
    pub sources: Vec<ReloadedPluginSource>,
    pub discovered_plugins: Option<Vec<DiscoveredPlugin>>,
    pub manual: bool,
    pub error: Option<String>,
}

type WakeCallback = Arc<dyn Fn() + Send + Sync + 'static>;

/// Background thread watcher for `--plugin-hot`, manual non-blocking plugin reloading, and
/// dynamic `<plugins_dir>/<id>/plugin.json` discovery.
pub struct PluginHotReloader {
    rx_batches: Receiver<ReloadScanBatch>,
    stop_flag: Arc<AtomicBool>,
    tx_stop: Sender<()>,
    tx_trigger: Sender<()>,
    waker_slot: Arc<Mutex<Option<WakeCallback>>>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for PluginHotReloader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginHotReloader")
            .field("active", &!self.stop_flag.load(Ordering::Acquire))
            .finish()
    }
}

impl PluginHotReloader {
    /// Spawns a background OS thread actively polling `watched_kinds` under `plugins_dir`.
    pub fn spawn(
        plugins_dir: PathBuf,
        watched_kinds: Vec<PluginKind>,
        poll_interval: Duration,
        initial_sources: HashMap<PluginKind, String>,
        wake: Option<WakeCallback>,
    ) -> Self {
        Self::spawn_with_mode(
            plugins_dir,
            watched_kinds,
            poll_interval,
            initial_sources,
            wake,
            true,
        )
    }

    /// Spawns a background OS thread for `plugins_dir`.
    ///
    /// When `auto_poll` is `true`, polls at `poll_interval` and also responds immediately to
    /// [`Self::trigger_manual_reload`]. When `auto_poll` is `false`, sleeps until manually
    /// triggered (zero polling overhead) so manual reload still executes strictly off the UI thread.
    pub fn spawn_with_mode(
        plugins_dir: PathBuf,
        watched_kinds: Vec<PluginKind>,
        poll_interval: Duration,
        initial_sources: HashMap<PluginKind, String>,
        wake: Option<WakeCallback>,
        auto_poll: bool,
    ) -> Self {
        Self::spawn_with_discovery(
            Some(plugins_dir),
            None,
            watched_kinds,
            poll_interval,
            initial_sources,
            wake,
            auto_poll,
        )
    }

    /// Spawns the `vard-plugin-hot` background scanner watching optional developer `plugins_dir`
    /// and/or user `user_plugins_dir` (`~/.vard/plugins`) with zero UI-thread sync I/O.
    pub fn spawn_with_discovery(
        plugins_dir: Option<PathBuf>,
        user_plugins_dir: Option<PathBuf>,
        watched_kinds: Vec<PluginKind>,
        poll_interval: Duration,
        initial_sources: HashMap<PluginKind, String>,
        wake: Option<WakeCallback>,
        auto_poll: bool,
    ) -> Self {
        let (tx_batches, rx_batches) = crossbeam_channel::bounded(HOT_RELOAD_CHANNEL_CAPACITY);
        let (tx_stop, rx_stop) = crossbeam_channel::bounded(1);
        let (tx_trigger, rx_trigger) = crossbeam_channel::bounded(MANUAL_RELOAD_TRIGGER_CAPACITY);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_for_thread = Arc::clone(&stop_flag);
        let waker_slot = Arc::new(Mutex::new(wake));
        let waker_for_thread = Arc::clone(&waker_slot);
        let interval = poll_interval.max(Duration::from_millis(10));

        let thread = thread::Builder::new()
            .name("vard-plugin-hot".to_owned())
            .spawn(move || {
                let mut last_seen = initial_sources;
                let mut last_discovered: Vec<DiscoveredPlugin> = Vec::new();

                // Perform one non-blocking initial manifest discovery scan off the UI thread so
                // installed plugins under `~/.vard/plugins` appear on startup without requiring
                // polling or manual reload.
                if !stop_for_thread.load(Ordering::Acquire) {
                    let initial_discovered =
                        scan_all_plugin_roots(plugins_dir.as_deref(), user_plugins_dir.as_deref());
                    if !initial_discovered.is_empty() {
                        let batch = ReloadScanBatch {
                            sources: Vec::new(),
                            discovered_plugins: Some(initial_discovered.clone()),
                            manual: false,
                            error: None,
                        };
                        if tx_batches.try_send(batch).is_ok() {
                            last_discovered = initial_discovered;
                            notify_waker(&waker_for_thread);
                        }
                    }
                }

                loop {
                    let force_scan = if auto_poll {
                        let tick = crossbeam_channel::after(interval);
                        crossbeam_channel::select! {
                            recv(rx_stop) -> _ => break,
                            recv(rx_trigger) -> res => {
                                if res.is_err() {
                                    break;
                                }
                                // Drain any coalesced manual triggers queued together.
                                while rx_trigger.try_recv().is_ok() {}
                                true
                            }
                            recv(tick) -> _ => false,
                        }
                    } else {
                        crossbeam_channel::select! {
                            recv(rx_stop) -> _ => break,
                            recv(rx_trigger) -> res => {
                                if res.is_err() {
                                    break;
                                }
                                while rx_trigger.try_recv().is_ok() {}
                                true
                            }
                        }
                    };
                    if stop_for_thread.load(Ordering::Acquire) {
                        break;
                    }

                    let mut batch_sources = Vec::new();
                    let mut read_error: Option<String> = None;
                    if let Some(dev_dir) = plugins_dir.as_deref() {
                        for &kind in &watched_kinds {
                            let Some(entry_path) = resolve_plugin_entry_path(dev_dir, kind) else {
                                continue;
                            };
                            match std::fs::read_to_string(&entry_path) {
                                Ok(source) => {
                                    let changed = force_scan
                                        || last_seen.get(&kind).is_none_or(|prev| prev != &source);
                                    if changed {
                                        batch_sources.push(ReloadedPluginSource {
                                            kind,
                                            path: entry_path,
                                            source,
                                        });
                                    }
                                }
                                Err(_) if force_scan && read_error.is_none() => {
                                    read_error =
                                        Some(format!("无法读取插件脚本：{}", entry_path.display()));
                                }
                                Err(_) => {}
                            }
                        }
                    }

                    let discovered =
                        scan_all_plugin_roots(plugins_dir.as_deref(), user_plugins_dir.as_deref());
                    let discovered_changed = force_scan || discovered != last_discovered;

                    if force_scan
                        && plugins_dir.is_some()
                        && batch_sources.is_empty()
                        && discovered.is_empty()
                        && read_error.is_none()
                    {
                        read_error = Some("本地插件目录中未找到可读的插件脚本。".to_owned());
                    }

                    if !batch_sources.is_empty() || discovered_changed || read_error.is_some() {
                        let delivered: Vec<(PluginKind, String)> = batch_sources
                            .iter()
                            .map(|ev| (ev.kind, ev.source.clone()))
                            .collect();
                        let next_discovered = discovered_changed.then(|| discovered.clone());
                        let batch = ReloadScanBatch {
                            sources: batch_sources,
                            discovered_plugins: next_discovered,
                            manual: force_scan,
                            error: read_error,
                        };
                        if tx_batches.try_send(batch).is_ok() {
                            for (kind, source) in delivered {
                                last_seen.insert(kind, source);
                            }
                            if discovered_changed {
                                last_discovered = discovered;
                            }
                            notify_waker(&waker_for_thread);
                        }
                    }
                }
            })
            .ok();

        Self {
            rx_batches,
            stop_flag,
            tx_stop,
            tx_trigger,
            waker_slot,
            thread,
        }
    }

    /// Signals the background loader thread to rescan plugin scripts off the UI thread without
    /// blocking. Returns `true` if a reload was accepted or is already queued.
    pub fn trigger_manual_reload(&self) -> bool {
        if self.stop_flag.load(Ordering::Acquire) {
            return false;
        }
        match self.tx_trigger.try_send(()) {
            Ok(()) | Err(TrySendError::Full(())) => true,
            Err(TrySendError::Disconnected(())) => false,
        }
    }

    /// Replaces the wake callback invoked when a background hot-reload or discovery event is
    /// enqueued.
    pub fn set_waker<W>(&self, wake: W)
    where
        W: Fn() + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.waker_slot.lock() {
            *guard = Some(Arc::new(wake));
        }
    }

    /// Non-blocking drain of all pending reload scan batches (safe for Rune UI `Ingest`).
    pub fn drain_batches_nonblocking(&self) -> Vec<ReloadScanBatch> {
        let mut out = Vec::new();
        while let Ok(batch) = self.rx_batches.try_recv() {
            out.push(batch);
        }
        out
    }

    /// Non-blocking drain of all pending reloaded plugin sources (safe for Rune UI `Ingest`).
    pub fn drain_nonblocking(&self) -> Vec<ReloadedPluginSource> {
        self.drain_batches_nonblocking()
            .into_iter()
            .flat_map(|b| b.sources)
            .collect()
    }
}

fn notify_waker(waker_slot: &Arc<Mutex<Option<WakeCallback>>>) {
    if let Ok(guard) = waker_slot.lock()
        && let Some(waker) = guard.as_ref()
    {
        waker();
    }
}

impl Drop for PluginHotReloader {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = self.tx_stop.try_send(());
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn full_reload_channel_retries_latest_source_on_next_poll_instead_of_dropping() {
        let temp = tempfile::tempdir().expect("temp plugins dir");
        let dir = temp.path().join("auto-expect");
        std::fs::create_dir_all(&dir).expect("create auto-expect dir");
        let entry = dir.join("index.js");
        std::fs::write(&entry, "// v0").expect("seed v0");

        let mut initial = HashMap::new();
        initial.insert(PluginKind::AutoExpect, "// v0".to_owned());

        let reloader = PluginHotReloader::spawn(
            temp.path().to_path_buf(),
            vec![PluginKind::AutoExpect],
            Duration::from_millis(10),
            initial,
            None,
        );

        // Saturate the bounded channel (capacity 16) without draining, then write a 17th version
        // while full so `try_send` must fail at least once before we drain.
        for version in 1..=(HOT_RELOAD_CHANNEL_CAPACITY + 2) {
            let body = format!("// v{version}");
            std::fs::write(&entry, &body).expect("write version");
            std::thread::sleep(Duration::from_millis(25));
        }

        let final_source = format!("// v{}", HOT_RELOAD_CHANNEL_CAPACITY + 2);
        let mut saw_final = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            for ev in reloader.drain_nonblocking() {
                if ev.source == final_source {
                    saw_final = true;
                }
            }
            if saw_final {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        assert!(
            saw_final,
            "hot reloader must retry and deliver `{final_source}` after a transiently full channel drains"
        );
    }
}
