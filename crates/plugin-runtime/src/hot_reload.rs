//! Off-UI-thread background `--plugin-hot` file watcher/poller (`docs/architecture.md` Red Line #4).
//!
//! All disk reads happen exclusively on the `vard-plugin-hot` background OS thread. Reloaded JS
//! sources are delivered to the Rune UI thread over a bounded `crossbeam_channel` drained via
//! non-blocking `try_recv` during Phase 1 (`Ingest`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crossbeam_channel::{Receiver, Sender};

use crate::{PluginKind, resolve_plugin_entry_path};

/// Bounded channel capacity for hot-reload events delivered to UI `Ingest`.
const HOT_RELOAD_CHANNEL_CAPACITY: usize = 16;

/// Reloaded plugin JS source delivered from the background hot-reload thread to UI `Ingest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReloadedPluginSource {
    pub kind: PluginKind,
    pub path: PathBuf,
    pub source: String,
}

type WakeCallback = Arc<dyn Fn() + Send + Sync + 'static>;

/// Background thread watcher for `--plugin-hot` zero-compile JS plugin reloading.
pub struct PluginHotReloader {
    rx_reloads: Receiver<ReloadedPluginSource>,
    stop_flag: Arc<AtomicBool>,
    tx_stop: Sender<()>,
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
    /// Spawns a background OS thread watching `watched_kinds` under `plugins_dir`.
    pub fn spawn(
        plugins_dir: PathBuf,
        watched_kinds: Vec<PluginKind>,
        poll_interval: Duration,
        initial_sources: HashMap<PluginKind, String>,
        wake: Option<WakeCallback>,
    ) -> Self {
        let (tx_reloads, rx_reloads) = crossbeam_channel::bounded(HOT_RELOAD_CHANNEL_CAPACITY);
        let (tx_stop, rx_stop) = crossbeam_channel::bounded(1);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_for_thread = Arc::clone(&stop_flag);
        let waker_slot = Arc::new(Mutex::new(wake));
        let waker_for_thread = Arc::clone(&waker_slot);
        let interval = poll_interval.max(Duration::from_millis(10));

        let thread = thread::Builder::new()
            .name("vard-plugin-hot".to_owned())
            .spawn(move || {
                let mut last_seen = initial_sources;
                loop {
                    match rx_stop.recv_timeout(interval) {
                        Ok(()) | Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                    }
                    if stop_for_thread.load(Ordering::Acquire) {
                        break;
                    }
                    for &kind in &watched_kinds {
                        let Some(entry_path) = resolve_plugin_entry_path(&plugins_dir, kind) else {
                            continue;
                        };
                        let Ok(source) = std::fs::read_to_string(&entry_path) else {
                            continue;
                        };
                        let changed = last_seen.get(&kind).is_none_or(|prev| prev != &source);
                        if !changed {
                            continue;
                        }
                        let event = ReloadedPluginSource {
                            kind,
                            path: entry_path,
                            source: source.clone(),
                        };
                        if tx_reloads.try_send(event).is_ok() {
                            last_seen.insert(kind, source);
                            if let Ok(guard) = waker_for_thread.lock()
                                && let Some(waker) = guard.as_ref()
                            {
                                waker();
                            }
                        }
                    }
                }
            })
            .ok();

        Self {
            rx_reloads,
            stop_flag,
            tx_stop,
            waker_slot,
            thread,
        }
    }

    /// Replaces the wake callback invoked when a background hot-reload event is enqueued.
    pub fn set_waker<W>(&self, wake: W)
    where
        W: Fn() + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.waker_slot.lock() {
            *guard = Some(Arc::new(wake));
        }
    }

    /// Non-blocking drain of all pending reloaded plugin sources (safe for Rune UI `Ingest`).
    pub fn drain_nonblocking(&self) -> Vec<ReloadedPluginSource> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx_reloads.try_recv() {
            out.push(ev);
        }
        out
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
