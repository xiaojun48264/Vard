//! Isolated local safe-edit lifecycle for remote SFTP files:
//! - Per-session private temporary directory (`0700` on Unix, user-private root on Windows) and
//!   `0600` temp files preventing predictable shared `/tmp` collisions.
//! - Baseline snapshot capture (UTF-8 preview text, SHA-256 digest, remote `mtime` & size).
//! - Non-blocking Tokio background watcher detecting local editor saves (zero UI thread I/O).
//! - Optimistic concurrency conflict guard re-checking remote `stat` (`mtime`/size) + SHA-256
//!   before upload; never silently overwrites remote concurrent edits.
//! - Explicit `reload_from_remote` and `force_upload` conflict resolution operations.
//! - Automatic temp file & directory cleanup on session close, **Tab**/**Pane** close, and `Drop`,
//!   plus crash-recovery startup stale-directory sweep (`sweep_stale_edit_sessions`).

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use app_kernel::{
    HostId, PaneId, SftpEditConflict, SftpEditId, SftpEvent, TabId, normalize_remote_path,
    parent_remote_path, sanitize_filename_with_fallback,
};
use parking_lot::Mutex;
use russh_sftp::client::error::Error as RawSftpError;
use russh_sftp::protocol::StatusCode;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::client::SftpClient;
use crate::error::SftpError;

/// Default local-file change watch cadence for active safe-edit sessions.
pub const DEFAULT_WATCH_INTERVAL: Duration = Duration::from_millis(200);
const EVENT_CHANNEL_CAPACITY: usize = 256;
const SESSION_DIR_PREFIX: &str = "session-";
const SESSION_META_FILE: &str = ".vard-edit-session.meta";

/// Process-local registry of currently active private session directories so startup stale sweeps
/// running in the same process never delete live sessions.
static LIVE_SESSION_DIRS: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Pluggable callback invoked off the UI thread to open a downloaded temp file in a local editor.
pub type EditorLauncher = Arc<dyn Fn(&Path) + Send + Sync>;

/// Configuration for [`SafeEditManager`].
#[derive(Clone)]
pub struct SafeEditConfig {
    pub temp_root: PathBuf,
    pub watch_interval: Duration,
    pub editor_launcher: Option<EditorLauncher>,
}

impl Default for SafeEditConfig {
    fn default() -> Self {
        Self {
            temp_root: default_safe_edit_root(),
            watch_interval: DEFAULT_WATCH_INTERVAL,
            editor_launcher: None,
        }
    }
}

/// Summary returned by [`sweep_stale_edit_sessions`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub removed_dirs: usize,
    pub skipped_live_dirs: usize,
}

/// Returns the default Vard-owned private root directory for remote file safe-edit sessions.
///
/// The root path is stable across process restarts (never embeds `std::process::id()`) so
/// [`sweep_stale_edit_sessions`] can locate and delete orphaned `session-{pid}-*` directories left
/// behind by a prior crashed process.
pub fn default_safe_edit_root() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            return PathBuf::from(local_app_data)
                .join("Vard")
                .join("sftp-edits");
        }
        std::env::temp_dir().join("vard-sftp-edits")
    }
    #[cfg(not(windows))]
    {
        if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
            && !runtime_dir.is_empty()
        {
            return PathBuf::from(runtime_dir).join("vard-sftp-edits");
        }
        let user_suffix = std::env::var("USER")
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var("LOGNAME").ok().filter(|v| !v.is_empty()))
            .map(|raw| {
                raw.chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty());
        match user_suffix {
            Some(user) => std::env::temp_dir().join(format!("vard-sftp-edits-{user}")),
            None => std::env::temp_dir().join("vard-sftp-edits"),
        }
    }
}

/// Builds the platform default editor command for `target` without invoking a command shell
/// (`cmd.exe` / `sh`) so untrusted filename characters can never trigger OS command injection.
pub fn build_platform_editor_command(target: &Path) -> std::process::Command {
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("explorer.exe");
        cmd.arg(target);
        cmd
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("open");
        cmd.arg(target);
        cmd
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut cmd = std::process::Command::new("xdg-open");
        cmd.arg(target);
        cmd
    }
}

/// Returns an [`EditorLauncher`] that opens the local temp file in `$VISUAL`, `$EDITOR`, or the
/// platform default editor on a detached background thread (zero UI blocking, zero shell
/// interpolation).
pub fn system_editor_launcher() -> EditorLauncher {
    Arc::new(|path: &Path| {
        let target = path.to_path_buf();
        let _ = std::thread::Builder::new()
            .name("vard-sftp-editor-launch".to_owned())
            .spawn(move || {
                if let Some(editor) = std::env::var_os("VISUAL")
                    .filter(|v| !v.is_empty())
                    .or_else(|| std::env::var_os("EDITOR").filter(|v| !v.is_empty()))
                {
                    let _ = std::process::Command::new(editor).arg(&target).spawn();
                    return;
                }
                let _ = build_platform_editor_command(&target).spawn();
            });
    })
}

/// Scans `root` for orphaned `session-*` directories left behind by a prior crash and deletes
/// them while leaving directories belonging to live processes or active sessions untouched.
pub fn sweep_stale_edit_sessions(root: &Path) -> Result<SweepReport, SftpError> {
    if !root.exists() {
        return Ok(SweepReport::default());
    }

    let mut report = SweepReport::default();
    let current_pid = std::process::id();

    for entry in fs::read_dir(root)? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(SESSION_DIR_PREFIX) || !path.is_dir() {
            continue;
        }

        if is_live_in_current_process(&path) {
            report.skipped_live_dirs += 1;
            continue;
        }

        let meta_path = path.join(SESSION_META_FILE);
        let owner_pid = fs::read_to_string(&meta_path)
            .ok()
            .and_then(|raw| parse_meta_pid(&raw));

        let is_live = match owner_pid {
            // Same PID but NOT in LIVE_SESSION_DIRS => orphaned/stale directory.
            Some(pid) if pid == current_pid => false,
            Some(pid) => is_process_alive(pid),
            // Missing or unreadable metadata file => orphaned directory.
            None => false,
        };

        if is_live {
            report.skipped_live_dirs += 1;
        } else if fs::remove_dir_all(&path).is_ok() {
            report.removed_dirs += 1;
        }
    }

    Ok(report)
}

/// Spawns a non-blocking background thread to clean up stale edit session directories at startup
/// (Red Line #4: zero sync I/O on the Rune UI thread).
pub fn spawn_startup_stale_edit_sweep(root: PathBuf) {
    let _ = std::thread::Builder::new()
        .name("vard-sftp-stale-sweep".to_owned())
        .spawn(move || {
            let _ = sweep_stale_edit_sessions(&root);
        });
}

struct ActiveEditSession {
    edit_id: SftpEditId,
    host_id: HostId,
    tab_id: Option<TabId>,
    pane_id: Option<PaneId>,
    remote_path: String,
    session_dir: PathBuf,
    canonical_session_dir: PathBuf,
    local_path: PathBuf,
    baseline_hash: String,
    baseline_mtime: Option<u64>,
    baseline_size: u64,
    last_observed_hash: String,
    suppress_watch: bool,
    stop_watch: Arc<AtomicBool>,
    watcher_handle: Option<tokio::task::JoinHandle<()>>,
}

struct SafeEditManagerInner {
    config: Mutex<SafeEditConfig>,
    next_id: AtomicU64,
    sessions: Mutex<HashMap<SftpEditId, ActiveEditSession>>,
    tx_events: mpsc::Sender<SftpEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl SafeEditManagerInner {
    fn emit_nonblocking(&self, event: SftpEvent) {
        let _ = self.tx_events.try_send(event);
        (self.wake)();
    }

    async fn emit_async(&self, event: SftpEvent) {
        let _ = self.tx_events.send(event).await;
        (self.wake)();
    }

    fn cleanup_all_blocking(&self) {
        let drained: Vec<ActiveEditSession> = {
            let mut map = self.sessions.lock();
            map.drain().map(|(_, s)| s).collect()
        };
        for mut session in drained {
            session.stop_watch.store(true, Ordering::Release);
            if let Some(handle) = session.watcher_handle.take() {
                handle.abort();
            }
            unregister_live_dir(&session.session_dir, &session.canonical_session_dir);
            let _ = fs::remove_dir_all(&session.session_dir);
        }
    }
}

impl Drop for SafeEditManagerInner {
    fn drop(&mut self) {
        self.cleanup_all_blocking();
    }
}

/// Manages isolated remote-file local safe-edit sessions, file change watching, optimistic
/// concurrency conflict checks, and guaranteed cleanup.
#[derive(Clone)]
pub struct SafeEditManager {
    inner: Arc<SafeEditManagerInner>,
}

impl SafeEditManager {
    /// Creates a new `SafeEditManager` with its own bounded `SftpEvent` channel.
    pub fn new<W>(config: SafeEditConfig, wake: W) -> (Self, mpsc::Receiver<SftpEvent>)
    where
        W: Fn() + Send + Sync + 'static,
    {
        let (tx_events, rx_events) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let mgr = Self::with_event_sender(config, tx_events, Arc::new(wake));
        (mgr, rx_events)
    }

    /// Creates a `SafeEditManager` sharing an externally owned bounded `SftpEvent` sender.
    pub fn with_event_sender(
        config: SafeEditConfig,
        tx_events: mpsc::Sender<SftpEvent>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            inner: Arc::new(SafeEditManagerInner {
                config: Mutex::new(config),
                next_id: AtomicU64::new(1),
                sessions: Mutex::new(HashMap::new()),
                tx_events,
                wake,
            }),
        }
    }

    /// Updates manager configuration (e.g. custom temp root or watch interval in tests).
    pub fn set_config(&self, config: SafeEditConfig) {
        *self.inner.config.lock() = config;
    }

    /// Returns the configured private temp root directory.
    pub fn temp_root(&self) -> PathBuf {
        self.inner.config.lock().temp_root.clone()
    }

    /// Number of currently active safe-edit sessions.
    pub fn active_session_count(&self) -> usize {
        self.inner.sessions.lock().len()
    }

    /// Returns the **Host** owning `edit_id`, if active.
    pub fn session_host_id(&self, edit_id: SftpEditId) -> Option<HostId> {
        self.inner.sessions.lock().get(&edit_id).map(|s| s.host_id)
    }

    /// Downloads `remote_path` into a newly allocated private session directory (`0700`/`0600`),
    /// captures its baseline SHA-256 hash and `mtime`/size, starts the non-blocking Tokio local
    /// file watcher, and emits `SftpEvent::EditSessionOpened`.
    pub async fn open_edit_session(
        &self,
        rt: &tokio::runtime::Handle,
        client: SftpClient,
        remote_path: String,
        tab_id: Option<TabId>,
        pane_id: Option<PaneId>,
    ) -> Result<SftpEditId, SftpError> {
        self.open_edit_session_with_cancel(rt, client, remote_path, tab_id, pane_id, || false)
            .await
    }

    /// Like [`Self::open_edit_session`], but aborts cleanly with [`SftpError::Cancelled`] before
    /// every I/O, filesystem, registration, editor-launch, and event-emission boundary whenever
    /// `is_cancelled()` returns `true` (e.g., Vault lock epoch advanced). Any private temp file
    /// created just before cancellation is scrubbed and deleted immediately.
    pub async fn open_edit_session_with_cancel<F>(
        &self,
        rt: &tokio::runtime::Handle,
        client: SftpClient,
        remote_path: String,
        tab_id: Option<TabId>,
        pane_id: Option<PaneId>,
        is_cancelled: F,
    ) -> Result<SftpEditId, SftpError>
    where
        F: Fn() -> bool,
    {
        if is_cancelled() {
            return Err(SftpError::Cancelled);
        }
        let normalized_remote = normalize_remote_path(&remote_path);
        let host_id = client.host_id();
        let edit_id = SftpEditId(self.inner.next_id.fetch_add(1, Ordering::Relaxed));

        let stat = client.stat(&normalized_remote).await?;
        if is_cancelled() {
            return Err(SftpError::Cancelled);
        }
        let baseline_bytes = client.read_file_bytes(&normalized_remote).await?;
        if is_cancelled() {
            return Err(SftpError::Cancelled);
        }
        let baseline_hash = sha256_hex(&baseline_bytes);
        let baseline_mtime = stat.modified_epoch_secs;
        let baseline_size = baseline_bytes.len() as u64;
        let baseline_content = String::from_utf8_lossy(&baseline_bytes).into_owned();

        let (temp_root, watch_interval, launcher) = {
            let cfg = self.inner.config.lock();
            (
                cfg.temp_root.clone(),
                cfg.watch_interval,
                cfg.editor_launcher.clone(),
            )
        };

        let remote_for_fs = normalized_remote.clone();
        let bytes_for_fs = baseline_bytes;
        let (session_dir, canonical_session_dir, local_path) =
            tokio::task::spawn_blocking(move || {
                create_private_session_file(&temp_root, edit_id, &remote_for_fs, &bytes_for_fs)
            })
            .await
            .map_err(|err| {
                SftpError::ChannelClosed(format!("safe edit setup task failed: {err}"))
            })??;

        if is_cancelled() {
            let dir_to_clean = session_dir;
            let file_to_clean = local_path;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = std::fs::remove_file(&file_to_clean);
                let _ = std::fs::remove_dir_all(&dir_to_clean);
            })
            .await;
            return Err(SftpError::Cancelled);
        }

        register_live_dir(&session_dir, &canonical_session_dir);

        let stop_watch = Arc::new(AtomicBool::new(false));
        let watcher_handle = spawn_local_watcher(
            rt,
            Arc::downgrade(&self.inner),
            edit_id,
            host_id,
            normalized_remote.clone(),
            local_path.clone(),
            watch_interval,
            Arc::clone(&stop_watch),
        );

        {
            let mut map = self.inner.sessions.lock();
            map.insert(
                edit_id,
                ActiveEditSession {
                    edit_id,
                    host_id,
                    tab_id,
                    pane_id,
                    remote_path: normalized_remote.clone(),
                    session_dir,
                    canonical_session_dir,
                    local_path: local_path.clone(),
                    baseline_hash: baseline_hash.clone(),
                    baseline_mtime,
                    baseline_size,
                    last_observed_hash: baseline_hash.clone(),
                    suppress_watch: false,
                    stop_watch,
                    watcher_handle: Some(watcher_handle),
                },
            );
        }

        if let Some(launch) = launcher {
            launch(&local_path);
        }

        self.inner
            .emit_async(SftpEvent::EditSessionOpened {
                edit_id,
                host_id,
                tab_id,
                pane_id,
                remote_path: normalized_remote,
                local_path,
                baseline_content,
                baseline_hash,
                baseline_mtime,
                baseline_size,
            })
            .await;

        Ok(edit_id)
    }

    /// Executes the optimistic concurrency conflict check (remote `stat` + SHA-256 hash) before
    /// uploading local changes. If the remote file changed since baseline, upload is blocked and
    /// `SftpEvent::EditConflictDetected` is emitted without touching the remote file.
    pub fn confirm_upload(
        &self,
        rt: &tokio::runtime::Handle,
        edit_id: SftpEditId,
        client: SftpClient,
    ) {
        self.spawn_upload(rt, edit_id, client, false);
    }

    /// Explicitly overrides optimistic conflict checks after user confirmation and uploads the
    /// local file contents to the remote path.
    pub fn force_upload(
        &self,
        rt: &tokio::runtime::Handle,
        edit_id: SftpEditId,
        client: SftpClient,
    ) {
        self.spawn_upload(rt, edit_id, client, true);
    }

    /// Re-downloads the current remote file content, overwrites the local temp file, refreshes the
    /// session baseline, and emits `SftpEvent::EditReloadedFromRemote`.
    pub fn reload_from_remote(
        &self,
        rt: &tokio::runtime::Handle,
        edit_id: SftpEditId,
        client: SftpClient,
    ) {
        let weak = Arc::downgrade(&self.inner);
        rt.spawn(async move {
            let Some(inner) = weak.upgrade() else {
                return;
            };
            let (host_id, remote_path, local_path) = {
                let mut map = inner.sessions.lock();
                let Some(sess) = map.get_mut(&edit_id) else {
                    return;
                };
                sess.suppress_watch = true;
                (
                    sess.host_id,
                    sess.remote_path.clone(),
                    sess.local_path.clone(),
                )
            };

            let result = async {
                let stat = client.stat(&remote_path).await?;
                let remote_bytes = client.read_file_bytes(&remote_path).await?;
                let remote_hash = sha256_hex(&remote_bytes);
                let remote_mtime = stat.modified_epoch_secs;
                let remote_size = remote_bytes.len() as u64;
                let remote_content = String::from_utf8_lossy(&remote_bytes).into_owned();

                let local_for_write = local_path.clone();
                tokio::task::spawn_blocking(move || {
                    write_private_file_contents(&local_for_write, &remote_bytes)
                })
                .await
                .map_err(|err| {
                    SftpError::ChannelClosed(format!("reload local write failed: {err}"))
                })??;

                Ok::<_, SftpError>((remote_content, remote_hash, remote_mtime, remote_size))
            }
            .await;

            match result {
                Ok((baseline_content, baseline_hash, baseline_mtime, baseline_size)) => {
                    {
                        let mut map = inner.sessions.lock();
                        if let Some(sess) = map.get_mut(&edit_id) {
                            sess.baseline_hash = baseline_hash.clone();
                            sess.baseline_mtime = baseline_mtime;
                            sess.baseline_size = baseline_size;
                            sess.last_observed_hash = baseline_hash.clone();
                            sess.suppress_watch = false;
                        }
                    }
                    inner
                        .emit_async(SftpEvent::EditReloadedFromRemote {
                            edit_id,
                            host_id,
                            remote_path,
                            baseline_content,
                            baseline_hash,
                            baseline_mtime,
                            baseline_size,
                        })
                        .await;
                }
                Err(err) => {
                    {
                        let mut map = inner.sessions.lock();
                        if let Some(sess) = map.get_mut(&edit_id) {
                            sess.suppress_watch = false;
                        }
                    }
                    inner
                        .emit_async(SftpEvent::EditError {
                            edit_id: Some(edit_id),
                            host_id,
                            remote_path,
                            message: err.user_message(),
                        })
                        .await;
                }
            }
        });
    }

    /// Closes `edit_id`, stops its file watcher, deletes its temp file and private session
    /// directory, and emits `SftpEvent::EditSessionClosed`.
    pub async fn close_edit_session(&self, edit_id: SftpEditId) -> Result<(), SftpError> {
        let session = self
            .inner
            .sessions
            .lock()
            .remove(&edit_id)
            .ok_or(SftpError::EditSessionNotFound(edit_id))?;

        let host_id = session.host_id;
        let remote_path = session.remote_path.clone();
        let session_dir = session.session_dir.clone();
        let canonical_session_dir = session.canonical_session_dir.clone();

        session.stop_watch.store(true, Ordering::Release);
        if let Some(handle) = session.watcher_handle {
            handle.abort();
        }
        unregister_live_dir(&session_dir, &canonical_session_dir);

        let dir_for_rm = session_dir.clone();
        let _ = tokio::task::spawn_blocking(move || fs::remove_dir_all(&dir_for_rm)).await;

        self.inner
            .emit_async(SftpEvent::EditSessionClosed {
                edit_id,
                host_id,
                remote_path,
            })
            .await;
        Ok(())
    }

    /// Non-blocking close for UI-thread callers (Red Line #4: offloads directory deletion to
    /// Tokio or a detached background thread).
    pub fn close_edit_session_nonblocking(
        &self,
        rt: Option<&tokio::runtime::Handle>,
        edit_id: SftpEditId,
    ) -> bool {
        let Some(session) = self.inner.sessions.lock().remove(&edit_id) else {
            return false;
        };
        self.finish_close_nonblocking(rt, session);
        true
    }

    /// Non-blockingly closes all edit sessions associated with `tab_id` (e.g. when a **Tab** is
    /// closed).
    pub fn close_sessions_for_tab_nonblocking(
        &self,
        rt: Option<&tokio::runtime::Handle>,
        tab_id: TabId,
    ) -> Vec<SftpEditId> {
        let removed = self.take_sessions_matching(|s| s.tab_id == Some(tab_id));
        let ids = removed.iter().map(|s| s.edit_id).collect();
        for session in removed {
            self.finish_close_nonblocking(rt, session);
        }
        ids
    }

    /// Non-blockingly closes all edit sessions associated with `pane_id` (e.g. when a **Pane** is
    /// closed).
    pub fn close_sessions_for_pane_nonblocking(
        &self,
        rt: Option<&tokio::runtime::Handle>,
        pane_id: PaneId,
    ) -> Vec<SftpEditId> {
        let removed = self.take_sessions_matching(|s| s.pane_id == Some(pane_id));
        let ids = removed.iter().map(|s| s.edit_id).collect();
        for session in removed {
            self.finish_close_nonblocking(rt, session);
        }
        ids
    }

    /// Non-blockingly closes and cleans up all active edit sessions.
    ///
    /// The active-session map is drained synchronously in memory, while directory deletion and
    /// event publication run on Tokio or a detached cleanup thread. This keeps UI-thread callers
    /// free of filesystem I/O.
    pub fn close_all_nonblocking(&self, rt: Option<&tokio::runtime::Handle>) -> Vec<SftpEditId> {
        let removed = self.take_sessions_matching(|_| true);
        let ids = removed.iter().map(|session| session.edit_id).collect();
        for session in removed {
            self.finish_close_nonblocking(rt, session);
        }
        ids
    }

    /// Synchronously closes and cleans up all active edit sessions (intended for app shutdown /
    /// `DesktopHost::drop` when the caller is already off the UI thread).
    pub fn close_all_blocking(&self) {
        self.inner.cleanup_all_blocking();
    }

    fn take_sessions_matching(
        &self,
        pred: impl Fn(&ActiveEditSession) -> bool,
    ) -> Vec<ActiveEditSession> {
        let mut map = self.inner.sessions.lock();
        let ids: Vec<SftpEditId> = map
            .iter()
            .filter_map(|(&id, s)| pred(s).then_some(id))
            .collect();
        ids.into_iter().filter_map(|id| map.remove(&id)).collect()
    }

    fn finish_close_nonblocking(
        &self,
        rt: Option<&tokio::runtime::Handle>,
        mut session: ActiveEditSession,
    ) {
        session.stop_watch.store(true, Ordering::Release);
        if let Some(handle) = session.watcher_handle.take() {
            handle.abort();
        }
        let session_dir = session.session_dir;
        let canonical_session_dir = session.canonical_session_dir;
        // Pure in-memory mutex removal: zero sync filesystem syscalls on the Rune UI thread.
        unregister_live_dir(&session_dir, &canonical_session_dir);

        let closed_ev = SftpEvent::EditSessionClosed {
            edit_id: session.edit_id,
            host_id: session.host_id,
            remote_path: session.remote_path,
        };
        let inner = Arc::clone(&self.inner);
        if let Some(handle) = rt {
            handle.spawn(async move {
                let _ = tokio::task::spawn_blocking(move || fs::remove_dir_all(&session_dir)).await;
                inner.emit_async(closed_ev).await;
            });
        } else {
            let _ = std::thread::Builder::new()
                .name("vard-sftp-edit-cleanup".to_owned())
                .spawn(move || {
                    let _ = fs::remove_dir_all(&session_dir);
                    inner.emit_nonblocking(closed_ev);
                });
        }
    }

    fn spawn_upload(
        &self,
        rt: &tokio::runtime::Handle,
        edit_id: SftpEditId,
        client: SftpClient,
        force: bool,
    ) {
        let weak = Arc::downgrade(&self.inner);
        rt.spawn(async move {
            let Some(inner) = weak.upgrade() else {
                return;
            };
            let snapshot = {
                let map = inner.sessions.lock();
                let Some(sess) = map.get(&edit_id) else {
                    return;
                };
                (
                    sess.host_id,
                    sess.remote_path.clone(),
                    sess.local_path.clone(),
                    sess.baseline_hash.clone(),
                    sess.baseline_mtime,
                    sess.baseline_size,
                )
            };
            let (host_id, remote_path, local_path, baseline_hash, baseline_mtime, baseline_size) =
                snapshot;

            let local_bytes = match tokio::fs::read(&local_path).await {
                Ok(b) => b,
                Err(err) => {
                    inner
                        .emit_async(SftpEvent::EditError {
                            edit_id: Some(edit_id),
                            host_id,
                            remote_path,
                            message: format!(
                                "读取本地临时编辑文件失败：{}",
                                SftpError::Io(err).user_message()
                            ),
                        })
                        .await;
                    return;
                }
            };
            let local_hash = sha256_hex(&local_bytes);
            let local_content = String::from_utf8_lossy(&local_bytes).into_owned();

            // Optimistic concurrency conflict check (skipped ONLY on explicit ForceUpload).
            if !force {
                let remote_check = fetch_remote_state(&client, &remote_path).await;
                match remote_check {
                    Ok(remote) => {
                        let hash_changed = remote.hash != baseline_hash;
                        let size_changed = remote.size != baseline_size;
                        let mtime_changed = match (baseline_mtime, remote.mtime) {
                            (Some(base_m), Some(rem_m)) => base_m != rem_m,
                            _ => false,
                        };
                        if hash_changed || size_changed || mtime_changed {
                            inner
                                .emit_async(SftpEvent::EditConflictDetected {
                                    edit_id,
                                    host_id,
                                    remote_path,
                                    conflict: SftpEditConflict {
                                        baseline_hash,
                                        baseline_mtime,
                                        baseline_size,
                                        remote_hash: remote.hash,
                                        remote_mtime: remote.mtime,
                                        remote_size: remote.size,
                                        local_content,
                                        remote_content: remote.content,
                                    },
                                })
                                .await;
                            return;
                        }
                    }
                    Err(err) => {
                        inner
                            .emit_async(SftpEvent::EditError {
                                edit_id: Some(edit_id),
                                host_id,
                                remote_path,
                                message: err.user_message(),
                            })
                            .await;
                        return;
                    }
                }
            }

            if let Err(err) = client.write_file_bytes(&remote_path, &local_bytes).await {
                inner
                    .emit_async(SftpEvent::EditError {
                        edit_id: Some(edit_id),
                        host_id,
                        remote_path,
                        message: err.user_message(),
                    })
                    .await;
                return;
            }

            let new_mtime = client
                .stat(&remote_path)
                .await
                .ok()
                .and_then(|entry| entry.modified_epoch_secs);
            let new_size = local_bytes.len() as u64;

            {
                let mut map = inner.sessions.lock();
                if let Some(sess) = map.get_mut(&edit_id) {
                    sess.baseline_hash = local_hash.clone();
                    sess.baseline_mtime = new_mtime;
                    sess.baseline_size = new_size;
                    sess.last_observed_hash = local_hash.clone();
                }
            }

            let refresh_path = parent_remote_path(&remote_path);
            inner
                .emit_async(SftpEvent::EditUploadCompleted {
                    edit_id,
                    host_id,
                    remote_path,
                    new_baseline_content: local_content,
                    new_baseline_hash: local_hash,
                    new_mtime,
                    new_size,
                })
                .await;
            inner
                .emit_async(SftpEvent::MutationCompleted {
                    host_id,
                    refresh_path,
                })
                .await;
        });
    }
}

struct RemoteState {
    hash: String,
    mtime: Option<u64>,
    size: u64,
    content: String,
}

async fn fetch_remote_state(
    client: &SftpClient,
    remote_path: &str,
) -> Result<RemoteState, SftpError> {
    match client.stat(remote_path).await {
        Ok(stat) => {
            let bytes = client.read_file_bytes(remote_path).await?;
            let hash = sha256_hex(&bytes);
            let size = bytes.len() as u64;
            let content = String::from_utf8_lossy(&bytes).into_owned();
            Ok(RemoteState {
                hash,
                mtime: stat.modified_epoch_secs,
                size,
                content,
            })
        }
        Err(SftpError::Protocol(RawSftpError::Status(status)))
            if status.status_code == StatusCode::NoSuchFile =>
        {
            Ok(RemoteState {
                hash: String::new(),
                mtime: None,
                size: 0,
                content: String::new(),
            })
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_local_watcher(
    rt: &tokio::runtime::Handle,
    weak_inner: Weak<SafeEditManagerInner>,
    edit_id: SftpEditId,
    host_id: HostId,
    remote_path: String,
    local_path: PathBuf,
    watch_interval: Duration,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    let interval = watch_interval.max(Duration::from_millis(10));
    rt.spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate initial tick so we wait one full interval after creation.
        ticker.tick().await;

        loop {
            ticker.tick().await;
            if stop.load(Ordering::Acquire) {
                break;
            }
            let Some(inner) = weak_inner.upgrade() else {
                break;
            };
            let suppressed = {
                let map = inner.sessions.lock();
                match map.get(&edit_id) {
                    Some(sess) => sess.suppress_watch,
                    None => break,
                }
            };
            if suppressed {
                continue;
            }

            let Ok(bytes) = tokio::fs::read(&local_path).await else {
                continue;
            };
            let current_hash = sha256_hex(&bytes);

            let should_emit = {
                let mut map = inner.sessions.lock();
                let Some(sess) = map.get_mut(&edit_id) else {
                    break;
                };
                if sess.suppress_watch || sess.last_observed_hash == current_hash {
                    false
                } else {
                    sess.last_observed_hash = current_hash.clone();
                    current_hash != sess.baseline_hash
                }
            };

            if should_emit {
                let local_content = String::from_utf8_lossy(&bytes).into_owned();
                inner
                    .emit_async(SftpEvent::EditLocalChanged {
                        edit_id,
                        host_id,
                        remote_path: remote_path.clone(),
                        local_content,
                        local_hash: current_hash,
                    })
                    .await;
            }
        }
    })
}

fn create_private_session_file(
    temp_root: &Path,
    edit_id: SftpEditId,
    remote_path: &str,
    contents: &[u8],
) -> Result<(PathBuf, PathBuf, PathBuf), SftpError> {
    ensure_private_dir(temp_root)?;

    let pid = std::process::id();
    let token = generate_session_token(edit_id);
    let session_dir = temp_root.join(format!("{SESSION_DIR_PREFIX}{pid}-{}-{token}", edit_id.0));
    create_private_subdir(&session_dir)?;

    let meta_path = session_dir.join(SESSION_META_FILE);
    let meta_body = format!("pid={pid}\nedit_id={}\n", edit_id.0);
    write_new_private_file(&meta_path, meta_body.as_bytes())?;

    let safe_name = sanitize_remote_filename(remote_path);
    let local_path = session_dir.join(safe_name);
    write_new_private_file(&local_path, contents)?;

    let canonical_session_dir =
        fs::canonicalize(&session_dir).unwrap_or_else(|_| session_dir.clone());
    Ok((session_dir, canonical_session_dir, local_path))
}

fn ensure_private_dir(dir: &Path) -> Result<(), SftpError> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn create_private_subdir(dir: &Path) -> Result<(), SftpError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(dir)?;
    }
    Ok(())
}

fn write_new_private_file(path: &Path, contents: &[u8]) -> Result<(), SftpError> {
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn write_private_file_contents(path: &Path, contents: &[u8]) -> Result<(), SftpError> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Sanitizes a remote path into a safe single local filename component for temporary editing.
pub fn sanitize_remote_filename(remote_path: &str) -> String {
    let raw_leaf = remote_path
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or("");
    if raw_leaf == SESSION_META_FILE {
        return "remote-file.txt".to_owned();
    }
    let cleaned = sanitize_filename_with_fallback(remote_path, "remote-file.txt");
    if cleaned == SESSION_META_FILE {
        "remote-file.txt".to_owned()
    } else {
        cleaned
    }
}

fn generate_session_token(edit_id: SftpEditId) -> String {
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(edit_id.0.to_le_bytes());
    if let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) {
        hasher.update(dur.as_nanos().to_le_bytes());
    }
    let rs = RandomState::new();
    let mut h1 = rs.build_hasher();
    h1.write_u64(edit_id.0);
    hasher.update(h1.finish().to_le_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn normalize_registry_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn register_live_dir(session_dir: &Path, canonical_session_dir: &Path) {
    let mut set = LIVE_SESSION_DIRS.lock();
    set.insert(session_dir.to_path_buf());
    set.insert(canonical_session_dir.to_path_buf());
}

fn unregister_live_dir(session_dir: &Path, canonical_session_dir: &Path) {
    let mut set = LIVE_SESSION_DIRS.lock();
    set.remove(session_dir);
    set.remove(canonical_session_dir);
}

fn is_live_in_current_process(path: &Path) -> bool {
    let set = LIVE_SESSION_DIRS.lock();
    set.contains(path) || set.contains(&normalize_registry_path(path))
}

fn parse_meta_pid(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("pid=")
            && let Ok(pid) = rest.trim().parse::<u32>()
        {
            return Some(pid);
        }
    }
    None
}

fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if Path::new("/proc").exists() {
            return Path::new(&format!("/proc/{pid}")).exists();
        }
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        let Ok(output) = std::process::Command::new("tasklist")
            .args(["/FI", &filter, "/NH", "/FO", "CSV"])
            .output()
        else {
            return false;
        };
        if !output.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let needle = format!(",\"{pid}\",");
        stdout.lines().any(|line| line.contains(&needle))
    }
}
