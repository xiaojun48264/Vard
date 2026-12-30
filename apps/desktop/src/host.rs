//! Live `DesktopHost` wiring multi-**Pane** `vt-core` VT Workers and `ssh-core` (real `russh`
//! sessions or local loopback channels) to the 4-phase tick loop with zero blocking I/O and zero
//! `blocking_send` on the Rune GPU thread.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;

use app_kernel::audit::AuditKind;
use app_kernel::{
    AppCommand, AppEvent, ClosePaneOutcome, CloseTabOutcome, CreateTabOutcome, DetachedWindowId,
    Environment, FleetHostResult, FleetHostSelector, GroupId, HostDraft, HostExplorerHost,
    HostGroupSummary, HostId, HostSummary, KnownHostEntrySummary, LOCAL_SHELL_HOST_ID, MetricsHost,
    MetricsSample, MetricsTarget, OpenHostTarget, PaneId, PaneSummary, PersistTarget,
    PtySendResult, ReattachTabOutcome, SelectionExtractPurpose, SftpEvent, SftpHost, SnippetDraft,
    SnippetId, SnippetSummary, SnippetsHost, SplitAxis, SplitId, SplitPaneOutcome, SshKeySummary,
    TabId, TabSummary, TearOffTabOutcome, TerminalAppearanceSettings, TerminalHost, TunnelDraft,
    TunnelEvent, TunnelHost, TunnelId, TunnelSpec, UpdateEvent, UpdateSettings, VaultHost,
    VaultStatusProjection, WorkspaceHost, WorkspaceLayout, WorkspaceSummary,
    WorkspaceVisibilityDiff,
};
use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, TryRecvError, bounded};
use parking_lot::Mutex;
use rune::Waker;
use ssh_core::{
    AuthChallenge, ContainerExecConfig, ContainerExecPty, FleetBatchHandle, FleetBatchRequest,
    LocalLoopbackPty, LocalShellConfig, LocalShellPty, NetworkRecoveryEvent, NetworkRecoveryFeed,
    NetworkRecoveryMonitor, PooledTransportHandle, SerialConfig, SerialConsole, SshEvent,
    TransportKey, spawn_pty_output_tap,
};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use vt_core::{
    GridPos, PTY_OUTPUT_CHANNEL_CAPACITY, PtyOutbound, RenderSnapshot, TmuxControlEvent, VtControl,
    VtEffectEvent, VtWorkerConfig, VtWorkerHandle, encode_resize_pane, encode_send_keys_bytes,
    encode_send_signal, spawn_vt_worker,
};

use crate::host_provider_runtime::DesktopHostProviderRuntime;
use crate::metrics_runtime::DesktopMetricsRuntime;
use crate::plugin_installer::{DesktopPluginInstallerRuntime, PluginInstallerOutcome};
use crate::reconnect_runtime::{handle_host_reconnecting, handle_transport_reconnected};
use crate::session_bridge::DesktopSessionBridge;
use crate::session_recorder::{
    PaneRecordTap, SessionRecorderHandle, new_pane_record_tap, tap_record_input, tap_record_output,
    tap_record_resize,
};
use crate::sftp_runtime::DesktopSftpRuntime;
use crate::ssh_launch::SshLaunchConfig;
use crate::tick::{
    AdjacentOpenResult, AdjacentTransportKind, LaunchWorkspacePresetOutcome, OpenHostPaneOutcome,
    TickHost,
};
use crate::tmux_control::{
    TMUX_CONTROL_MAX_EVENTS_PER_TICK, TmuxControlState, TmuxPaneBinding, TmuxWindowState,
};
use crate::tunnel_runtime::DesktopTunnelRuntime;
use crate::updater_runtime::{DesktopUpdaterRuntime, UpdaterConfig};
use crate::vault_runtime::{VaultBootstrapConfig, VaultRuntime};

/// Pluggable non-blocking OS desktop notification seam (`Red Line #4`: never blocks UI thread,
/// never fires during tests or headless runs unless explicitly replaced in tests).
pub trait DesktopNotifier: Send + Sync {
    fn notify(&self, title: &str, body: &str);
}

/// Default production OS desktop notification dispatcher.
///
/// Spawns a detached short-lived OS thread to invoke the native platform notification tool
/// without ever interpolating untrusted strings into shell commands. Automatically stays silent
/// under `#[cfg(test)]` or headless/CI runs.
struct OsDesktopNotifier {
    in_flight: Arc<AtomicUsize>,
}

impl Default for OsDesktopNotifier {
    fn default() -> Self {
        Self {
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl OsDesktopNotifier {
    fn is_suppressed() -> bool {
        if cfg!(test) {
            return true;
        }
        std::env::var_os("VARD_HEADLESS").is_some()
            || std::env::var_os("VARD_DISABLE_OS_NOTIFICATIONS").is_some()
            || std::env::args().any(|arg| {
                arg == "--headless"
                    || arg == "--snap"
                    || arg == "--tree"
                    || arg == "--script"
                    || arg.starts_with("--scene")
            })
    }
}

impl DesktopNotifier for OsDesktopNotifier {
    fn notify(&self, title: &str, body: &str) {
        if Self::is_suppressed() {
            return;
        }
        const MAX_IN_FLIGHT_NOTIFICATIONS: usize = 2;
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= MAX_IN_FLIGHT_NOTIFICATIONS {
                return;
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => current = next,
            }
        }
        let title = title.to_owned();
        let body = body.to_owned();
        let in_flight = Arc::clone(&self.in_flight);
        if std::thread::Builder::new()
            .name("vard-os-notify".to_owned())
            .spawn(move || {
                dispatch_os_notification_blocking(&title, &body);
                in_flight.fetch_sub(1, Ordering::AcqRel);
            })
            .is_err()
        {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn dispatch_os_notification_blocking(title: &str, body: &str) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // Pass title/body strictly via environment variables so untrusted remote output can never
        // break out of PowerShell quoting or trigger script injection.
        let script = r#"
$t = [System.Security.SecurityElement]::Escape($env:VARD_NOTIFY_TITLE)
$b = [System.Security.SecurityElement]::Escape($env:VARD_NOTIFY_BODY)
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast><visual><binding template='ToastText02'><text id='1'>$t</text><text id='2'>$b</text></binding></visual></toast>")
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Vard').Show($toast)
"#;
        let _ = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                script,
            ])
            .env("VARD_NOTIFY_TITLE", title)
            .env("VARD_NOTIFY_BODY", body)
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
                "--",
                title,
                body,
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("notify-send")
            .args(["--app-name=Vard", "--", title, body])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

enum TransportBackend {
    Loopback(LocalLoopbackPty),
    /// Native OS local shell PTY (`ConPTY` on Windows, `openpty` on Unix) over `64 x 16 KiB`.
    LocalShell(LocalShellPty),
    ContainerExec(ContainerExecPty),
    Serial(SerialConsole),
    /// Backed by `DesktopHost::session_bridge` (`ssh_core::SessionPool` single-transport mux).
    Pooled,
    /// A `tmux -CC` mapped Pane with its own VT Worker whose input is encoded into tmux control
    /// commands over the control pane's PTY **Channel**.
    TmuxMapped,
}

struct PaneRuntime {
    summary: PaneSummary,
    worker: Option<VtWorkerHandle>,
    backend: Option<TransportBackend>,
    metrics_transport: Option<(tokio::runtime::Handle, PooledTransportHandle)>,
    record_tap: PaneRecordTap,
    tap_thread: Option<std::thread::JoinHandle<()>>,
    recorder: Option<SessionRecorderHandle>,
}

enum AdjacentBackend {
    Container(
        ContainerExecPty,
        tokio::sync::mpsc::Receiver<Bytes>,
        tokio::sync::mpsc::Sender<PtyOutbound>,
    ),
    Serial(
        SerialConsole,
        tokio::sync::mpsc::Receiver<Bytes>,
        tokio::sync::mpsc::Sender<PtyOutbound>,
    ),
}

struct AdjacentOpenSpec {
    kind: AdjacentTransportKind,
    host_id: HostId,
    label: &'static str,
    title: String,
    environment: Environment,
    thread_name: &'static str,
    thread_error_prefix: &'static str,
}

struct PendingAdjacentOpen {
    kind: AdjacentTransportKind,
    host_id: HostId,
    label: String,
    title: String,
    environment: Environment,
    appearance: TerminalAppearanceSettings,
    rx: std_mpsc::Receiver<Result<AdjacentBackend, String>>,
}

impl PaneRuntime {
    fn shutdown_blocking(mut self) {
        *self.record_tap.lock() = None;
        if let Some(recorder) = self.recorder.take() {
            let _ = recorder.stop_and_join();
        }
        if let Some(backend) = self.backend.take() {
            match backend {
                TransportBackend::Loopback(loopback) => {
                    if let Some(worker) = self.worker.take() {
                        worker.join();
                    }
                    loopback.join();
                }
                TransportBackend::LocalShell(local_shell) => {
                    local_shell.join();
                    if let Some(worker) = self.worker.take() {
                        worker.join();
                    }
                }
                TransportBackend::ContainerExec(container) => {
                    container.join();
                    if let Some(worker) = self.worker.take() {
                        worker.join();
                    }
                }
                TransportBackend::Serial(serial) => {
                    serial.join();
                    if let Some(worker) = self.worker.take() {
                        worker.join();
                    }
                }
                TransportBackend::Pooled | TransportBackend::TmuxMapped => {}
            }
        }
        if let Some(worker) = self.worker.take() {
            worker.join();
        }
        if let Some(tap) = self.tap_thread.take() {
            let _ = tap.join();
        }
    }

    /// Reaps closed Pane worker/backend off the Rune GPU UI thread (Red Line #4).
    fn shutdown_nonblocking(self) {
        let _ = std::thread::Builder::new()
            .name("vard-pane-reaper".to_owned())
            .spawn(move || self.shutdown_blocking());
    }
}

fn spawn_record_tap_forwarder(
    rx_src: tokio::sync::mpsc::Receiver<bytes::Bytes>,
    record_tap: PaneRecordTap,
) -> (
    tokio::sync::mpsc::Receiver<bytes::Bytes>,
    Option<std::thread::JoinHandle<()>>,
) {
    spawn_pty_output_tap(rx_src, move |chunk| {
        tap_record_output(&record_tap, chunk);
    })
}

/// Production host implementation for the multi-**Tab** / multi-**Pane** desktop shell.
pub struct DesktopHost {
    pub(crate) audit: crate::audit::AuditLog,
    active_audit_tunnels: HashMap<TunnelId, HostId>,
    recording_dir_override: Option<PathBuf>,
    layout: WorkspaceLayout,
    panes: BTreeMap<PaneId, PaneRuntime>,
    default_host_label: String,
    default_environment: Environment,
    allow_loopback_tabs: bool,
    layout_path: Option<PathBuf>,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    pending_copy_replies: VecDeque<(PaneId, SelectionExtractPurpose, Receiver<String>)>,
    pending_last_command_output_replies: VecDeque<(PaneId, Receiver<Option<String>>)>,
    pending_ai_command_output_replies: VecDeque<(PaneId, Receiver<Option<String>>)>,
    ai: crate::ai_runtime::DesktopAiRuntime,
    desktop_notifier: Option<Arc<dyn DesktopNotifier>>,
    layout_dirty: bool,
    persist_scheduled_count: Arc<AtomicU64>,
    vault: VaultRuntime,
    host_providers: DesktopHostProviderRuntime,
    plugin_installer: DesktopPluginInstallerRuntime,
    client_import: crate::client_import::ClientImportRuntime,
    extra_host_labels: HashMap<HostId, String>,
    session_bridge: Option<DesktopSessionBridge>,
    pending_adjacent_opens: Vec<PendingAdjacentOpen>,
    fleet_batches: Vec<FleetBatchHandle>,
    network_recovery: Option<(NetworkRecoveryMonitor, NetworkRecoveryFeed)>,
    tmux_controls: HashMap<PaneId, TmuxControlState>,
    tmux_test_events: VecDeque<(PaneId, TmuxControlEvent)>,
    pending_tmux_backpressure_drops: HashMap<PaneId, u64>,
    sftp: DesktopSftpRuntime,
    metrics: DesktopMetricsRuntime,
    tunnel: DesktopTunnelRuntime,
    updater: DesktopUpdaterRuntime,
    strict_danger_guard_overrides: HashMap<HostId, bool>,
    auto_expect_overrides: HashMap<HostId, bool>,
    scene_snapshots: BTreeMap<PaneId, RenderSnapshot>,
    tx_key_deploy_done: Sender<(HostId, Result<ssh_core::DeployKeyOutcome, String>)>,
    rx_key_deploy_done: Receiver<(HostId, Result<ssh_core::DeployKeyOutcome, String>)>,
    ssh_key_deploy_in_flight: bool,
    last_ssh_key_deploy_notice: Option<String>,
    last_ssh_key_deploy_error: Option<String>,
}

impl DesktopHost {
    fn make_fleet_target(&self, summary: HostSummary) -> Result<ssh_core::FleetTarget, String> {
        let launch = self.resolve_host_launch(summary.host_id)?;
        Ok(ssh_core::FleetTarget {
            host_id: summary.host_id,
            host_label: summary.label,
            environment: summary.environment,
            protected: summary.environment == Environment::Prod
                || self
                    .strict_danger_guard_overrides
                    .get(&summary.host_id)
                    .copied()
                    .unwrap_or_else(|| {
                        self.vault
                            .host_strict_danger_guard(summary.host_id)
                            .unwrap_or(false)
                    }),
            config: launch.connect,
        })
    }
    /// Queues a Fleet Batch Run on the shared SSH runtime. This method only creates bounded
    /// channels and background tasks, so it is safe to call from `React`.
    pub fn start_fleet_batch(&mut self, request: FleetBatchRequest) -> Result<(), String> {
        if !self.vault.status().lock_state.is_unlocked() {
            return Err("凭据库已锁定，无法启动批量执行。".to_owned());
        }
        let _ = self.ensure_network_recovery_monitor();
        let bridge = self
            .session_bridge
            .get_or_insert_with(|| DesktopSessionBridge::new(Arc::clone(&self.waker_slot)));
        self.sftp
            .attach_pool(bridge.runtime_handle(), bridge.pool().clone());
        self.tunnel
            .attach_pool(bridge.runtime_handle(), bridge.pool().clone());
        // Cancel and drop any prior in-flight batch handles so stale rows from an older run can
        // never bleed into the newly started batch's results table or audit log.
        for prev in self.fleet_batches.drain(..) {
            prev.cancel();
        }
        let handle = bridge.start_fleet_batch(request);
        self.fleet_batches.push(handle);
        Ok(())
    }

    /// Non-blocking `Ingest` drain of completed Fleet Batch Run rows.
    pub fn drain_fleet_results(&mut self) -> Vec<FleetHostResult> {
        let unlocked = self.vault.status().lock_state.is_unlocked();
        let mut results = Vec::new();
        for batch in &mut self.fleet_batches {
            while let Ok(result) = batch.rx_results.try_recv() {
                if !unlocked {
                    continue;
                }
                if !matches!(
                    result.status,
                    app_kernel::FleetRunStatus::Queued | app_kernel::FleetRunStatus::Running
                ) {
                    self.audit.record(
                        &result.host_label,
                        result.environment,
                        AuditKind::FleetBatchRun,
                    );
                }
                results.push(result);
            }
        }
        self.fleet_batches
            .retain(|batch| !batch.rx_results.is_closed() || !batch.rx_results.is_empty());
        results
    }

    pub fn cancel_fleet_batches(&self) {
        for batch in &self.fleet_batches {
            batch.cancel();
        }
    }

    /// Creates an empty native workspace wired to the user's **Vault** without spawning any fake
    /// `local-dev` loopback tab (used for real-server desktop startup).
    pub fn new_empty_with_vault(vault_config: VaultBootstrapConfig) -> Self {
        let layout_path = Some(vault_config.default_layout_path());
        let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_for_vault = Arc::clone(&waker_slot);
        let waker_for_metrics = Arc::clone(&waker_slot);
        let waker_for_sftp = Arc::clone(&waker_slot);
        let waker_for_tunnel = Arc::clone(&waker_slot);
        let waker_for_updater = Arc::clone(&waker_slot);
        let waker_for_host_providers = Arc::clone(&waker_slot);
        let waker_for_plugin_installer = Arc::clone(&waker_slot);
        let waker_for_client_import = Arc::clone(&waker_slot);
        let (tx_key_deploy_done, rx_key_deploy_done) = bounded(8);

        let vault = VaultRuntime::bootstrap(vault_config, waker_for_vault, 0.0);
        let metrics = DesktopMetricsRuntime::new(waker_for_metrics);

        Self {
            layout: WorkspaceLayout::empty(),
            panes: BTreeMap::new(),
            default_host_label: String::new(),
            default_environment: Environment::Dev,
            allow_loopback_tabs: false,
            layout_path,
            audit: crate::audit::AuditLog::new(vault.audit_path(), waker_slot.clone()),
            active_audit_tunnels: HashMap::new(),
            recording_dir_override: None,
            ai: crate::ai_runtime::DesktopAiRuntime::new(waker_slot.clone()),
            waker_slot,
            commands: VecDeque::new(),
            events: Vec::new(),
            pending_copy_replies: VecDeque::new(),
            pending_last_command_output_replies: VecDeque::new(),
            pending_ai_command_output_replies: VecDeque::new(),
            desktop_notifier: None,
            layout_dirty: false,
            persist_scheduled_count: Arc::new(AtomicU64::new(0)),
            vault,
            host_providers: DesktopHostProviderRuntime::new(waker_for_host_providers),
            plugin_installer: DesktopPluginInstallerRuntime::new(waker_for_plugin_installer),
            client_import: crate::client_import::ClientImportRuntime::new(waker_for_client_import),
            extra_host_labels: HashMap::new(),
            session_bridge: None,
            pending_adjacent_opens: Vec::new(),
            fleet_batches: Vec::new(),
            network_recovery: None,
            tmux_controls: HashMap::new(),
            tmux_test_events: VecDeque::new(),
            pending_tmux_backpressure_drops: HashMap::new(),
            sftp: DesktopSftpRuntime::new_disconnected(waker_for_sftp),
            metrics,
            tunnel: DesktopTunnelRuntime::new_disconnected(waker_for_tunnel),
            updater: DesktopUpdaterRuntime::new(waker_for_updater),
            strict_danger_guard_overrides: HashMap::new(),
            auto_expect_overrides: HashMap::new(),
            scene_snapshots: BTreeMap::new(),
            tx_key_deploy_done,
            rx_key_deploy_done,
            ssh_key_deploy_in_flight: false,
            last_ssh_key_deploy_notice: None,
            last_ssh_key_deploy_error: None,
        }
    }

    pub fn new(pane_id: PaneId, host_label: impl Into<String>, environment: Environment) -> Self {
        Self::build_single(pane_id, host_label, environment, None, None)
    }

    pub fn new_with_vault(
        pane_id: PaneId,
        host_label: impl Into<String>,
        environment: Environment,
        vault_config: VaultBootstrapConfig,
    ) -> Self {
        let layout_path = Some(vault_config.default_layout_path());
        Self::build_single(
            pane_id,
            host_label,
            environment,
            Some(vault_config),
            layout_path,
        )
    }

    /// Creates a loopback `DesktopHost` bound to an explicit atomic workspace layout JSON path
    /// (used for deterministic debounced layout persistence tests without touching OS Keyring).
    pub fn new_with_layout_path(
        pane_id: PaneId,
        host_label: impl Into<String>,
        environment: Environment,
        layout_path: PathBuf,
    ) -> Self {
        Self::build_single(pane_id, host_label, environment, None, Some(layout_path))
    }

    /// Bootstraps a `DesktopHost` restoring **Tabs**, nested split trees, and focus pointers from
    /// `layout_path` if it exists and decodes validly (falling back to a single initial **Pane**).
    ///
    /// Note: called once during startup before entering the Rune GPU frame loop.
    pub fn new_restoring_layout(
        layout_path: PathBuf,
        host_label: impl Into<String>,
        environment: Environment,
        vault_config: Option<VaultBootstrapConfig>,
    ) -> Self {
        let host_label = host_label.into();
        let layout = std::fs::read(&layout_path)
            .ok()
            .and_then(|bytes| WorkspaceLayout::from_json_bytes(&bytes).ok())
            .unwrap_or_else(|| {
                WorkspaceLayout::single_pane(TabId(1), PaneId(1), host_label.clone())
            });

        let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_for_vault = Arc::clone(&waker_slot);
        let waker_for_metrics = Arc::clone(&waker_slot);
        let vault = match vault_config {
            Some(cfg) => VaultRuntime::bootstrap(cfg, waker_for_vault, 0.0),
            None => VaultRuntime::new_ephemeral(waker_for_vault),
        };
        let metrics = DesktopMetricsRuntime::new(waker_for_metrics);

        let appearance = vault.terminal_appearance();
        let visible_panes: HashSet<PaneId> = layout.visible_pane_ids().into_iter().collect();
        let mut panes = BTreeMap::new();

        for tab in &layout.tabs {
            for pane_id in tab.pane_ids() {
                let visible = visible_panes.contains(&pane_id);
                let runtime = Self::spawn_loopback_pane(
                    &waker_slot,
                    tab.id,
                    pane_id,
                    &host_label,
                    environment,
                    visible,
                    &appearance,
                );
                panes.insert(pane_id, runtime);
            }
        }
        for win in &layout.detached_windows {
            for tab in &win.tabs {
                for pane_id in tab.pane_ids() {
                    let runtime = Self::spawn_loopback_pane(
                        &waker_slot,
                        tab.id,
                        pane_id,
                        &host_label,
                        environment,
                        false,
                        &appearance,
                    );
                    panes.insert(pane_id, runtime);
                }
            }
        }

        let waker_for_sftp = Arc::clone(&waker_slot);
        let waker_for_tunnel = Arc::clone(&waker_slot);
        let waker_for_updater = Arc::clone(&waker_slot);
        let waker_for_host_providers = Arc::clone(&waker_slot);
        let waker_for_plugin_installer = Arc::clone(&waker_slot);
        let waker_for_client_import = Arc::clone(&waker_slot);
        let (tx_key_deploy_done, rx_key_deploy_done) = bounded(8);
        Self {
            layout,
            panes,
            default_host_label: host_label,
            default_environment: environment,
            allow_loopback_tabs: true,
            layout_path: Some(layout_path),
            audit: crate::audit::AuditLog::new(vault.audit_path(), waker_slot.clone()),
            active_audit_tunnels: HashMap::new(),
            recording_dir_override: None,
            ai: crate::ai_runtime::DesktopAiRuntime::new(waker_slot.clone()),
            waker_slot,
            commands: VecDeque::new(),
            events: Vec::new(),
            pending_copy_replies: VecDeque::new(),
            pending_last_command_output_replies: VecDeque::new(),
            pending_ai_command_output_replies: VecDeque::new(),
            desktop_notifier: None,
            layout_dirty: false,
            persist_scheduled_count: Arc::new(AtomicU64::new(0)),
            vault,
            host_providers: DesktopHostProviderRuntime::new(waker_for_host_providers),
            plugin_installer: DesktopPluginInstallerRuntime::new(waker_for_plugin_installer),
            client_import: crate::client_import::ClientImportRuntime::new(waker_for_client_import),
            extra_host_labels: HashMap::new(),
            session_bridge: None,
            pending_adjacent_opens: Vec::new(),
            fleet_batches: Vec::new(),
            network_recovery: None,
            tmux_controls: HashMap::new(),
            tmux_test_events: VecDeque::new(),
            pending_tmux_backpressure_drops: HashMap::new(),
            sftp: DesktopSftpRuntime::new_disconnected(waker_for_sftp),
            metrics,
            tunnel: DesktopTunnelRuntime::new_disconnected(waker_for_tunnel),
            updater: DesktopUpdaterRuntime::new(waker_for_updater),
            strict_danger_guard_overrides: HashMap::new(),
            auto_expect_overrides: HashMap::new(),
            scene_snapshots: BTreeMap::new(),
            tx_key_deploy_done,
            rx_key_deploy_done,
            ssh_key_deploy_in_flight: false,
            last_ssh_key_deploy_notice: None,
            last_ssh_key_deploy_error: None,
        }
    }

    fn spawn_loopback_pane(
        waker_slot: &Arc<Mutex<Option<Waker>>>,
        tab_id: TabId,
        pane_id: PaneId,
        host_label: &str,
        environment: Environment,
        visible: bool,
        appearance: &TerminalAppearanceSettings,
    ) -> PaneRuntime {
        let waker_for_worker = Arc::clone(waker_slot);
        let (loopback, rx_pty_out, tx_pty_in) = LocalLoopbackPty::spawn(host_label.to_owned());
        let record_tap = new_pane_record_tap();
        let (rx_pty_out, tap_thread) =
            spawn_record_tap_forwarder(rx_pty_out, Arc::clone(&record_tap));
        let palette = appearance.color_scheme.palette();
        let vt_cfg = VtWorkerConfig {
            default_fg: palette.fg,
            default_bg: palette.bg,
            cursor_color: Some(palette.cursor),
            palette: Some(palette.to_256_palette()),
            cursor_style: appearance.cursor_style.to_vt_cursor_shape(),
            cursor_blink: appearance.cursor_blink,
            ..VtWorkerConfig::default()
        };
        let worker = spawn_vt_worker(vt_cfg, rx_pty_out, tx_pty_in, move || {
            if let Some(waker) = waker_for_worker.lock().as_ref() {
                waker();
            }
        });
        if !visible {
            let _ = worker
                .bridge
                .tx_vt_ctrl
                .try_send(VtControl::SetVisible(false));
        }
        PaneRuntime {
            summary: PaneSummary {
                pane_id,
                tab_id,
                host_id: HostId(pane_id.0),
                host_label: host_label.to_owned(),
                environment,
                title: "local loopback".to_owned(),
                cwd: Some("/workspace".to_owned()),
                connected: true,
            },
            worker: Some(worker),
            backend: Some(TransportBackend::Loopback(loopback)),
            metrics_transport: None,
            record_tap,
            tap_thread,
            recorder: None,
        }
    }

    fn spawn_local_shell_pane(
        waker_slot: &Arc<Mutex<Option<Waker>>>,
        tab_id: TabId,
        pane_id: PaneId,
        visible: bool,
        appearance: &TerminalAppearanceSettings,
        initial_dir: Option<&str>,
    ) -> Result<PaneRuntime, String> {
        let waker_for_worker = Arc::clone(waker_slot);
        let cfg = LocalShellConfig {
            cwd: initial_dir
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(std::path::PathBuf::from),
            ..LocalShellConfig::default()
        };
        let (local_pty, rx_pty_out, tx_pty_in) =
            LocalShellPty::spawn(cfg).map_err(|err| err.user_message())?;
        let shell_title = local_pty.shell_label().to_owned();
        let record_tap = new_pane_record_tap();
        let (rx_pty_out, tap_thread) =
            spawn_record_tap_forwarder(rx_pty_out, Arc::clone(&record_tap));
        let palette = appearance.color_scheme.palette();
        let vt_cfg = VtWorkerConfig {
            default_fg: palette.fg,
            default_bg: palette.bg,
            cursor_color: Some(palette.cursor),
            palette: Some(palette.to_256_palette()),
            cursor_style: appearance.cursor_style.to_vt_cursor_shape(),
            cursor_blink: appearance.cursor_blink,
            ..VtWorkerConfig::default()
        };
        let worker = spawn_vt_worker(vt_cfg, rx_pty_out, tx_pty_in, move || {
            if let Some(waker) = waker_for_worker.lock().as_ref() {
                waker();
            }
        });
        if !visible {
            let _ = worker
                .bridge
                .tx_vt_ctrl
                .try_send(VtControl::SetVisible(false));
        }
        Ok(PaneRuntime {
            summary: PaneSummary {
                pane_id,
                tab_id,
                host_id: LOCAL_SHELL_HOST_ID,
                host_label: "本地终端".to_owned(),
                environment: Environment::Dev,
                title: shell_title,
                cwd: None,
                connected: true,
            },
            worker: Some(worker),
            backend: Some(TransportBackend::LocalShell(local_pty)),
            metrics_transport: None,
            record_tap,
            tap_thread,
            recorder: None,
        })
    }

    fn finish_adjacent_pane(
        &self,
        tab_id: TabId,
        pane_id: PaneId,
        pending: PendingAdjacentOpen,
        backend: AdjacentBackend,
    ) -> PaneRuntime {
        let PendingAdjacentOpen {
            kind: _,
            host_id,
            label,
            title,
            environment,
            appearance,
            rx: _,
        } = pending;
        let (rx_pty_out, tx_pty_in, transport_backend) = match backend {
            AdjacentBackend::Container(container, rx, tx) => {
                (rx, tx, TransportBackend::ContainerExec(container))
            }
            AdjacentBackend::Serial(serial, rx, tx) => (rx, tx, TransportBackend::Serial(serial)),
        };
        let record_tap = new_pane_record_tap();
        let (rx_pty_out, tap_thread) =
            spawn_record_tap_forwarder(rx_pty_out, Arc::clone(&record_tap));
        let waker_for_worker = Arc::clone(&self.waker_slot);
        let palette = appearance.color_scheme.palette();
        let vt_cfg = VtWorkerConfig {
            default_fg: palette.fg,
            default_bg: palette.bg,
            cursor_color: Some(palette.cursor),
            palette: Some(palette.to_256_palette()),
            cursor_style: appearance.cursor_style.to_vt_cursor_shape(),
            cursor_blink: appearance.cursor_blink,
            ..VtWorkerConfig::default()
        };
        let worker = spawn_vt_worker(vt_cfg, rx_pty_out, tx_pty_in, move || {
            if let Some(waker) = waker_for_worker.lock().as_ref() {
                waker();
            }
        });
        PaneRuntime {
            summary: PaneSummary {
                pane_id,
                tab_id,
                host_id,
                host_label: label,
                environment,
                title,
                cwd: None,
                connected: true,
            },
            worker: Some(worker),
            backend: Some(transport_backend),
            metrics_transport: None,
            record_tap,
            tap_thread,
            recorder: None,
        }
    }

    fn build_single(
        pane_id: PaneId,
        host_label: impl Into<String>,
        environment: Environment,
        vault_config: Option<VaultBootstrapConfig>,
        layout_path: Option<PathBuf>,
    ) -> Self {
        let host_label = host_label.into();
        let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_for_vault = Arc::clone(&waker_slot);
        let waker_for_metrics = Arc::clone(&waker_slot);

        let vault = match vault_config {
            Some(cfg) => VaultRuntime::bootstrap(cfg, waker_for_vault, 0.0),
            None => VaultRuntime::new_ephemeral(waker_for_vault),
        };
        let appearance = vault.terminal_appearance();
        let initial_pane = Self::spawn_loopback_pane(
            &waker_slot,
            TabId(1),
            pane_id,
            &host_label,
            environment,
            true,
            &appearance,
        );
        let mut panes = BTreeMap::new();
        panes.insert(pane_id, initial_pane);

        let metrics = DesktopMetricsRuntime::new(waker_for_metrics);

        let layout = WorkspaceLayout::single_pane(TabId(1), pane_id, host_label.clone());
        let waker_for_sftp = Arc::clone(&waker_slot);
        let waker_for_tunnel = Arc::clone(&waker_slot);
        let waker_for_updater = Arc::clone(&waker_slot);
        let waker_for_host_providers = Arc::clone(&waker_slot);
        let waker_for_plugin_installer = Arc::clone(&waker_slot);
        let waker_for_client_import = Arc::clone(&waker_slot);
        let (tx_key_deploy_done, rx_key_deploy_done) = bounded(8);

        Self {
            layout,
            panes,
            default_host_label: host_label,
            default_environment: environment,
            allow_loopback_tabs: true,
            layout_path,
            audit: crate::audit::AuditLog::new(vault.audit_path(), waker_slot.clone()),
            active_audit_tunnels: HashMap::new(),
            recording_dir_override: None,
            ai: crate::ai_runtime::DesktopAiRuntime::new(waker_slot.clone()),
            waker_slot,
            commands: VecDeque::new(),
            events: Vec::new(),
            pending_copy_replies: VecDeque::new(),
            pending_last_command_output_replies: VecDeque::new(),
            pending_ai_command_output_replies: VecDeque::new(),
            desktop_notifier: None,
            layout_dirty: false,
            persist_scheduled_count: Arc::new(AtomicU64::new(0)),
            vault,
            host_providers: DesktopHostProviderRuntime::new(waker_for_host_providers),
            plugin_installer: DesktopPluginInstallerRuntime::new(waker_for_plugin_installer),
            client_import: crate::client_import::ClientImportRuntime::new(waker_for_client_import),
            extra_host_labels: HashMap::new(),
            session_bridge: None,
            pending_adjacent_opens: Vec::new(),
            fleet_batches: Vec::new(),
            network_recovery: None,
            tmux_controls: HashMap::new(),
            tmux_test_events: VecDeque::new(),
            pending_tmux_backpressure_drops: HashMap::new(),
            sftp: DesktopSftpRuntime::new_disconnected(waker_for_sftp),
            metrics,
            tunnel: DesktopTunnelRuntime::new_disconnected(waker_for_tunnel),
            updater: DesktopUpdaterRuntime::new(waker_for_updater),
            strict_danger_guard_overrides: HashMap::new(),
            auto_expect_overrides: HashMap::new(),
            scene_snapshots: BTreeMap::new(),
            tx_key_deploy_done,
            rx_key_deploy_done,
            ssh_key_deploy_in_flight: false,
            last_ssh_key_deploy_notice: None,
            last_ssh_key_deploy_error: None,
        }
    }

    /// Launches a real `russh` SSH2 PTY session on a background Tokio runtime (zero sync I/O or
    /// `block_on` on the Rune UI thread) wired into a dedicated `vt-core` VT Worker and an
    /// ephemeral in-memory Vault (used by tests and default `DesktopApp::new_ssh`).
    pub fn connect_ssh(pane_id: PaneId, launch: SshLaunchConfig) -> Self {
        Self::connect_ssh_inner(pane_id, launch, None)
    }

    /// Launches a real `russh` SSH2 PTY session paired with an explicit **Vault** bootstrap config.
    pub fn connect_ssh_with_vault(
        pane_id: PaneId,
        launch: SshLaunchConfig,
        vault_config: VaultBootstrapConfig,
    ) -> Self {
        Self::connect_ssh_inner(pane_id, launch, Some(vault_config))
    }

    fn connect_ssh_inner(
        pane_id: PaneId,
        launch: SshLaunchConfig,
        vault_config: Option<VaultBootstrapConfig>,
    ) -> Self {
        let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_for_vault = Arc::clone(&waker_slot);
        let waker_for_sftp = Arc::clone(&waker_slot);
        let waker_for_metrics = Arc::clone(&waker_slot);
        let waker_for_tunnel = Arc::clone(&waker_slot);
        let waker_for_updater = Arc::clone(&waker_slot);
        let (tx_key_deploy_done, rx_key_deploy_done) = bounded(8);

        let mut extra_host_labels = HashMap::new();
        Self::record_jump_hop_labels(&mut extra_host_labels, &launch);

        let mut bridge = DesktopSessionBridge::new(Arc::clone(&waker_slot));
        let sftp = DesktopSftpRuntime::new_with_pool(
            bridge.runtime_handle(),
            bridge.pool().clone(),
            waker_for_sftp,
        );
        sftp.register_host_config(launch.connect.clone());
        sftp.register_host_environment(launch.connect.host_id, launch.environment);
        let tunnel = DesktopTunnelRuntime::new_with_pool(
            bridge.runtime_handle(),
            bridge.pool().clone(),
            waker_for_tunnel,
        );
        tunnel.register_host_config(launch.connect.clone());

        let layout_path = vault_config
            .as_ref()
            .map(VaultBootstrapConfig::default_layout_path);
        let vault = match vault_config {
            Some(cfg) => VaultRuntime::bootstrap(cfg, waker_for_vault, 0.0),
            None => VaultRuntime::new_ephemeral(waker_for_vault),
        };
        let appearance = vault.terminal_appearance();

        let host_label = launch.host_label.clone();
        let environment = launch.environment;
        let tmux_control_mode = launch.connect.tmux_control_mode;
        let auto_tmux_session = launch.connect.auto_tmux_session.clone();
        let summary =
            bridge.open_pooled_pane_with_appearance(pane_id, TabId(1), launch, &appearance);
        let tmux_host_id = summary.host_id;
        let tmux_host_label = summary.host_label.clone();
        let tmux_environment = summary.environment;
        let metrics = DesktopMetricsRuntime::new(waker_for_metrics);

        let layout = WorkspaceLayout::single_pane(TabId(1), pane_id, host_label.clone());

        let should_auto_record = vault.host_auto_record_session(summary.host_id).unwrap_or(
            vault.prod_auto_record_sessions() && summary.environment == Environment::Prod,
        );

        let mut panes = BTreeMap::new();
        panes.insert(
            pane_id,
            PaneRuntime {
                summary,
                worker: None,
                backend: Some(TransportBackend::Pooled),
                metrics_transport: None,
                record_tap: new_pane_record_tap(),
                tap_thread: None,
                recorder: None,
            },
        );

        let waker_for_host_providers = Arc::clone(&waker_slot);
        let waker_for_plugin_installer = Arc::clone(&waker_slot);
        let waker_for_client_import = Arc::clone(&waker_slot);
        let mut host = Self {
            layout,
            panes,
            default_host_label: host_label,
            default_environment: environment,
            allow_loopback_tabs: false,
            layout_path,
            audit: crate::audit::AuditLog::new(vault.audit_path(), waker_slot.clone()),
            active_audit_tunnels: HashMap::new(),
            recording_dir_override: None,
            ai: crate::ai_runtime::DesktopAiRuntime::new(waker_slot.clone()),
            waker_slot,
            commands: VecDeque::new(),
            events: Vec::new(),
            pending_copy_replies: VecDeque::new(),
            pending_last_command_output_replies: VecDeque::new(),
            pending_ai_command_output_replies: VecDeque::new(),
            desktop_notifier: None,
            layout_dirty: false,
            persist_scheduled_count: Arc::new(AtomicU64::new(0)),
            vault,
            host_providers: DesktopHostProviderRuntime::new(waker_for_host_providers),
            plugin_installer: DesktopPluginInstallerRuntime::new(waker_for_plugin_installer),
            client_import: crate::client_import::ClientImportRuntime::new(waker_for_client_import),
            extra_host_labels,
            session_bridge: Some(bridge),
            pending_adjacent_opens: Vec::new(),
            fleet_batches: Vec::new(),
            network_recovery: None,
            tmux_controls: HashMap::new(),
            tmux_test_events: VecDeque::new(),
            pending_tmux_backpressure_drops: HashMap::new(),
            sftp,
            metrics,
            tunnel,
            updater: DesktopUpdaterRuntime::new(waker_for_updater),
            strict_danger_guard_overrides: HashMap::new(),
            auto_expect_overrides: HashMap::new(),
            scene_snapshots: BTreeMap::new(),
            tx_key_deploy_done,
            rx_key_deploy_done,
            ssh_key_deploy_in_flight: false,
            last_ssh_key_deploy_notice: None,
            last_ssh_key_deploy_error: None,
        };
        if should_auto_record {
            let _ = host.start_pane_recording(pane_id);
        }
        if tmux_control_mode {
            host.register_tmux_control_pane(
                pane_id,
                TabId(1),
                tmux_host_id,
                tmux_host_label,
                tmux_environment,
                auto_tmux_session,
            );
        }
        host.ensure_network_recovery_monitor();
        host
    }

    fn record_jump_hop_labels(
        extra_host_labels: &mut HashMap<HostId, String>,
        launch: &SshLaunchConfig,
    ) {
        for hop in &launch.connect.jump_chain {
            let label = if hop.port == 22 {
                format!("{}@{}", hop.user, hop.host)
            } else {
                format!("{}@{}:{}", hop.user, hop.host, hop.port)
            };
            extra_host_labels.insert(hop.host_id, label);
        }
    }

    /// Registers the Rune UI `Waker` from `AppSpec::setup` so VT Worker snapshots and SSH events
    /// wake frames, and immediately triggers one wake to prevent lost-wakeup races for any early
    /// `AuthChallenge`, `SshEvent`, or coalesced `dirty` snapshot produced before `setup`.
    pub fn set_waker(&self, waker: Waker) {
        let initial_wake = Arc::clone(&waker);
        *self.waker_slot.lock() = Some(waker);
        initial_wake();
    }

    /// Non-blocking UI wake signal (zero I/O, safe to invoke after first live frame render).
    pub fn wake_ui(&self) {
        if let Some(waker) = self.waker_slot.lock().as_ref() {
            waker();
        }
    }

    /// Returns a `'static` cloneable wake callback suitable for background workers.
    pub fn wake_callback(&self) -> impl Fn() + Send + Sync + 'static {
        let waker_slot = Arc::clone(&self.waker_slot);
        move || {
            if let Some(waker) = waker_slot.lock().as_ref() {
                waker();
            }
        }
    }

    /// Lazily spawns the background OS sleep/wake + network route-change watcher and returns its
    /// bounded event feed (zero UI-thread blocking; Red Line #4).
    fn ensure_network_recovery_monitor(&mut self) -> &NetworkRecoveryFeed {
        if self.network_recovery.is_none() {
            let waker_slot = Arc::clone(&self.waker_slot);
            let (monitor, feed) = NetworkRecoveryMonitor::spawn(move || {
                if let Some(waker) = waker_slot.lock().as_ref() {
                    waker();
                }
            });
            self.network_recovery = Some((monitor, feed));
        }
        &self
            .network_recovery
            .as_ref()
            .expect("network recovery monitor initialized")
            .1
    }

    /// Test seam: injects a synthetic OS wake or network-change event through the same bounded
    /// channel the platform watcher uses.
    pub fn inject_network_recovery_event_for_test(&mut self, event: NetworkRecoveryEvent) -> bool {
        let accepted = self.ensure_network_recovery_monitor().inject(event);
        if accepted {
            self.wake_ui();
        }
        accepted
    }

    /// Non-blocking `Ingest` drain: forwards each OS recovery event to the shared `SessionPool`
    /// so active **Transport Sessions** are probed/reconnected immediately.
    pub fn drain_network_recovery_events(&mut self) -> Vec<NetworkRecoveryEvent> {
        let mut events = Vec::new();
        if let Some((_, feed)) = self.network_recovery.as_ref() {
            while let Some(event) = feed.try_recv() {
                events.push(event);
            }
        }
        if self.vault.status().lock_state.is_unlocked()
            && let Some(bridge) = self.session_bridge.as_ref()
        {
            for event in &events {
                let _ = bridge.handle_network_recovery_event(event);
            }
        }
        events
    }

    /// Returns `true` while the background OS network/power watcher is active (used by tests).
    pub fn has_network_recovery_monitor(&self) -> bool {
        self.network_recovery.is_some()
    }

    /// Whether this host permits spawning local loopback demo tabs (enabled in tests/scenes,
    /// disabled in real-server native launches).
    pub fn allows_loopback_tabs(&self) -> bool {
        self.allow_loopback_tabs
    }

    /// Configures the off-UI-thread updater runtime (used by deterministic integration tests and
    /// enterprise mirror overrides).
    pub fn set_updater_config(&mut self, config: UpdaterConfig) {
        self.updater.set_config(config);
    }

    /// Mutable reference to the off-UI-thread updater runtime.
    pub fn updater_mut(&mut self) -> &mut DesktopUpdaterRuntime {
        &mut self.updater
    }

    /// Triggers one-shot off-UI-thread post-boot health confirmation and obsolete version pruning.
    pub fn confirm_updater_boot_health_async(&mut self) -> bool {
        self.updater.confirm_boot_health_async()
    }

    /// Running thin-launcher executable path (`VARD_LAUNCHER_EXE`) when launched via
    /// `vard-desktop-thin`.
    pub fn updater_launcher_exe(&self) -> Option<&std::path::Path> {
        self.updater.launcher_exe()
    }

    /// Returns `true` when an off-UI-thread update check or download task is currently running.
    pub fn updater_is_in_flight(&self) -> bool {
        self.updater.is_in_flight()
    }

    /// Consumes the off-UI-thread persist flush completion signal triggered prior to update
    /// relaunch.
    pub fn take_persist_flush_completed(&mut self) -> bool {
        self.vault.take_persist_flush_completed()
    }

    /// Consumes any fatal persist flush error (e.g. disconnected background worker) so update
    /// restart can abort cleanly instead of failing open.
    pub fn take_persist_flush_error(&mut self) -> Option<String> {
        self.vault.take_persist_flush_error()
    }

    pub(crate) fn enable_native_notifications(&mut self) {
        self.desktop_notifier = Some(Arc::new(OsDesktopNotifier::default()));
    }

    /// Replaces the OS desktop notification sink with a deterministic test recorder.
    pub fn set_desktop_notifier_for_test(&mut self, notifier: Arc<dyn DesktopNotifier>) {
        self.desktop_notifier = Some(notifier);
    }

    /// Returns the summary for the currently focused **Pane** (or first available **Pane**), or
    /// `None` when the workspace has no open **Panes** yet.
    pub fn active_summary(&self) -> Option<&PaneSummary> {
        self.layout
            .focused_pane_id
            .and_then(|id| self.panes.get(&id))
            .or_else(|| self.panes.values().next())
            .map(|p| &p.summary)
    }

    /// Returns the summary for the currently focused **Pane** (or first available **Pane**).
    pub fn summary(&self) -> &PaneSummary {
        self.active_summary()
            .expect("DesktopHost always owns at least one Pane")
    }

    pub fn summary_for_pane(&self, pane_id: PaneId) -> Option<&PaneSummary> {
        self.panes.get(&pane_id).map(|p| &p.summary)
    }

    /// Overrides a **Pane**'s displayed **Host** label and **Environment** (used by headless UI
    /// regression tests verifying mixed-environment split layouts deterministically).
    pub fn set_pane_host_profile_for_test(
        &mut self,
        pane_id: PaneId,
        host_label: impl Into<String>,
        environment: Environment,
    ) {
        if let Some(pane) = self.panes.get_mut(&pane_id) {
            pane.summary.host_label = host_label.into();
            pane.summary.environment = environment;
        }
    }

    /// Injects a deterministic [`RenderSnapshot`] into `pane_id` for hermetic headless UI scenes,
    /// detaching any local loopback worker off-thread so async loopback banners cannot overwrite it.
    pub fn inject_pane_snapshot_for_scene(&mut self, pane_id: PaneId, snapshot: RenderSnapshot) {
        if let Some(pane) = self.panes.get_mut(&pane_id) {
            let worker = pane.worker.take();
            let backend = pane.backend.take();
            if worker.is_some() || backend.is_some() {
                let reaper = PaneRuntime {
                    summary: pane.summary.clone(),
                    worker,
                    backend,
                    metrics_transport: None,
                    record_tap: new_pane_record_tap(),
                    tap_thread: pane.tap_thread.take(),
                    recorder: pane.recorder.take(),
                };
                reaper.shutdown_nonblocking();
            }
        }
        self.scene_snapshots.insert(pane_id, snapshot);
    }

    /// Returns `true` when `pane_id` is displaying an injected deterministic headless scene
    /// snapshot rather than a live remote SSH connection.
    pub fn has_scene_snapshot(&self, pane_id: PaneId) -> bool {
        self.scene_snapshots.contains_key(&pane_id)
            || self
                .panes
                .get(&pane_id)
                .is_some_and(|p| p.worker.is_none() && p.backend.is_none())
    }

    /// Enables or disables per-**Host** strict screen-scraping mode on Alternate Screen (`ADR-0004`),
    /// persisting the update to the encrypted **Vault** when `host_id` is stored there.
    pub fn set_host_strict_danger_guard(&mut self, host_id: HostId, enabled: bool) {
        self.strict_danger_guard_overrides.insert(host_id, enabled);
        let _ = self.vault.set_host_strict_danger_guard(host_id, enabled);
    }

    /// Explicitly binds or unbinds controlled `auto-expect` rules on a **Host**, persisting the
    /// update to the encrypted **Vault** when `host_id` is stored there.
    pub fn set_host_auto_expect(&mut self, host_id: HostId, enabled: bool) {
        self.auto_expect_overrides.insert(host_id, enabled);
        let _ = self.vault.set_host_auto_expect(host_id, enabled);
    }

    /// Resolves a human-readable host label for `host_id` (used by `AuthDialog` so challenges from
    /// background Panes or intermediate `ProxyJump` bastion hops display the true target host).
    pub fn resolve_host_label(&self, host_id: HostId) -> String {
        if let Some(pane) = self.panes.values().find(|p| p.summary.host_id == host_id) {
            return pane.summary.host_label.clone();
        }
        if let Some(label) = self.vault.resolve_host_label(host_id) {
            return label;
        }
        if let Some((_, _, entry)) = self.host_providers.find_host(host_id) {
            return if !entry.label.is_empty() {
                entry.label.clone()
            } else {
                entry.alias.clone()
            };
        }
        if let Some(label) = self.extra_host_labels.get(&host_id) {
            return label.clone();
        }
        format!("Host #{}", host_id.0)
    }

    /// Resolves the **Environment** for `host_id` (used by `AuthDialog` so agent-forwarding sign
    /// prompts display the true requesting **Host**'s environment badge).
    pub fn resolve_host_environment(&self, host_id: HostId) -> Environment {
        if let Some(pane) = self.panes.values().find(|p| p.summary.host_id == host_id) {
            return pane.summary.environment;
        }
        if let Some(host) = self
            .vault
            .host_summaries()
            .into_iter()
            .find(|h| h.host_id == host_id)
        {
            return host.environment;
        }
        self.default_environment
    }

    fn audit_identity(&self, id: HostId) -> (String, Environment) {
        if let Some(host) = self.host_summaries().into_iter().find(|h| h.host_id == id) {
            return (host.alias, host.environment);
        }
        let env = self
            .panes
            .values()
            .find(|p| p.summary.host_id == id)
            .map_or(self.default_environment, |p| p.summary.environment);
        (self.resolve_host_label(id), env)
    }

    pub(crate) fn recording_dir(&self) -> PathBuf {
        self.recording_dir_override
            .clone()
            .unwrap_or_else(|| self.vault.effective_session_log_dir())
    }

    /// Overrides the `.cast` recording discovery directory (used by deterministic headless scenes
    /// and integration tests so they never scan the developer's home directory).
    pub fn set_recording_dir_override_for_test(&mut self, dir: Option<PathBuf>) {
        self.recording_dir_override = dir;
    }

    /// Appends a deterministic timestamped audit entry directly onto the background audit queue
    /// (used by headless scenes and integration tests).
    pub fn record_audit_at_for_test(
        &self,
        timestamp: u64,
        alias: &str,
        env: Environment,
        kind: AuditKind,
    ) {
        self.audit.record_at(timestamp, alias, env, kind);
    }

    /// Injects a synthetic SFTP event through the host's SFTP runtime (used by integration tests).
    pub fn inject_sftp_event_for_test(&self, event: SftpEvent) {
        self.sftp.inject_event_for_test(event);
    }

    fn resolve_host_launch(&self, host_id: HostId) -> Result<SshLaunchConfig, String> {
        if app_kernel::is_plugin_provider_host_id(host_id) {
            let (_, _, entry) = self
                .host_providers
                .find_host(host_id)
                .ok_or_else(|| format!("未找到主机 #{}，请刷新只读主机清单后重试", host_id.0))?;
            return Ok(self.vault.resolve_provider_host_launch(host_id, entry));
        }
        self.vault.resolve_host_launch(host_id)
    }

    /// Read-only status summaries for active `host-provider` plugins.
    pub fn host_provider_statuses(&self) -> Vec<app_kernel::HostProviderStatusSummary> {
        self.host_providers.status_summaries()
    }

    /// Resolves a merged **Host** into an [`SshLaunchConfig`] via the internal `VaultRuntime` or
    /// active `host-provider` inventory (used by integration tests verifying `ProxyJump` inline
    /// hop IDs, provider launches, and `TransportKey`s).
    pub fn resolve_host_launch_for_test(&self, host_id: HostId) -> Result<SshLaunchConfig, String> {
        self.resolve_host_launch(host_id)
    }

    /// Drains observable `AppEvent`s produced during ticks so the Rune shell can dispatch
    /// clipboard/URL side effects cleanly via `Tx`.
    pub fn drain_events(&mut self) -> Vec<AppEvent> {
        std::mem::take(&mut self.events)
    }

    /// Drains recorded `AppEvent`s (used by integration tests verifying async tick outcomes).
    pub fn drain_events_for_test(&mut self) -> Vec<AppEvent> {
        self.drain_events()
    }

    /// Reports whether the active Vault session currently holds an in-memory DEK.
    pub fn vault_has_active_dek(&self) -> bool {
        self.vault.has_active_dek()
    }

    /// Number of active multiplexed SSH **Transport Sessions** held by the shared `SessionPool`.
    pub fn active_pooled_transport_count(&self) -> usize {
        self.session_bridge
            .as_ref()
            .map_or(0, DesktopSessionBridge::active_transport_count)
    }

    /// Attaches a pooled **Transport Session** to `pane_id` for agentless lightweight Exec metrics
    /// collection reusing the existing authenticated connection.
    pub fn attach_metrics_transport(
        &mut self,
        pane_id: PaneId,
        rt: tokio::runtime::Handle,
        transport: PooledTransportHandle,
    ) {
        if let Some(pane) = self.panes.get_mut(&pane_id) {
            pane.metrics_transport = Some((rt, transport));
        }
    }

    /// Injects a deterministic [`MetricsSample`] into the desktop metrics runtime for headless UI
    /// tests.
    pub fn inject_metrics_sample_for_test(&mut self, sample: MetricsSample) {
        self.metrics.inject_sample_for_test(sample);
    }

    /// Injects a deterministic [`TunnelEvent`] into the desktop tunnel runtime for headless UI
    /// tests.
    pub fn inject_tunnel_event_for_test(&mut self, event: TunnelEvent) {
        self.tunnel.inject_event_for_test(event);
    }

    /// Reports whether a background metrics Exec poller is currently running.
    pub fn is_metrics_polling(&self) -> bool {
        self.metrics.is_polling()
    }

    /// Overrides the background metrics poller cadence (used by fast integration tests).
    pub fn set_metrics_poller_config_for_test(&mut self, config: ssh_core::MetricsPollerConfig) {
        self.metrics.set_config(config);
    }

    /// Configures the isolated SFTP safe-edit temp root & watch cadence (used by integration tests).
    pub fn set_sftp_safe_edit_config_for_test(&self, config: sftp_core::SafeEditConfig) {
        self.sftp.set_safe_edit_config(config);
    }

    /// Enables launching the local system editor when remote files are opened for safe editing.
    pub fn enable_sftp_system_editor_launcher(&self) {
        self.sftp.enable_system_editor_launcher();
    }

    /// Triggers a non-blocking background sweep of stale SFTP edit directories left by prior
    /// crashes (zero UI thread I/O).
    pub fn trigger_sftp_stale_sweep(&self) {
        self.sftp.trigger_stale_sweep();
    }

    /// Opens a new pooled SSH2 **Pane** (split or new **Tab**) using an explicit [`SshLaunchConfig`],
    /// multiplexing onto any existing `SessionPool` **Transport Session** with the same endpoint and
    /// **Jump Chain**.
    pub fn open_pooled_pane_with_launch(
        &mut self,
        launch: SshLaunchConfig,
        target: OpenHostTarget,
    ) -> Result<OpenHostPaneOutcome, String> {
        let host_id = launch.connect.host_id;
        let label = launch.host_label.clone();

        let (tab_id, pane_id, split_id, parent_pane_id, split_axis, created_tab, visibility) =
            match target {
                OpenHostTarget::NewTab => {
                    let out = self.layout.create_tab(Some(label));
                    (
                        out.tab_id,
                        out.pane_id,
                        None,
                        None,
                        None,
                        true,
                        out.visibility,
                    )
                }
                OpenHostTarget::CurrentTabSplit => {
                    if let Some(parent) = self.layout.focused_pane_id
                        && let Some(out) = self.layout.split_pane(parent, SplitAxis::Horizontal)
                    {
                        (
                            out.tab_id,
                            out.new_pane_id,
                            Some(out.split_id),
                            Some(parent),
                            Some(SplitAxis::Horizontal),
                            false,
                            WorkspaceVisibilityDiff::default(),
                        )
                    } else {
                        let out = self.layout.create_tab(Some(label));
                        (
                            out.tab_id,
                            out.pane_id,
                            None,
                            None,
                            None,
                            true,
                            out.visibility,
                        )
                    }
                }
            };

        self.attach_pooled_pane(pane_id, tab_id, launch);

        Ok(OpenHostPaneOutcome {
            host_id,
            tab_id,
            pane_id,
            split_id,
            parent_pane_id,
            split_axis,
            created_tab,
            visibility,
        })
    }

    fn attach_pooled_pane(&mut self, pane_id: PaneId, tab_id: TabId, launch: SshLaunchConfig) {
        Self::record_jump_hop_labels(&mut self.extra_host_labels, &launch);
        let _ = self.ensure_network_recovery_monitor();
        let tmux_control_mode = launch.connect.tmux_control_mode;
        let auto_tmux_session = launch.connect.auto_tmux_session.clone();

        let bridge = self
            .session_bridge
            .get_or_insert_with(|| DesktopSessionBridge::new(Arc::clone(&self.waker_slot)));
        self.sftp
            .attach_pool(bridge.runtime_handle(), bridge.pool().clone());
        self.sftp.register_host_config(launch.connect.clone());
        self.sftp
            .register_host_environment(launch.connect.host_id, launch.environment);
        self.tunnel
            .attach_pool(bridge.runtime_handle(), bridge.pool().clone());
        self.tunnel.register_host_config(launch.connect.clone());
        let appearance = self.vault.terminal_appearance();
        let summary = bridge.open_pooled_pane_with_appearance(pane_id, tab_id, launch, &appearance);
        let tmux_host_id = summary.host_id;
        let tmux_host_label = summary.host_label.clone();
        let tmux_environment = summary.environment;

        let should_auto_record = self
            .vault
            .host_auto_record_session(summary.host_id)
            .unwrap_or(
                self.vault.prod_auto_record_sessions() && summary.environment == Environment::Prod,
            );

        self.panes.insert(
            pane_id,
            PaneRuntime {
                summary,
                worker: None,
                backend: Some(TransportBackend::Pooled),
                metrics_transport: None,
                record_tap: new_pane_record_tap(),
                tap_thread: None,
                recorder: None,
            },
        );

        if tmux_control_mode {
            self.register_tmux_control_pane(
                pane_id,
                tab_id,
                tmux_host_id,
                tmux_host_label,
                tmux_environment,
                auto_tmux_session,
            );
        }

        if should_auto_record {
            let _ = self.start_pane_recording(pane_id);
        }
    }

    fn start_pane_recording(&mut self, pane_id: PaneId) -> Option<String> {
        let log_dir = self.vault.effective_session_log_dir();
        let pane = self.panes.get_mut(&pane_id)?;
        if let Some(existing) = pane.recorder.as_ref() {
            return Some(existing.path().to_string_lossy().into_owned());
        }
        let recorder =
            SessionRecorderHandle::start(log_dir, &pane.summary.host_label, pane_id, 80, 24);
        let path_str = recorder.path().to_string_lossy().into_owned();
        let sender = recorder.sender();
        if matches!(pane.backend, Some(TransportBackend::Pooled)) {
            if let Some(bridge) = self.session_bridge.as_ref() {
                bridge.set_pane_record_tap(pane_id, sender);
            }
        } else {
            *pane.record_tap.lock() = sender;
        }
        pane.recorder = Some(recorder);
        self.events.push(AppEvent::PaneRecordingStarted {
            pane_id,
            path: path_str.clone(),
        });
        Some(path_str)
    }

    fn stop_pane_recording(&mut self, pane_id: PaneId) -> Option<String> {
        let pane = self.panes.get_mut(&pane_id)?;
        if matches!(pane.backend, Some(TransportBackend::Pooled)) {
            if let Some(bridge) = self.session_bridge.as_ref() {
                bridge.set_pane_record_tap(pane_id, None);
            }
        } else {
            *pane.record_tap.lock() = None;
        }
        let recorder = pane.recorder.take()?;
        let path = recorder.stop_nonblocking();
        let path_str = path.to_string_lossy().into_owned();
        self.events.push(AppEvent::PaneRecordingStopped {
            pane_id,
            path: path_str.clone(),
        });
        Some(path_str)
    }

    fn sync_metrics_for_pane(&mut self, pane_id: PaneId) {
        if !self.metrics.is_enabled() {
            self.metrics.stop_poller();
            return;
        }
        let Some(pane) = self.panes.get(&pane_id) else {
            self.metrics.stop_poller();
            return;
        };
        if pane.summary.is_local_shell() {
            self.metrics.stop_poller();
            return;
        }
        let target = MetricsTarget {
            pane_id,
            host_id: pane.summary.host_id,
            host_label: pane.summary.host_label.clone(),
        };
        let transport = pane.metrics_transport.clone().or_else(|| {
            if matches!(pane.backend, Some(TransportBackend::Pooled)) && pane.summary.connected {
                self.session_bridge
                    .as_ref()
                    .and_then(|bridge| bridge.connected_transport_for_pane(pane_id))
            } else {
                None
            }
        });
        if let Some((rt, transport)) = transport {
            self.metrics.start_for_transport(&rt, transport, target);
        } else {
            self.metrics.stop_poller();
        }
    }

    fn refresh_focused_metrics_poller(&mut self) {
        if !self.metrics.is_enabled() {
            self.metrics.stop_poller();
            return;
        }
        if let Some(pane_id) = self.layout.focused_pane_id {
            self.sync_metrics_for_pane(pane_id);
        } else {
            self.metrics.stop_poller();
        }
    }

    fn register_tmux_control_pane(
        &mut self,
        control_pane: PaneId,
        control_tab_id: TabId,
        host_id: HostId,
        host_label: String,
        environment: Environment,
        auto_tmux_session: Option<String>,
    ) {
        self.tmux_controls.insert(
            control_pane,
            TmuxControlState::new(
                control_pane,
                control_tab_id,
                host_id,
                host_label,
                environment,
                auto_tmux_session,
            ),
        );
        if let Some(pane) = self.panes.get_mut(&control_pane) {
            pane.summary.title = "tmux 控制".to_owned();
        }
    }

    /// Enables tmux control-mode state on an existing (loopback) Pane for headless scenes/tests.
    pub fn enable_tmux_control_scene_for_test(&mut self, control_pane: PaneId) {
        if self.tmux_controls.contains_key(&control_pane) {
            return;
        }
        let Some((host_id, host_label, environment)) = self.panes.get(&control_pane).map(|p| {
            (
                p.summary.host_id,
                p.summary.host_label.clone(),
                p.summary.environment,
            )
        }) else {
            return;
        };
        let tab_id = self
            .layout
            .tab_for_pane(control_pane)
            .unwrap_or(self.layout.active_tab_id);
        self.register_tmux_control_pane(
            control_pane,
            tab_id,
            host_id,
            host_label,
            environment,
            None,
        );
    }

    /// Test/scene seam: injects a parsed `tmux -CC` control event for `control_pane`.
    pub fn inject_tmux_control_event_for_test(
        &mut self,
        control_pane: PaneId,
        event: TmuxControlEvent,
    ) {
        self.enable_tmux_control_scene_for_test(control_pane);
        self.tmux_test_events.push_back((control_pane, event));
    }

    /// Number of currently mapped remote `tmux` panes across all control sessions (test seam).
    pub fn tmux_mapped_pane_count(&self) -> usize {
        self.tmux_controls
            .values()
            .map(|state| state.panes.len())
            .sum()
    }

    /// Applies queued `tmux -CC` control events and routes `%output` bytes into per-Pane VT
    /// Workers. Returns `true` when the workspace layout/titles changed so `Ingest` syncs UI state.
    fn ingest_tmux_control(&mut self) -> bool {
        let mut ui_changed = false;
        let control_ids: Vec<PaneId> = self.tmux_controls.keys().copied().collect();
        for control_pane in control_ids {
            if !self.tmux_controls.contains_key(&control_pane) {
                continue;
            }
            let mut events = Vec::new();
            if let Some(bridge) = self.session_bridge.as_mut() {
                events.extend(
                    bridge
                        .drain_tmux_control_events(control_pane, TMUX_CONTROL_MAX_EVENTS_PER_TICK),
                );
            }
            if !self.tmux_test_events.is_empty() {
                let mut remaining = VecDeque::new();
                while let Some((pane, event)) = self.tmux_test_events.pop_front() {
                    if pane == control_pane {
                        events.push(event);
                    } else {
                        remaining.push_back((pane, event));
                    }
                }
                self.tmux_test_events = remaining;
            }
            // Flush older backpressured `%output` chunks FIRST so newly arriving `%output`
            // chunks can never overtake previously queued bytes for the same Pane.
            let _ = self.flush_pending_tmux_output(control_pane);
            for event in events {
                if self.apply_tmux_event(control_pane, event) {
                    ui_changed = true;
                }
            }
            let _ = self.flush_pending_tmux_output(control_pane);
        }
        ui_changed
    }

    fn flush_pending_tmux_output(&mut self, control_pane: PaneId) -> bool {
        let mut progress = false;
        let mut closed_tmux_panes: Vec<u32> = Vec::new();
        if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
            for (&tmux_pane_id, binding) in state.panes.iter_mut() {
                if binding.pending_output.is_empty() {
                    continue;
                }
                let out = binding.flush_pending();
                progress |= out.progressed;
                if out.channel_closed {
                    closed_tmux_panes.push(tmux_pane_id);
                }
            }
        }
        for tmux_pane_id in closed_tmux_panes {
            progress |= self.remove_tmux_pane_binding(control_pane, tmux_pane_id);
        }
        progress
    }

    /// Non-blocking drain of per-**Pane** `tmux -CC` `%output` backpressure drop counts for
    /// synchronous Phase 1 (`Ingest`) accounting on `TerminalSurfaceState`.
    pub fn drain_tmux_backpressure_drops(&mut self) -> Vec<(PaneId, u64)> {
        let mut drops: Vec<(PaneId, u64)> = self.pending_tmux_backpressure_drops.drain().collect();
        drops.sort_by_key(|(pane_id, _)| pane_id.0);
        drops
    }

    fn apply_tmux_event(&mut self, control_pane: PaneId, event: TmuxControlEvent) -> bool {
        if !self.tmux_controls.contains_key(&control_pane) {
            return false;
        }
        match event {
            TmuxControlEvent::Output { pane_id, bytes } => {
                let mut changed = self.ensure_tmux_pane_for_output(control_pane, pane_id);
                let mut backpressured_pane = None;
                let mut dropped_for_pane: Option<(PaneId, u64)> = None;
                let mut closed_pane = false;
                if let Some(state) = self.tmux_controls.get_mut(&control_pane)
                    && let Some(binding) = state.panes.get_mut(&pane_id)
                {
                    let vard_pane = binding.pane_id;
                    let out = binding.push_output(Bytes::from(bytes));
                    if out.dropped_chunks > 0 {
                        state.dropped_output_chunks = state
                            .dropped_output_chunks
                            .saturating_add(out.dropped_chunks);
                        state.dropped_output_bytes =
                            state.dropped_output_bytes.saturating_add(out.dropped_bytes);
                        dropped_for_pane = Some((vard_pane, out.dropped_chunks));
                    }
                    if out.backpressured {
                        backpressured_pane = Some(vard_pane);
                    }
                    closed_pane = out.channel_closed;
                }
                if let Some((vard_pane, chunks)) = dropped_for_pane {
                    *self
                        .pending_tmux_backpressure_drops
                        .entry(vard_pane)
                        .or_insert(0) += chunks;
                }
                if closed_pane {
                    changed |= self.remove_tmux_pane_binding(control_pane, pane_id);
                }
                if let Some(vard_pane) = backpressured_pane {
                    self.events
                        .push(AppEvent::PtyBackpressure { pane_id: vard_pane });
                }
                changed
            }
            TmuxControlEvent::WindowAdd { window_id } => {
                if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
                    if !state.windows.contains_key(&window_id)
                        && !state.pending_window_titles.contains_key(&window_id)
                    {
                        state
                            .pending_window_titles
                            .insert(window_id, format!("tmux @{window_id}"));
                    }
                    if state.active_window.is_none() {
                        state.active_window = Some(window_id);
                    }
                }
                false
            }
            TmuxControlEvent::WindowClose { window_id } => {
                self.close_tmux_window(control_pane, window_id)
            }
            TmuxControlEvent::WindowRenamed { window_id, name } => {
                let mut tab_title = None;
                if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
                    if let Some(window) = state.windows.get_mut(&window_id) {
                        window.title = name.clone();
                        tab_title = Some((window.tab_id, name.clone()));
                    } else {
                        state.pending_window_titles.insert(window_id, name.clone());
                    }
                }
                if let Some((tab_id, title)) = tab_title {
                    self.layout.set_tab_title(tab_id, title);
                    if let Some(window) = self
                        .tmux_controls
                        .get(&control_pane)
                        .and_then(|state| state.windows.get(&window_id))
                    {
                        for tmux_pane in window.panes.clone() {
                            if let Some(vard_pane) = self
                                .tmux_controls
                                .get(&control_pane)
                                .and_then(|state| state.panes.get(&tmux_pane))
                                .map(|binding| binding.pane_id)
                                && let Some(pane) = self.panes.get_mut(&vard_pane)
                            {
                                pane.summary.title = format!("{name} (%{tmux_pane})");
                            }
                        }
                    }
                    return true;
                }
                false
            }
            TmuxControlEvent::WindowPaneChanged { window_id, pane_id } => {
                if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
                    state.active_window = Some(window_id);
                }
                self.ensure_tmux_pane_in_window(control_pane, window_id, pane_id)
            }
            TmuxControlEvent::LayoutChange { window_id, layout } => {
                let split_steps = vt_core::plan_tmux_layout_splits(&layout);
                if split_steps.is_empty() {
                    return false;
                }
                let live_ids: std::collections::HashSet<u32> =
                    split_steps.iter().map(|step| step.pane_id).collect();
                let mut changed = false;
                for step in split_steps {
                    let axis = match step.direction {
                        Some(vt_core::TmuxSplitDirection::Vertical) => SplitAxis::Vertical,
                        _ => SplitAxis::Horizontal,
                    };
                    changed |= self.ensure_tmux_pane_in_window_with_parent(
                        control_pane,
                        window_id,
                        step.pane_id,
                        step.parent_pane_id,
                        axis,
                    );
                }
                let stale_panes: Vec<u32> = self
                    .tmux_controls
                    .get(&control_pane)
                    .and_then(|state| state.windows.get(&window_id))
                    .map(|window| {
                        window
                            .panes
                            .iter()
                            .copied()
                            .filter(|pane_id| !live_ids.contains(pane_id))
                            .collect()
                    })
                    .unwrap_or_default();
                for stale_pane_id in stale_panes {
                    changed |= self.remove_tmux_pane_binding(control_pane, stale_pane_id);
                }
                changed
            }
            TmuxControlEvent::SessionChanged { name, .. }
            | TmuxControlEvent::SessionRenamed { name } => {
                let mut changed = false;
                let control_tab = self.tmux_controls.get_mut(&control_pane).map(|state| {
                    if state.session_name.as_deref() != Some(name.as_str()) {
                        state.session_name = Some(name.clone());
                        true
                    } else {
                        false
                    }
                });
                if control_tab == Some(true) {
                    let tab_id = self
                        .tmux_controls
                        .get(&control_pane)
                        .map(|state| state.control_tab_id);
                    if let Some(tab_id) = tab_id {
                        changed |= self.layout.set_tab_title(tab_id, format!("tmux: {name}"));
                    }
                }
                changed
            }
            TmuxControlEvent::SessionWindowChanged { window_id, .. } => {
                if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
                    state.active_window = Some(window_id);
                }
                false
            }
            TmuxControlEvent::PaneDied { pane_id } => {
                self.remove_tmux_pane_binding(control_pane, pane_id)
            }
            TmuxControlEvent::Exit { .. } => self.close_all_tmux_windows(control_pane),
            TmuxControlEvent::Begin { .. }
            | TmuxControlEvent::End { .. }
            | TmuxControlEvent::Error { .. }
            | TmuxControlEvent::BlockLine { .. }
            | TmuxControlEvent::PaneModeChanged { .. }
            | TmuxControlEvent::ClientDetached { .. }
            | TmuxControlEvent::PlainLine(_) => false,
        }
    }

    fn ensure_tmux_pane_for_output(&mut self, control_pane: PaneId, tmux_pane_id: u32) -> bool {
        if self
            .tmux_controls
            .get(&control_pane)
            .is_some_and(|state| state.panes.contains_key(&tmux_pane_id))
        {
            return false;
        }
        let window_id = match self.tmux_controls.get(&control_pane) {
            Some(state) => {
                if let Some(active) = state.active_window
                    && (state.windows.contains_key(&active)
                        || state.pending_window_titles.contains_key(&active))
                {
                    active
                } else if state.windows.len() == 1 {
                    *state.windows.keys().next().unwrap_or(&0)
                } else {
                    state
                        .pending_window_titles
                        .keys()
                        .min()
                        .copied()
                        .unwrap_or_default()
                }
            }
            None => return false,
        };
        self.ensure_tmux_pane_in_window(control_pane, window_id, tmux_pane_id)
    }

    fn ensure_tmux_window(&mut self, control_pane: PaneId, window_id: u32) -> bool {
        let exists = self
            .tmux_controls
            .get(&control_pane)
            .is_some_and(|state| state.windows.contains_key(&window_id));
        if exists {
            return false;
        }
        let Some(title) = self
            .tmux_controls
            .get(&control_pane)
            .map(|state| state.window_title(window_id))
        else {
            return false;
        };
        let out = self.layout.create_tab(Some(title.clone()));
        if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
            state.pending_window_titles.remove(&window_id);
            state.windows.insert(
                window_id,
                TmuxWindowState {
                    window_id,
                    tab_id: out.tab_id,
                    title,
                    panes: Vec::new(),
                },
            );
            state.window_first_pane.insert(window_id, out.pane_id);
        }
        true
    }

    fn ensure_tmux_pane_in_window(
        &mut self,
        control_pane: PaneId,
        window_id: u32,
        tmux_pane_id: u32,
    ) -> bool {
        self.ensure_tmux_pane_in_window_with_parent(
            control_pane,
            window_id,
            tmux_pane_id,
            None,
            SplitAxis::Horizontal,
        )
    }

    fn ensure_tmux_pane_in_window_with_parent(
        &mut self,
        control_pane: PaneId,
        window_id: u32,
        tmux_pane_id: u32,
        parent_tmux_pane_id: Option<u32>,
        axis: SplitAxis,
    ) -> bool {
        if self
            .tmux_controls
            .get(&control_pane)
            .is_some_and(|state| state.panes.contains_key(&tmux_pane_id))
        {
            return false;
        }
        let _ = self.ensure_tmux_window(control_pane, window_id);
        let target = {
            let Some(state) = self.tmux_controls.get(&control_pane) else {
                return false;
            };
            let Some(window) = state.windows.get(&window_id) else {
                return false;
            };
            if let Some(first) = state.window_first_pane.get(&window_id).copied() {
                Some((window.tab_id, Some(first), None))
            } else if let Some(parent_tmux) = parent_tmux_pane_id
                .filter(|id| state.panes.contains_key(id))
                .or_else(|| window.panes.first().copied())
            {
                let parent = state.panes.get(&parent_tmux).map(|binding| binding.pane_id);
                parent.map(|parent| (window.tab_id, None, Some(parent)))
            } else {
                None
            }
        };
        let Some((expected_tab, first_pane, split_parent)) = target else {
            return false;
        };
        let (tab_id, vard_pane) = if let Some(first) = first_pane {
            (expected_tab, first)
        } else if let Some(parent) = split_parent {
            let Some(out) = self.layout.split_pane(parent, axis) else {
                return false;
            };
            (out.tab_id, out.new_pane_id)
        } else {
            return false;
        };
        if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
            state.window_first_pane.remove(&window_id);
            if let Some(window) = state.windows.get_mut(&window_id) {
                window.panes.push(tmux_pane_id);
            }
            state.active_window = Some(window_id);
        }
        self.create_tmux_pane_runtime(
            control_pane,
            vard_pane,
            tab_id,
            tmux_pane_id,
            Some(window_id),
        );
        true
    }

    fn create_tmux_pane_runtime(
        &mut self,
        control_pane: PaneId,
        vard_pane: PaneId,
        tab_id: TabId,
        tmux_pane_id: u32,
        window_id: Option<u32>,
    ) {
        let Some((host_id, host_label, environment, connected)) =
            self.panes.get(&control_pane).map(|pane| {
                (
                    pane.summary.host_id,
                    pane.summary.host_label.clone(),
                    pane.summary.environment,
                    pane.summary.connected,
                )
            })
        else {
            return;
        };
        let appearance = self.vault.terminal_appearance();
        let palette = appearance.color_scheme.palette();
        let vt_cfg = VtWorkerConfig {
            cols: 80,
            rows: 24,
            default_fg: palette.fg,
            default_bg: palette.bg,
            cursor_color: Some(palette.cursor),
            palette: Some(palette.to_256_palette()),
            cursor_style: appearance.cursor_style.to_vt_cursor_shape(),
            cursor_blink: appearance.cursor_blink,
            ..VtWorkerConfig::default()
        };
        let (tx_out, rx_out) = mpsc::channel::<Bytes>(PTY_OUTPUT_CHANNEL_CAPACITY);
        let (tx_in, rx_in) = mpsc::channel::<PtyOutbound>(PTY_OUTPUT_CHANNEL_CAPACITY);
        let waker_for_worker = Arc::clone(&self.waker_slot);
        let worker = spawn_vt_worker(vt_cfg, rx_out, tx_in, move || {
            if let Some(waker) = waker_for_worker.lock().as_ref() {
                waker();
            }
        });
        let input_task = self.session_bridge.as_ref().map(|bridge| {
            let rt = bridge.runtime_handle();
            let target = bridge.tmux_control_input_target(control_pane);
            rt.spawn(async move {
                let Some(target) = target else {
                    return;
                };
                let mut rx_in = rx_in;
                while let Some(outbound) = rx_in.recv().await {
                    let encoded = match &outbound {
                        PtyOutbound::Bytes(bytes) => encode_send_keys_bytes(tmux_pane_id, bytes),
                        PtyOutbound::Resize { cols, rows, .. } => {
                            encode_resize_pane(tmux_pane_id, *cols, *rows)
                        }
                        PtyOutbound::Signal(signal) => {
                            encode_send_signal(tmux_pane_id, *signal).unwrap_or_default()
                        }
                    };
                    if encoded.is_empty() {
                        continue;
                    }
                    let maybe_tx = target.lock().clone();
                    let Some(tx) = maybe_tx else {
                        continue;
                    };
                    if tx
                        .send(PtyOutbound::Bytes(Bytes::from(encoded)))
                        .await
                        .is_err()
                    {
                        // The control channel may be mid-reconnect before `rebind_host_panes`
                        // swaps in the new sender; stay alive until `rx_in` closes.
                        continue;
                    }
                }
            })
        });
        let summary = PaneSummary {
            pane_id: vard_pane,
            tab_id,
            host_id,
            host_label,
            environment,
            title: format!("tmux %{tmux_pane_id}"),
            cwd: None,
            connected,
        };
        self.panes.insert(
            vard_pane,
            PaneRuntime {
                summary,
                worker: Some(worker),
                backend: Some(TransportBackend::TmuxMapped),
                metrics_transport: None,
                record_tap: new_pane_record_tap(),
                tap_thread: None,
                recorder: None,
            },
        );
        if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
            state.panes.insert(
                tmux_pane_id,
                TmuxPaneBinding::new(tmux_pane_id, vard_pane, window_id, tx_out, input_task),
            );
            state.pane_to_tmux.insert(vard_pane, tmux_pane_id);
        }
    }

    fn close_tmux_window(&mut self, control_pane: PaneId, window_id: u32) -> bool {
        let removed = self.tmux_controls.get_mut(&control_pane).and_then(|state| {
            state.pending_window_titles.remove(&window_id);
            state.window_first_pane.remove(&window_id);
            let removed = state.windows.remove(&window_id);
            if state.active_window == Some(window_id) {
                state.active_window = state.windows.keys().min().copied();
            }
            removed
        });
        let Some(window) = removed else {
            return false;
        };
        for tmux_pane in window.panes {
            let binding = self
                .tmux_controls
                .get_mut(&control_pane)
                .and_then(|state| state.panes.remove(&tmux_pane));
            if let Some(binding) = binding {
                let vard_pane = binding.pane_id;
                if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
                    state.pane_to_tmux.remove(&vard_pane);
                }
                drop(binding);
                if let Some(pane) = self.panes.remove(&vard_pane) {
                    pane.shutdown_nonblocking();
                }
                let _ = self.layout.close_pane(vard_pane);
            }
        }
        if self.layout.tabs.iter().any(|tab| tab.id == window.tab_id) {
            if self.layout.tabs.len() > 1 {
                let _ = self.layout.close_tab(window.tab_id);
            } else {
                let _ = self.layout.close_last_tab_to_empty(window.tab_id);
            }
        }
        true
    }

    fn remove_tmux_pane_binding(&mut self, control_pane: PaneId, tmux_pane_id: u32) -> bool {
        let binding = self
            .tmux_controls
            .get_mut(&control_pane)
            .and_then(|state| state.panes.remove(&tmux_pane_id));
        let Some(binding) = binding else {
            return false;
        };
        let vard_pane = binding.pane_id;
        if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
            state.pane_to_tmux.remove(&vard_pane);
            for window in state.windows.values_mut() {
                window.panes.retain(|pane| *pane != tmux_pane_id);
            }
        }
        drop(binding);
        if let Some(pane) = self.panes.remove(&vard_pane) {
            pane.shutdown_nonblocking();
        }
        let _ = self.layout.close_pane(vard_pane);
        true
    }

    fn close_all_tmux_windows(&mut self, control_pane: PaneId) -> bool {
        let window_ids: Vec<u32> = self
            .tmux_controls
            .get(&control_pane)
            .map(|state| state.windows.keys().copied().collect())
            .unwrap_or_default();
        let mut changed = false;
        for window_id in window_ids {
            changed |= self.close_tmux_window(control_pane, window_id);
        }
        if let Some(state) = self.tmux_controls.get_mut(&control_pane) {
            if !state.pending_window_titles.is_empty() || state.active_window.is_some() {
                changed = true;
            }
            state.pending_window_titles.clear();
            state.window_first_pane.clear();
            state.active_window = None;
        }
        changed
    }

    /// Cleans up tmux mappings when a Pane/Tab closes: closing the control Pane also closes every
    /// mapped window/tab (no orphaned panes); closing a mapped Pane removes only its binding.
    fn cleanup_tmux_for_closed_pane(&mut self, pane_id: PaneId) {
        if self.tmux_controls.contains_key(&pane_id) {
            self.close_all_tmux_windows(pane_id);
            if let Some(state) = self.tmux_controls.remove(&pane_id) {
                drop(state);
            }
            return;
        }
        for state in self.tmux_controls.values_mut() {
            if let Some(tmux_pane) = state.pane_to_tmux.remove(&pane_id) {
                state.panes.remove(&tmux_pane);
                for window in state.windows.values_mut() {
                    window.panes.retain(|pane| *pane != tmux_pane);
                }
            }
        }
    }
}

impl Drop for DesktopHost {
    fn drop(&mut self) {
        self.sftp.close_all_edit_sessions_nonblocking();
        self.tunnel.stop_all_nonblocking();
        for id in std::mem::take(&mut self.active_audit_tunnels).into_values() {
            self.audit_event(id, AuditKind::TunnelStopped);
        }
        self.metrics.stop_poller();
        let panes = std::mem::take(&mut self.panes);
        for (_, pane) in panes {
            pane.shutdown_nonblocking();
        }
        drop(self.session_bridge.take());
    }
}

impl TerminalHost for DesktopHost {
    fn take_dirty_snapshot(&mut self, pane_id: PaneId) -> Option<RenderSnapshot> {
        if let Some(snapshot) = self.scene_snapshots.remove(&pane_id) {
            return Some(snapshot);
        }
        let pane = self.panes.get(&pane_id)?;
        if let Some(worker) = pane.worker.as_ref() {
            // Microsecond O(1) swap under `FairMutex` (ADR-0001).
            return worker.bridge.take_dirty_snapshot();
        }
        if matches!(pane.backend, Some(TransportBackend::Pooled)) {
            return self
                .session_bridge
                .as_ref()
                .and_then(|bridge| bridge.take_dirty_snapshot(pane_id));
        }
        None
    }

    fn drain_vt_events(&mut self, pane_id: PaneId) -> Vec<VtEffectEvent> {
        let Some(pane) = self.panes.get(&pane_id) else {
            return Vec::new();
        };
        if let Some(worker) = pane.worker.as_ref() {
            let mut out = Vec::new();
            while let Ok(ev) = worker.bridge.rx_vt_events.try_recv() {
                out.push(ev);
            }
            return out;
        }
        if matches!(pane.backend, Some(TransportBackend::Pooled)) {
            return self
                .session_bridge
                .as_ref()
                .map(|bridge| bridge.drain_vt_events(pane_id))
                .unwrap_or_default();
        }
        Vec::new()
    }

    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        let decision = match &event {
            AppEvent::DangerGuardBlocked { targets, .. } => {
                Some((targets, AuditKind::DangerBlocked))
            }
            AppEvent::DangerGuardConfirmed { targets, .. } => {
                Some((targets, AuditKind::DangerOverride))
            }
            AppEvent::DangerGuardCancelled { targets, .. } => {
                Some((targets, AuditKind::DangerCancelled))
            }
            _ => None,
        };
        if let Some((targets, kind)) = decision {
            for pid in targets {
                if let Some(pane) = self.panes.get(pid) {
                    self.audit_event(pane.summary.host_id, kind);
                }
            }
        }
        self.events.push(event);
    }
}

impl WorkspaceHost for DesktopHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: self.layout.active_tab_id,
            focused_pane_id: self.layout.focused_pane_id,
        }
    }

    fn focused_pane(&self) -> Option<PaneId> {
        self.layout.focused_pane_id
    }

    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        self.panes.get(&pane_id).map(|p| p.summary.clone())
    }

    fn set_focused_pane(&mut self, pane_id: PaneId) {
        if self.layout.focus_pane(pane_id).is_none() {
            self.layout.focused_pane_id = Some(pane_id);
        }
    }

    fn update_pane_title(&mut self, pane_id: PaneId, title: String) {
        if let Some(pane) = self.panes.get_mut(&pane_id) {
            pane.summary.title = title;
        }
    }

    fn update_pane_cwd(&mut self, pane_id: PaneId, cwd: String) {
        if let Some(pane) = self.panes.get_mut(&pane_id) {
            pane.summary.cwd = Some(cwd);
        }
    }

    fn mark_layout_dirty(&mut self) {
        self.layout_dirty = true;
    }

    fn tab_summaries(&self) -> Vec<TabSummary> {
        self.layout.tab_summaries()
    }

    fn workspace_layout(&self) -> WorkspaceLayout {
        self.layout.clone()
    }

    fn create_tab(&mut self, title: Option<String>) -> Option<CreateTabOutcome> {
        if !self.allow_loopback_tabs {
            return None;
        }
        let out = self.layout.create_tab(title);
        let appearance = self.vault.terminal_appearance();
        let runtime = Self::spawn_loopback_pane(
            &self.waker_slot,
            out.tab_id,
            out.pane_id,
            &self.default_host_label,
            self.default_environment,
            true,
            &appearance,
        );
        self.panes.insert(out.pane_id, runtime);
        Some(out)
    }

    fn switch_tab(&mut self, tab_id: TabId) -> Option<WorkspaceVisibilityDiff> {
        self.layout.switch_tab(tab_id)
    }

    fn close_tab(&mut self, tab_id: TabId) -> Option<CloseTabOutcome> {
        let out = if let Some(out) = self.layout.close_tab(tab_id) {
            out
        } else if !self.allow_loopback_tabs
            && let Some(closed_pane_ids) = self.layout.close_last_tab_to_empty(tab_id)
        {
            CloseTabOutcome {
                closed_tab_id: tab_id,
                closed_pane_ids,
                new_active_tab_id: TabId(0),
                new_focused_pane_id: PaneId(0),
                visibility: WorkspaceVisibilityDiff::default(),
            }
        } else {
            return None;
        };
        self.sftp.close_edit_sessions_for_tab(tab_id);
        for closed_pid in &out.closed_pane_ids {
            self.sftp.close_edit_sessions_for_pane(*closed_pid);
            let _ = self.stop_pane_recording(*closed_pid);
            self.cleanup_tmux_for_closed_pane(*closed_pid);
            if let Some(pane) = self.panes.remove(closed_pid) {
                if matches!(pane.backend, Some(TransportBackend::Pooled)) {
                    if let Some(bridge) = self.session_bridge.as_mut() {
                        bridge.close_pane_nonblocking(*closed_pid);
                    }
                } else {
                    pane.shutdown_nonblocking();
                }
            }
        }
        self.refresh_focused_metrics_poller();
        Some(out)
    }

    fn reorder_tab(&mut self, from_index: usize, to_index: usize) -> bool {
        self.layout.reorder_tab(from_index, to_index)
    }

    fn tear_off_tab(
        &mut self,
        tab_id: TabId,
        drop_position: Option<[f32; 2]>,
    ) -> Option<TearOffTabOutcome> {
        self.layout.tear_off_tab(tab_id, drop_position)
    }

    fn reattach_tab(
        &mut self,
        window_id: DetachedWindowId,
        tab_id: TabId,
    ) -> Option<ReattachTabOutcome> {
        self.layout.reattach_tab(window_id, tab_id)
    }

    fn split_pane(&mut self, pane_id: PaneId, axis: SplitAxis) -> Option<SplitPaneOutcome> {
        let is_local_shell = self
            .panes
            .get(&pane_id)
            .is_some_and(|p| p.summary.is_local_shell());
        if is_local_shell {
            let out = self.layout.split_pane(pane_id, axis)?;
            let visible = self.layout.active_tab_id == out.tab_id
                || self
                    .layout
                    .detached_window_for_pane(out.new_pane_id)
                    .is_some();
            let appearance = self.vault.terminal_appearance();
            match Self::spawn_local_shell_pane(
                &self.waker_slot,
                out.tab_id,
                out.new_pane_id,
                visible,
                &appearance,
                None,
            ) {
                Ok(runtime) => {
                    self.panes.insert(out.new_pane_id, runtime);
                    return Some(out);
                }
                Err(_) => {
                    let _ = self.layout.close_pane(out.new_pane_id);
                    return None;
                }
            }
        }
        if !self.allow_loopback_tabs {
            let host_id = self.panes.get(&pane_id)?.summary.host_id;
            let launch = self.resolve_host_launch(host_id).ok()?;
            let out = self.layout.split_pane(pane_id, axis)?;
            self.attach_pooled_pane(out.new_pane_id, out.tab_id, launch);
            self.refresh_focused_metrics_poller();
            return Some(out);
        }
        let out = self.layout.split_pane(pane_id, axis)?;
        let visible = self.layout.active_tab_id == out.tab_id
            || self
                .layout
                .detached_window_for_pane(out.new_pane_id)
                .is_some();
        let appearance = self.vault.terminal_appearance();
        let runtime = Self::spawn_loopback_pane(
            &self.waker_slot,
            out.tab_id,
            out.new_pane_id,
            &self.default_host_label,
            self.default_environment,
            visible,
            &appearance,
        );
        self.panes.insert(out.new_pane_id, runtime);
        Some(out)
    }

    fn close_pane(&mut self, pane_id: PaneId) -> Option<ClosePaneOutcome> {
        let out = if let Some(out) = self.layout.close_pane(pane_id) {
            out
        } else if !self.allow_loopback_tabs
            && self.layout.tabs.len() == 1
            && let Some(tab_id) = self
                .layout
                .tabs
                .first()
                .filter(|t| t.pane_ids() == [pane_id])
                .map(|t| t.id)
            && self.layout.close_last_tab_to_empty(tab_id).is_some()
        {
            ClosePaneOutcome {
                closed_pane_id: pane_id,
                closed_tab_id: Some(tab_id),
                new_focused_pane_id: None,
                visibility: WorkspaceVisibilityDiff::default(),
            }
        } else {
            return None;
        };
        self.sftp.close_edit_sessions_for_pane(pane_id);
        if let Some(closed_tab_id) = out.closed_tab_id {
            self.sftp.close_edit_sessions_for_tab(closed_tab_id);
        }
        let _ = self.stop_pane_recording(pane_id);
        self.cleanup_tmux_for_closed_pane(pane_id);
        if let Some(pane) = self.panes.remove(&pane_id) {
            if matches!(pane.backend, Some(TransportBackend::Pooled)) {
                if let Some(bridge) = self.session_bridge.as_mut() {
                    bridge.close_pane_nonblocking(pane_id);
                }
            } else {
                pane.shutdown_nonblocking();
            }
        }
        self.refresh_focused_metrics_poller();
        Some(out)
    }

    fn set_split_ratio(&mut self, split_id: SplitId, ratio: f32) -> Option<Vec<PaneId>> {
        self.layout.set_split_ratio(split_id, ratio)
    }

    fn focus_next_pane(&mut self, reverse: bool) -> Option<PaneId> {
        self.layout.focus_next_pane_in_active_tab(reverse)
    }
}

impl VaultHost for DesktopHost {
    fn vault_status(&self) -> VaultStatusProjection {
        self.vault.status()
    }

    fn plugin_settings(&self) -> app_kernel::PluginSettings {
        self.vault.plugin_settings()
    }

    fn terminal_appearance(&self) -> TerminalAppearanceSettings {
        self.vault.terminal_appearance()
    }

    fn ai_provider_projection(&self) -> app_kernel::AiProviderProjection {
        self.vault.ai_provider_projection()
    }

    fn command_alert_threshold_secs(&self) -> u64 {
        self.vault.command_alert_threshold_secs()
    }

    fn osc52_clipboard_policy(&self) -> app_kernel::Osc52ClipboardPolicy {
        self.vault.osc52_clipboard_policy()
    }

    fn desktop_notify_on_command_finish(&self) -> bool {
        self.vault.desktop_notify_on_command_finish()
    }

    fn prod_auto_record_sessions(&self) -> bool {
        self.vault.prod_auto_record_sessions()
    }

    fn prod_read_only_default(&self) -> bool {
        self.vault.prod_read_only_default()
    }

    fn session_log_dir(&self) -> Option<String> {
        self.vault.session_log_dir()
    }

    fn host_auto_record_session(&self, host_id: HostId) -> Option<bool> {
        self.vault.host_auto_record_session(host_id)
    }

    fn keybind_overrides(&self) -> app_kernel::KeybindOverrides {
        self.vault.keybind_overrides()
    }

    fn update_settings(&self) -> UpdateSettings {
        self.vault.update_settings()
    }

    fn set_update_settings(&mut self, settings: UpdateSettings) -> Result<(), String> {
        self.vault.set_update_settings(settings)
    }

    fn host_summaries(&self) -> Vec<HostSummary> {
        if !self.vault.status().lock_state.is_unlocked() {
            return Vec::new();
        }
        let mut summaries = self.vault.host_summaries();
        let taken_aliases: HashSet<String> = summaries.iter().map(|h| h.alias.clone()).collect();
        summaries.extend(self.host_providers.host_summaries(&taken_aliases));
        summaries
    }

    fn group_summaries(&self) -> Vec<HostGroupSummary> {
        self.vault.group_summaries()
    }

    fn default_ssh_key_dir(&self) -> Option<std::path::PathBuf> {
        self.vault.default_ssh_key_dir()
    }

    fn totp_preview_for_host(&self, host_id: HostId) -> Option<(String, u64)> {
        self.vault.totp_preview_for_host(host_id)
    }

    fn upsert_host(&mut self, draft: HostDraft) -> Result<HostId, String> {
        let host_id = self.vault.upsert_host(draft)?;
        self.strict_danger_guard_overrides.remove(&host_id);
        self.auto_expect_overrides.remove(&host_id);
        if let Some(bridge) = self.session_bridge.as_mut()
            && let Some((auto_tmux, forward_agent)) =
                self.vault.host_auto_tmux_and_forward_agent(host_id)
        {
            bridge.update_host_pane_settings(host_id, auto_tmux, forward_agent);
        }
        Ok(host_id)
    }

    fn delete_host(&mut self, host_id: HostId) -> Result<bool, String> {
        self.vault.delete_host(host_id)
    }

    fn create_group(
        &mut self,
        name: String,
        parent_id: Option<GroupId>,
    ) -> Result<GroupId, String> {
        self.vault.create_group(name, parent_id)
    }

    fn delete_group(&mut self, group_id: GroupId) -> Result<bool, String> {
        self.vault.delete_group(group_id)
    }

    fn tunnel_specs(&self) -> Vec<TunnelSpec> {
        self.vault.tunnel_specs()
    }

    fn upsert_tunnel(&mut self, draft: TunnelDraft) -> Result<TunnelId, String> {
        self.vault.upsert_tunnel(draft)
    }

    fn delete_tunnel(&mut self, tunnel_id: TunnelId) -> Result<bool, String> {
        self.vault.delete_tunnel(tunnel_id)
    }

    fn snippet_summaries(&self) -> Vec<SnippetSummary> {
        self.vault.snippet_summaries()
    }

    fn upsert_snippet(&mut self, draft: SnippetDraft) -> Result<SnippetId, String> {
        self.vault.upsert_snippet(draft)
    }

    fn delete_snippet(&mut self, snippet_id: SnippetId) -> Result<bool, String> {
        self.vault.delete_snippet(snippet_id)
    }

    fn workspace_presets(&self) -> Vec<app_kernel::WorkspacePresetRecord> {
        self.vault.workspace_presets()
    }

    fn save_workspace_preset(
        &mut self,
        preset: app_kernel::WorkspacePresetRecord,
    ) -> Result<app_kernel::WorkspacePresetId, String> {
        self.vault.save_workspace_preset(preset)
    }

    fn delete_workspace_preset(
        &mut self,
        preset_id: app_kernel::WorkspacePresetId,
    ) -> Result<bool, String> {
        self.vault.delete_workspace_preset(preset_id)
    }

    fn saved_adjacent_sessions(&self) -> Vec<app_kernel::SavedAdjacentSession> {
        self.vault.saved_adjacent_sessions()
    }

    fn save_adjacent_session(
        &mut self,
        session: app_kernel::SavedAdjacentSession,
    ) -> Result<(), String> {
        self.vault.save_adjacent_session(session)
    }

    fn delete_adjacent_session(&mut self, id: &str) -> Result<bool, String> {
        self.vault.delete_adjacent_session(id)
    }

    fn sync_target_settings(&self) -> Option<app_kernel::VaultSyncTargetSettings> {
        self.vault.sync_target_settings()
    }

    fn set_sync_target_settings(
        &mut self,
        target: Option<app_kernel::VaultSyncTargetSettings>,
    ) -> Result<(), String> {
        self.vault.set_sync_target_settings(target)
    }

    fn mark_vault_dirty(&mut self) {
        self.vault.mark_vault_dirty();
    }

    fn mark_vard_ssh_config_dirty(&mut self) {
        self.vault.mark_vard_ssh_config_dirty();
    }
}

impl HostExplorerHost for DesktopHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for DesktopHost {
    fn drain_sftp_events(&mut self) -> Vec<SftpEvent> {
        let events = self.sftp.drain_events();
        for event in &events {
            match event {
                SftpEvent::TransferUpdated(item)
                    if item.status == app_kernel::SftpTransferStatus::Completed
                        && matches!(
                            item.direction,
                            app_kernel::SftpTransferDirection::Upload
                                | app_kernel::SftpTransferDirection::HostToHost
                        ) =>
                {
                    let audit_host =
                        if item.direction == app_kernel::SftpTransferDirection::HostToHost {
                            item.peer_host_id.unwrap_or(item.host_id)
                        } else {
                            item.host_id
                        };
                    self.audit_event(audit_host, AuditKind::SftpUpload)
                }
                SftpEvent::EditUploadCompleted { host_id, .. } => {
                    self.audit_event(*host_id, AuditKind::SftpOverwrite)
                }
                SftpEvent::SyncExecuted { host_id, report } if !report.dry_run => {
                    if report.overwritten > 0 {
                        self.audit_event(*host_id, AuditKind::SftpOverwrite);
                    }
                    if report.deleted > 0 {
                        self.audit_event(*host_id, AuditKind::SftpDelete);
                    }
                }
                _ => (),
            }
        }
        events
    }

    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_sftp_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl MetricsHost for DesktopHost {
    fn drain_metrics_samples(&mut self) -> Vec<MetricsSample> {
        self.metrics.drain_samples()
    }

    fn focused_metrics_target(&self) -> Option<MetricsTarget> {
        let pane_id = self.layout.focused_pane_id?;
        let summary = &self.panes.get(&pane_id)?.summary;
        Some(MetricsTarget {
            pane_id,
            host_id: summary.host_id,
            host_label: summary.host_label.clone(),
        })
    }

    fn queue_metrics_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_metrics_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TunnelHost for DesktopHost {
    fn drain_tunnel_events(&mut self) -> Vec<TunnelEvent> {
        let events = self.tunnel.drain_events();
        for event in &events {
            if let TunnelEvent::StatusChanged {
                host_id,
                tunnel_id,
                status,
                ..
            } = event
            {
                match status {
                    app_kernel::TunnelStatus::Active => {
                        self.active_audit_tunnels.insert(*tunnel_id, *host_id);
                        self.audit_event(*host_id, AuditKind::TunnelStarted);
                    }
                    app_kernel::TunnelStatus::Stopped => {
                        self.active_audit_tunnels.remove(tunnel_id);
                        self.audit_event(*host_id, AuditKind::TunnelStopped);
                    }
                    app_kernel::TunnelStatus::Error(_)
                        if self.active_audit_tunnels.remove(tunnel_id).is_some() =>
                    {
                        self.audit_event(*host_id, AuditKind::TunnelStopped)
                    }
                    _ => (),
                }
            }
        }
        events
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        let pane_id = self.layout.focused_pane_id?;
        let summary = &self.panes.get(&pane_id)?.summary;
        Some((summary.host_id, summary.host_label.clone()))
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SnippetsHost for DesktopHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        self.panes.values().map(|p| p.summary.clone()).collect()
    }

    fn snippet_focused_pane(&self) -> Option<PaneId> {
        self.layout.focused_pane_id
    }

    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl DesktopHost {
    fn spawn_adjacent_open<F>(&mut self, spec: AdjacentOpenSpec, open_fn: F) -> Result<(), String>
    where
        F: FnOnce() -> Result<AdjacentBackend, String> + Send + 'static,
    {
        let appearance = self.vault.terminal_appearance();
        let (tx, rx) = std_mpsc::sync_channel(1);
        let waker_slot = Arc::clone(&self.waker_slot);
        let spawned = std::thread::Builder::new()
            .name(spec.thread_name.to_owned())
            .spawn(move || {
                let result = open_fn();
                let _ = tx.send(result);
                if let Some(waker) = waker_slot.lock().as_ref() {
                    waker();
                }
            });
        if spawned.is_err() {
            return Err(format!("{}，请稍后重试。", spec.thread_error_prefix));
        }
        self.pending_adjacent_opens.push(PendingAdjacentOpen {
            kind: spec.kind,
            host_id: spec.host_id,
            label: spec.label.to_owned(),
            title: spec.title,
            environment: spec.environment,
            appearance,
            rx,
        });
        Ok(())
    }

    /// Queues an interactive container Pane. Blocking PTY/process setup runs off the UI thread,
    /// and the Tab is only created after the backend opens cleanly (preventing phantom Tabs or
    /// leaked handles on cancel/error).
    pub fn open_container_exec_tab(&mut self, config: ContainerExecConfig) -> Result<(), String> {
        let spec = AdjacentOpenSpec {
            kind: AdjacentTransportKind::Container,
            host_id: app_kernel::CONTAINER_EXEC_HOST_ID,
            label: "容器终端",
            title: config.target.clone(),
            environment: config.environment,
            thread_name: "vard-container-open",
            thread_error_prefix: "无法启动容器终端线程",
        };
        self.spawn_adjacent_open(spec, move || {
            ContainerExecPty::spawn(config)
                .map(|(pty, rx, tx)| AdjacentBackend::Container(pty, rx, tx))
                .map_err(|err| adjacent_spawn_error_message(&err))
        })
    }

    /// Queues a local serial console. Blocking port open/config runs off the UI thread, and the
    /// Tab is only created after the port opens cleanly.
    pub fn open_serial_tab(&mut self, config: SerialConfig) -> Result<(), String> {
        let spec = AdjacentOpenSpec {
            kind: AdjacentTransportKind::Serial,
            host_id: app_kernel::SERIAL_CONSOLE_HOST_ID,
            label: "串口终端",
            title: config.port_name.display().to_string(),
            environment: config.environment,
            thread_name: "vard-serial-open",
            thread_error_prefix: "无法启动串口连接线程",
        };
        self.spawn_adjacent_open(spec, move || {
            SerialConsole::spawn(config)
                .map(|(serial, rx, tx)| AdjacentBackend::Serial(serial, rx, tx))
                .map_err(|err| adjacent_spawn_error_message(&err))
        })
    }
}

fn adjacent_spawn_error_message(err: &ssh_core::SshError) -> String {
    match err {
        ssh_core::SshError::LocalPty(msg) if ssh_core::error::is_clean_chinese_message(msg) => {
            msg.trim().to_owned()
        }
        ssh_core::SshError::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::NotFound => {
                "未找到对应的命令或串口设备，请确认已安装或已连接。".to_owned()
            }
            std::io::ErrorKind::PermissionDenied => {
                "权限不足，无法访问目标设备或容器服务。".to_owned()
            }
            std::io::ErrorKind::TimedOut => "打开终端连接超时，请检查目标状态后重试。".to_owned(),
            std::io::ErrorKind::InvalidInput => "终端配置参数无效，请核对后重试。".to_owned(),
            _ => "打开本地容器或串口终端失败，请检查设备与服务状态。".to_owned(),
        },
        _ => "打开本地容器或串口终端失败，请检查目标配置与服务状态。".to_owned(),
    }
}

impl DesktopHost {
    /// Non-blocking `Ingest` drain of background container/serial open completions.
    pub fn drain_adjacent_open_results(&mut self) -> Vec<AdjacentOpenResult> {
        let mut results = Vec::new();
        let pending = std::mem::take(&mut self.pending_adjacent_opens);
        if !self.vault.status().lock_state.is_unlocked() {
            // Drop any pending/completed container or serial handles immediately on Vault lock
            // without creating live Tabs, PaneRuntimes, or .cast recordings.
            drop(pending);
            return results;
        }
        for item in pending {
            match item.rx.try_recv() {
                Ok(Ok(backend)) => {
                    let kind = item.kind;
                    let host_id = item.host_id;
                    let environment = item.environment;
                    let out = self.layout.create_tab(Some(item.label.clone()));
                    let runtime = self.finish_adjacent_pane(out.tab_id, out.pane_id, item, backend);
                    self.panes.insert(out.pane_id, runtime);
                    if environment == Environment::Prod && self.vault.prod_auto_record_sessions() {
                        let _ = self.start_pane_recording(out.pane_id);
                    }
                    results.push(AdjacentOpenResult {
                        kind,
                        outcome: Ok(OpenHostPaneOutcome {
                            host_id,
                            tab_id: out.tab_id,
                            pane_id: out.pane_id,
                            split_id: None,
                            parent_pane_id: None,
                            split_axis: None,
                            created_tab: true,
                            visibility: out.visibility,
                        }),
                    });
                }
                Ok(Err(err)) => {
                    results.push(AdjacentOpenResult {
                        kind: item.kind,
                        outcome: Err(err),
                    });
                }
                Err(std_mpsc::TryRecvError::Empty) => {
                    self.pending_adjacent_opens.push(item);
                }
                Err(std_mpsc::TryRecvError::Disconnected) => {
                    results.push(AdjacentOpenResult {
                        kind: item.kind,
                        outcome: Err("终端连接线程意外退出。".to_owned()),
                    });
                }
            }
        }
        results
    }
}

impl TickHost for DesktopHost {
    fn drain_fleet_results(&mut self) -> Vec<FleetHostResult> {
        DesktopHost::drain_fleet_results(self)
    }
    fn fleet_targets(
        &self,
        selector: &FleetHostSelector,
    ) -> Result<Vec<ssh_core::FleetTarget>, String> {
        self.host_summaries()
            .into_iter()
            .filter(|summary| selector.matches(summary))
            .map(|summary| self.make_fleet_target(summary))
            .collect()
    }
    fn fleet_targets_for_ids(
        &self,
        host_ids: &[HostId],
    ) -> Result<Vec<ssh_core::FleetTarget>, String> {
        self.host_summaries()
            .into_iter()
            .filter(|summary| host_ids.contains(&summary.host_id))
            .map(|summary| self.make_fleet_target(summary))
            .collect()
    }
    fn start_fleet_batch(&mut self, request: FleetBatchRequest) -> Result<(), String> {
        DesktopHost::start_fleet_batch(self, request)
    }
    fn cancel_fleet_host(&mut self, host_id: HostId) -> bool {
        let mut cancelled = false;
        for batch in &self.fleet_batches {
            if batch.cancel_host(host_id) {
                cancelled = true;
            }
        }
        cancelled
    }
    fn cancel_fleet_runs(&mut self) -> bool {
        let any = !self.fleet_batches.is_empty();
        self.cancel_fleet_batches();
        any
    }
    fn close_all_sftp_edit_sessions(&mut self) {
        self.sftp.cancel_all_on_vault_lock_nonblocking();
        self.tunnel.cancel_all_on_vault_lock_nonblocking();
        self.fleet_batches.clear();
        self.pending_adjacent_opens.clear();
    }
    fn start_client_import_parse(
        &mut self,
        source: vault_core::ClientImportSource,
        root_dir: PathBuf,
    ) -> Result<(), String> {
        self.client_import.submit_parse(source, root_dir)
    }

    fn drain_client_import_outcomes(
        &mut self,
    ) -> Vec<crate::client_import::ClientImportParseOutcome> {
        self.client_import.drain_outcomes()
    }

    fn apply_client_import(
        &mut self,
        report: &vault_core::ClientImportReport,
        policy: vault_core::ClientImportConflictPolicy,
        now_secs: f64,
    ) -> Result<vault_core::ClientImportApplySummary, String> {
        self.vault.apply_client_import(report, policy, now_secs)
    }

    fn audit_event(&mut self, id: HostId, kind: AuditKind) {
        let (alias, env) = self.audit_identity(id);
        self.audit.record(&alias, env, kind);
    }

    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool {
        let Some(pane) = self.panes.get(&pane_id) else {
            return false;
        };
        if let Some(worker) = pane.worker.as_ref() {
            return worker.bridge.tx_vt_ctrl.try_send(ctrl).is_ok();
        }
        if matches!(pane.backend, Some(TransportBackend::Pooled)) {
            return self
                .session_bridge
                .as_mut()
                .is_some_and(|bridge| bridge.send_vt_control(pane_id, ctrl));
        }
        false
    }

    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        let Some(pane) = self.panes.get(&pane_id) else {
            return PtySendResult::Disconnected;
        };
        if let Some(worker) = pane.worker.as_ref() {
            match &outbound {
                PtyOutbound::Bytes(bytes) => tap_record_input(&pane.record_tap, bytes),
                PtyOutbound::Resize { cols, rows, .. } => {
                    tap_record_resize(&pane.record_tap, *cols, *rows)
                }
                PtyOutbound::Signal(_) => {}
            }
            // Red Line #4: UI thread MUST use non-blocking `try_send`, never `blocking_send`.
            return match worker.bridge.tx_pty_input.try_send(outbound) {
                Ok(()) => PtySendResult::Sent,
                Err(TrySendError::Full(_)) => PtySendResult::Full,
                Err(TrySendError::Closed(_)) => PtySendResult::Disconnected,
            };
        }
        if matches!(pane.backend, Some(TransportBackend::Pooled)) {
            return self
                .session_bridge
                .as_ref()
                .map_or(PtySendResult::Disconnected, |bridge| {
                    bridge.try_send_pty(pane_id, outbound)
                });
        }
        PtySendResult::Disconnected
    }

    fn request_copy_selection(&mut self, pane_id: PaneId, start: GridPos, end: GridPos) -> bool {
        self.request_extract_selection(pane_id, start, end, SelectionExtractPurpose::Clipboard)
    }

    fn request_extract_selection(
        &mut self,
        pane_id: PaneId,
        start: GridPos,
        end: GridPos,
        purpose: SelectionExtractPurpose,
    ) -> bool {
        if !self.panes.contains_key(&pane_id) {
            return false;
        }
        let (tx, rx) = crossbeam_channel::bounded(1);
        if self.send_vt_control(
            pane_id,
            VtControl::CopySelection {
                start,
                end,
                reply: tx,
            },
        ) {
            self.pending_copy_replies.push_back((pane_id, purpose, rx));
            true
        } else {
            false
        }
    }

    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        let mut completed = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.pending_copy_replies.len());
        while let Some((pane_id, purpose, rx)) = self.pending_copy_replies.pop_front() {
            if purpose == SelectionExtractPurpose::Clipboard {
                match rx.try_recv() {
                    Ok(text) => completed.push((pane_id, text)),
                    Err(TryRecvError::Empty) => remaining.push_back((pane_id, purpose, rx)),
                    Err(TryRecvError::Disconnected) => {}
                }
            } else {
                remaining.push_back((pane_id, purpose, rx));
            }
        }
        self.pending_copy_replies = remaining;
        completed
    }

    fn drain_completed_extracts(&mut self) -> Vec<(PaneId, SelectionExtractPurpose, String)> {
        let mut completed = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.pending_copy_replies.len());
        while let Some((pane_id, purpose, rx)) = self.pending_copy_replies.pop_front() {
            match rx.try_recv() {
                Ok(text) => completed.push((pane_id, purpose, text)),
                Err(TryRecvError::Empty) => remaining.push_back((pane_id, purpose, rx)),
                Err(TryRecvError::Disconnected) => {}
            }
        }
        self.pending_copy_replies = remaining;
        completed
    }

    fn request_copy_last_command_output(&mut self, pane_id: PaneId) -> bool {
        if !self.panes.contains_key(&pane_id)
            || self
                .pending_last_command_output_replies
                .iter()
                .any(|(id, _)| *id == pane_id)
        {
            return false;
        }
        let (tx, rx) = crossbeam_channel::bounded(1);
        if self.send_vt_control(pane_id, VtControl::CopyLastCommandOutput { reply: tx }) {
            self.pending_last_command_output_replies
                .push_back((pane_id, rx));
            true
        } else {
            false
        }
    }

    fn drain_completed_last_command_outputs(&mut self) -> Vec<(PaneId, Option<String>)> {
        let mut completed = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.pending_last_command_output_replies.len());
        while let Some((pane_id, rx)) = self.pending_last_command_output_replies.pop_front() {
            match rx.try_recv() {
                Ok(output) => completed.push((pane_id, output)),
                Err(TryRecvError::Empty) => remaining.push_back((pane_id, rx)),
                Err(TryRecvError::Disconnected) => {}
            }
        }
        self.pending_last_command_output_replies = remaining;
        completed
    }

    fn request_ai_last_command_output(&mut self, pane_id: PaneId) -> bool {
        if !self.panes.contains_key(&pane_id)
            || self
                .pending_ai_command_output_replies
                .iter()
                .any(|(id, _)| *id == pane_id)
        {
            return false;
        }
        let (tx, rx) = crossbeam_channel::bounded(1);
        if self.send_vt_control(pane_id, VtControl::CopyLastCommandOutput { reply: tx }) {
            self.pending_ai_command_output_replies
                .push_back((pane_id, rx));
            true
        } else {
            false
        }
    }

    fn drain_ai_last_command_outputs(&mut self) -> Vec<(PaneId, Option<String>)> {
        let mut completed = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.pending_ai_command_output_replies.len());
        while let Some((pane_id, rx)) = self.pending_ai_command_output_replies.pop_front() {
            match rx.try_recv() {
                Ok(output) => completed.push((pane_id, output)),
                Err(TryRecvError::Empty) => remaining.push_back((pane_id, rx)),
                Err(TryRecvError::Disconnected) => {}
            }
        }
        self.pending_ai_command_output_replies = remaining;
        completed
    }

    fn submit_ai_chat(
        &mut self,
        spec: crate::ai_runtime::AiChatRequestSpec,
    ) -> Result<u64, String> {
        let projection = self.vault.ai_provider_projection();
        let validated = app_kernel::validate_ai_provider_settings(&projection.settings)?;
        let request = crate::ai_runtime::AiChatRequest {
            base_url: validated.base_url,
            model: validated.model,
            api_key: self.vault.ai_api_key(),
            timeout: std::time::Duration::from_secs(validated.timeout_secs),
            messages: spec.messages,
            kind: spec.kind,
            redaction: spec.redaction,
        };
        self.ai.submit(request)
    }

    fn cancel_ai_chat(&mut self, request_id: u64) -> bool {
        self.ai.cancel(request_id)
    }

    fn cancel_all_ai_chat(&mut self) {
        self.ai.cancel_all();
    }

    fn drain_ai_events(&mut self) -> Vec<crate::ai_runtime::AiChatEvent> {
        self.ai.drain_events()
    }

    fn send_desktop_notification(&mut self, _pane_id: PaneId, title: String, body: String) {
        if let Some(sink) = &self.desktop_notifier {
            sink.notify(&title, &body);
        }
    }

    fn pop_command(&mut self) -> Option<AppCommand> {
        self.commands.pop_front()
    }

    fn take_layout_dirty(&mut self) -> bool {
        std::mem::take(&mut self.layout_dirty)
    }

    fn take_vault_dirty(&mut self) -> bool {
        self.vault.take_vault_dirty()
    }

    fn take_vard_ssh_config_dirty(&mut self) -> bool {
        self.vault.take_vard_ssh_config_dirty()
    }

    fn schedule_async_persist(&mut self) {
        self.schedule_async_persist_target(PersistTarget::Layout);
    }

    fn drain_auth_challenges(&mut self) -> Vec<AuthChallenge> {
        self.session_bridge
            .as_mut()
            .map_or_else(Vec::new, DesktopSessionBridge::drain_auth_challenges)
    }

    fn drain_ssh_events(&mut self) -> Vec<SshEvent> {
        self.session_bridge
            .as_mut()
            .map_or_else(Vec::new, DesktopSessionBridge::drain_ssh_events)
    }

    fn drain_network_recovery_events(&mut self) -> Vec<NetworkRecoveryEvent> {
        DesktopHost::drain_network_recovery_events(self)
    }

    fn ingest_tmux_control(&mut self) -> bool {
        DesktopHost::ingest_tmux_control(self)
    }

    fn drain_tmux_backpressure_drops(&mut self) -> Vec<(PaneId, u64)> {
        DesktopHost::drain_tmux_backpressure_drops(self)
    }

    fn set_pane_connected(&mut self, pane_id: PaneId, connected: bool) {
        if let Some(pane) = self.panes.get_mut(&pane_id) {
            pane.summary.connected = connected;
            if connected && pane.summary.title == "connecting..." {
                pane.summary.title = "ssh".to_owned();
            }
        }
        self.refresh_focused_metrics_poller();
    }

    fn set_host_connected(&mut self, host_id: HostId, fallback_pane: PaneId, connected: bool) {
        let mut matched_any = false;
        for pane in self.panes.values_mut() {
            if pane.summary.host_id == host_id {
                pane.summary.connected = connected;
                if connected && pane.summary.title == "connecting..." {
                    pane.summary.title = "ssh".to_owned();
                }
                matched_any = true;
            }
        }
        if !matched_any {
            self.set_pane_connected(fallback_pane, connected);
        } else {
            self.refresh_focused_metrics_poller();
        }
    }

    fn open_host_pane(
        &mut self,
        host_id: HostId,
        target: OpenHostTarget,
    ) -> Result<OpenHostPaneOutcome, String> {
        let launch = self.resolve_host_launch(host_id)?;
        self.open_pooled_pane_with_launch(launch, target)
    }

    fn launch_workspace_preset_tab(
        &mut self,
        preset: &app_kernel::WorkspacePresetRecord,
    ) -> Result<LaunchWorkspacePresetOutcome, String> {
        let out = self.layout.create_tab_from_preset(
            preset.name.clone(),
            &preset.root,
            preset.focused_leaf_index,
        );
        let appearance = self.vault.terminal_appearance();
        let mut panes = Vec::with_capacity(out.leaves.len());
        for (pane_id, leaf) in out.leaves {
            if let Some(host_id) = leaf.host_id {
                match self.resolve_host_launch(host_id) {
                    Ok(mut launch) => {
                        if let Some(tmux) = leaf.tmux_session.clone() {
                            launch.connect.auto_tmux_session = Some(tmux);
                        }
                        if let Some(dir) = leaf.initial_dir.clone() {
                            launch.connect.initial_dir = Some(dir);
                        }
                        self.attach_pooled_pane(pane_id, out.tab_id, launch);
                        if let Some(dir) = leaf.initial_dir
                            && let Some(pane) = self.panes.get_mut(&pane_id)
                        {
                            pane.summary.cwd = Some(dir);
                        }
                        panes.push((pane_id, host_id));
                    }
                    Err(_) => {
                        let mut runtime = Self::spawn_loopback_pane(
                            &self.waker_slot,
                            out.tab_id,
                            pane_id,
                            &self.default_host_label,
                            self.default_environment,
                            true,
                            &appearance,
                        );
                        runtime.summary.host_id = host_id;
                        runtime.summary.connected = false;
                        runtime.summary.cwd = leaf.initial_dir;
                        self.panes.insert(pane_id, runtime);
                        panes.push((pane_id, host_id));
                    }
                }
            } else {
                let mut runtime = match Self::spawn_local_shell_pane(
                    &self.waker_slot,
                    out.tab_id,
                    pane_id,
                    true,
                    &appearance,
                    leaf.initial_dir.as_deref(),
                ) {
                    Ok(rt) => rt,
                    Err(_) => Self::spawn_loopback_pane(
                        &self.waker_slot,
                        out.tab_id,
                        pane_id,
                        "本地终端",
                        Environment::Dev,
                        true,
                        &appearance,
                    ),
                };
                if let Some(dir) = leaf.initial_dir {
                    runtime.summary.cwd = Some(dir);
                }
                self.panes.insert(pane_id, runtime);
                panes.push((pane_id, LOCAL_SHELL_HOST_ID));
            }
        }
        self.refresh_focused_metrics_poller();
        Ok(LaunchWorkspacePresetOutcome {
            tab_id: out.tab_id,
            focused_pane_id: out.focused_pane_id,
            panes,
            visibility: out.visibility,
        })
    }

    fn open_local_shell_tab(&mut self) -> Result<OpenHostPaneOutcome, String> {
        let out = self.layout.create_tab(Some("本地终端".to_owned()));
        let appearance = self.vault.terminal_appearance();
        match Self::spawn_local_shell_pane(
            &self.waker_slot,
            out.tab_id,
            out.pane_id,
            true,
            &appearance,
            None,
        ) {
            Ok(runtime) => {
                self.panes.insert(out.pane_id, runtime);
                self.refresh_focused_metrics_poller();
                Ok(OpenHostPaneOutcome {
                    host_id: LOCAL_SHELL_HOST_ID,
                    tab_id: out.tab_id,
                    pane_id: out.pane_id,
                    split_id: None,
                    parent_pane_id: None,
                    split_axis: None,
                    created_tab: true,
                    visibility: out.visibility,
                })
            }
            Err(err) => {
                let _ = self.layout.close_tab(out.tab_id);
                Err(err)
            }
        }
    }

    fn open_container_exec_tab(&mut self, config: ContainerExecConfig) -> Result<(), String> {
        DesktopHost::open_container_exec_tab(self, config)
    }

    fn open_serial_tab(&mut self, config: SerialConfig) -> Result<(), String> {
        DesktopHost::open_serial_tab(self, config)
    }

    fn drain_adjacent_open_results(&mut self) -> Vec<AdjacentOpenResult> {
        DesktopHost::drain_adjacent_open_results(self)
    }

    fn toggle_pane_recording(&mut self, pane_id: PaneId) -> bool {
        let is_recording = self
            .panes
            .get(&pane_id)
            .is_some_and(|p| p.recorder.is_some());
        if is_recording {
            self.stop_pane_recording(pane_id).is_some()
        } else {
            self.start_pane_recording(pane_id).is_some()
        }
    }

    fn pane_recording_elapsed_secs(&self, pane_id: PaneId) -> Option<u64> {
        self.panes
            .get(&pane_id)
            .and_then(|p| p.recorder.as_ref())
            .map(SessionRecorderHandle::elapsed_secs)
    }

    fn pane_recording_path(&self, pane_id: PaneId) -> Option<String> {
        self.panes
            .get(&pane_id)
            .and_then(|p| p.recorder.as_ref())
            .map(|r| r.path().to_string_lossy().into_owned())
    }

    fn schedule_async_persist_target(&mut self, target: PersistTarget) {
        self.persist_scheduled_count.fetch_add(1, Ordering::Relaxed);
        match target {
            PersistTarget::Layout => {
                if self.layout.tabs.is_empty() {
                    return;
                }
                let Some(path) = self.layout_path.clone() else {
                    return;
                };
                match self.layout.to_json_bytes() {
                    Ok(bytes) => {
                        self.vault
                            .schedule_layout_persist(path, bytes, &mut self.events);
                    }
                    Err(_) => {
                        self.events.push(AppEvent::PersistFailed {
                            target: PersistTarget::Layout,
                            reason: "工作区布局序列化失败".to_owned(),
                        });
                    }
                }
            }
            PersistTarget::Vault | PersistTarget::VardSshConfig => {
                self.vault.schedule_async_persist(target, &mut self.events);
            }
        }
    }

    fn start_vault_sync(&mut self, request: crate::vault_sync::Request) -> Result<(), String> {
        self.vault.start_sync(request)
    }
    fn poll_vault_sync(&mut self) -> Option<crate::vault_sync::Reply> {
        self.vault.poll_sync()
    }
    fn last_vault_sync(&self) -> Option<u64> {
        self.vault.sync_last()
    }

    fn ingest_vault(&mut self, now_secs: f64) -> bool {
        let mut changed = self.vault.ingest(now_secs, &mut self.events);
        while let Ok((host_id, result)) = self.rx_key_deploy_done.try_recv() {
            self.ssh_key_deploy_in_flight = false;
            changed = true;
            let host_label = self
                .vault
                .resolve_host_label(host_id)
                .unwrap_or_else(|| format!("主机 #{}", host_id.0));
            match result {
                Ok(ssh_core::DeployKeyOutcome::Added) => {
                    self.last_ssh_key_deploy_error = None;
                    self.last_ssh_key_deploy_notice =
                        Some(format!("已将公钥安全部署至「{host_label}」。"));
                    self.events.push(AppEvent::SshKeyDeployed {
                        host_id,
                        already_present: false,
                    });
                }
                Ok(ssh_core::DeployKeyOutcome::AlreadyPresent) => {
                    self.last_ssh_key_deploy_error = None;
                    self.last_ssh_key_deploy_notice =
                        Some(format!("公钥已存在于「{host_label}」，无需重复写入。"));
                    self.events.push(AppEvent::SshKeyDeployed {
                        host_id,
                        already_present: true,
                    });
                }
                Err(reason) => {
                    self.last_ssh_key_deploy_notice = None;
                    self.last_ssh_key_deploy_error = Some(reason.clone());
                    self.events.push(AppEvent::SshKeyManagerFailed { reason });
                }
            }
        }
        changed
    }

    fn record_vault_activity(&mut self, now_secs: f64) {
        self.vault.record_activity(now_secs);
    }

    fn handle_vault_command(&mut self, cmd: AppCommand, now_secs: f64) -> bool {
        self.vault.handle_command(cmd, now_secs, &mut self.events)
    }

    fn vault_envelope_switch_in_flight(&self) -> bool {
        self.vault.is_envelope_switch_in_flight()
    }

    fn vault_unlock_in_flight(&self) -> bool {
        self.vault.is_unlock_in_flight()
    }

    fn vault_backup_in_flight(&self) -> bool {
        self.vault.is_backup_in_flight()
    }

    fn vault_last_backup_error(&self) -> Option<String> {
        self.vault.last_backup_error()
    }

    fn certificate_preview(
        &mut self,
        identity: &str,
        explicit: &str,
        now: f64,
    ) -> Option<app_kernel::SshCertSummary> {
        self.vault.certificate_preview(identity, explicit, now)
    }

    fn ssh_keys(&self) -> Vec<SshKeySummary> {
        self.vault.ssh_keys()
    }

    fn known_hosts(&self) -> Vec<KnownHostEntrySummary> {
        self.vault.known_hosts()
    }

    fn ssh_keygen_in_flight(&self) -> bool {
        self.vault.ssh_keygen_in_flight()
    }

    fn ssh_key_deploy_in_flight(&self) -> bool {
        self.ssh_key_deploy_in_flight
    }

    fn ssh_known_hosts_in_flight(&self) -> bool {
        self.vault.ssh_known_hosts_in_flight()
    }

    fn last_ssh_key_notice(&self) -> Option<String> {
        self.last_ssh_key_deploy_notice
            .clone()
            .or_else(|| self.vault.last_ssh_key_notice())
    }

    fn last_ssh_key_error(&self) -> Option<String> {
        self.last_ssh_key_deploy_error
            .clone()
            .or_else(|| self.vault.last_ssh_key_error())
    }

    fn last_known_hosts_notice(&self) -> Option<String> {
        self.vault.last_known_hosts_notice()
    }

    fn last_known_hosts_error(&self) -> Option<String> {
        self.vault.last_known_hosts_error()
    }

    fn handle_deploy_public_key(&mut self, host_id: HostId, public_key_openssh: String) -> bool {
        if self.ssh_key_deploy_in_flight {
            return false;
        }
        let canonical = match ssh_core::validate_openssh_public_key(&public_key_openssh) {
            Ok(key) => key,
            Err(err) => {
                let reason = err.user_message();
                self.last_ssh_key_deploy_notice = None;
                self.last_ssh_key_deploy_error = Some(reason.clone());
                self.events.push(AppEvent::SshKeyManagerFailed { reason });
                return true;
            }
        };
        let launch = match self.resolve_host_launch(host_id) {
            Ok(launch) => launch,
            Err(reason) => {
                self.last_ssh_key_deploy_notice = None;
                self.last_ssh_key_deploy_error = Some(reason.clone());
                self.events.push(AppEvent::SshKeyManagerFailed { reason });
                return true;
            }
        };
        Self::record_jump_hop_labels(&mut self.extra_host_labels, &launch);
        let bridge = self
            .session_bridge
            .get_or_insert_with(|| DesktopSessionBridge::new(Arc::clone(&self.waker_slot)));
        let rt_handle = bridge.runtime_handle();
        let pool = bridge.pool().clone();
        let tx_done = self.tx_key_deploy_done.clone();
        let waker_slot = Arc::clone(&self.waker_slot);

        self.ssh_key_deploy_in_flight = true;
        self.last_ssh_key_deploy_notice = None;
        self.last_ssh_key_deploy_error = None;

        rt_handle.spawn(async move {
            let outcome = match pool.acquire_session(&launch.connect).await {
                Ok(transport) => ssh_core::deploy_public_key_over_transport(&transport, &canonical)
                    .await
                    .map_err(|err| err.user_message()),
                Err(err) => Err(format!("连接目标主机失败：{}", err.user_message())),
            };
            let _ = tx_done.try_send((host_id, outcome));
            if let Some(waker) = waker_slot.lock().as_ref() {
                waker();
            }
        });
        true
    }

    fn handle_sftp_command(&mut self, cmd: AppCommand) -> bool {
        // Lazily attach the shared SessionPool and register SshConnectConfig for any Vault Host
        // referenced by an SFTP command (including dual-pane peer hosts that do not yet have an
        // open terminal Pane).
        let target_hosts: Vec<HostId> = match &cmd {
            AppCommand::SftpNavigate { host_id, .. }
            | AppCommand::SftpRefresh { host_id, .. }
            | AppCommand::SftpCreateDir { host_id, .. }
            | AppCommand::SftpRename { host_id, .. }
            | AppCommand::SftpDelete { host_id, .. }
            | AppCommand::SftpChmod { host_id, .. }
            | AppCommand::SftpUploadFiles { host_id, .. }
            | AppCommand::SftpDownloadFile { host_id, .. }
            | AppCommand::SftpDownloadDir { host_id, .. }
            | AppCommand::SftpOpenRemoteEdit { host_id, .. }
            | AppCommand::SftpComputeSyncPlan { host_id, .. }
            | AppCommand::SftpExecuteSyncPlan { host_id, .. }
            | AppCommand::SftpConfirmSyncDelete { host_id, .. }
            | AppCommand::SftpRevokeSyncDelete { host_id }
            | AppCommand::SftpQuickPreview { host_id, .. }
            | AppCommand::SftpSyncDiff { host_id, .. }
            | AppCommand::SftpDownloadDirArchive { host_id, .. }
            | AppCommand::SftpCancelArchiveDownload { host_id, .. }
            | AppCommand::SftpProbeTerminalCwd { host_id, .. } => vec![*host_id],
            AppCommand::SftpTransferHostToHost {
                source_host_id,
                dest_host_id,
                ..
            } => vec![*source_host_id, *dest_host_id],
            _ => Vec::new(),
        };
        for host_id in target_hosts {
            if self.sftp.has_host_config(host_id) {
                continue;
            }
            match self.resolve_host_launch(host_id) {
                Ok(launch) => {
                    Self::record_jump_hop_labels(&mut self.extra_host_labels, &launch);
                    let _ = self.ensure_network_recovery_monitor();
                    let bridge = self.session_bridge.get_or_insert_with(|| {
                        DesktopSessionBridge::new(Arc::clone(&self.waker_slot))
                    });
                    self.sftp
                        .attach_pool(bridge.runtime_handle(), bridge.pool().clone());
                    self.sftp.register_host_config(launch.connect.clone());
                    self.sftp
                        .register_host_environment(host_id, launch.environment);
                    self.tunnel
                        .attach_pool(bridge.runtime_handle(), bridge.pool().clone());
                    self.tunnel.register_host_config(launch.connect);
                }
                Err(reason) => {
                    self.sftp.emit_error(host_id, reason);
                    return false;
                }
            }
        }
        if let AppCommand::SftpDelete { host_id, .. } = &cmd {
            let (alias, env) = self.audit_identity(*host_id);
            let audit = self.audit.clone();
            return self.sftp.handle_command_with_delete(cmd, move || {
                audit.record(&alias, env, AuditKind::SftpDelete)
            });
        }
        self.sftp.handle_command(cmd)
    }

    fn handle_tunnel_command(&mut self, cmd: AppCommand) -> bool {
        match cmd {
            AppCommand::TunnelStart { tunnel_id } => {
                if !self.vault.status().lock_state.is_unlocked() {
                    return false;
                }
                let Some(spec) = self.vault.tunnel_spec(tunnel_id) else {
                    return false;
                };
                let fallback_cfg = match self.resolve_host_launch(spec.host_id) {
                    Ok(launch) => {
                        Self::record_jump_hop_labels(&mut self.extra_host_labels, &launch);
                        let _ = self.ensure_network_recovery_monitor();
                        let bridge = self.session_bridge.get_or_insert_with(|| {
                            DesktopSessionBridge::new(Arc::clone(&self.waker_slot))
                        });
                        self.sftp
                            .attach_pool(bridge.runtime_handle(), bridge.pool().clone());
                        self.sftp.register_host_config(launch.connect.clone());
                        self.sftp
                            .register_host_environment(spec.host_id, launch.environment);
                        self.tunnel
                            .attach_pool(bridge.runtime_handle(), bridge.pool().clone());
                        self.tunnel.register_host_config(launch.connect.clone());
                        Some(launch.connect)
                    }
                    Err(_) => None,
                };
                self.tunnel.start_tunnel(spec, fallback_cfg)
            }
            AppCommand::TunnelStop { tunnel_id } => self.tunnel.stop_tunnel(tunnel_id),
            _ => false,
        }
    }

    fn sync_metrics_collection(&mut self, enabled: bool, target_pane: Option<PaneId>) {
        self.metrics.set_enabled(enabled);
        if !enabled {
            return;
        }
        let Some(pane_id) = target_pane else {
            self.metrics.stop_poller();
            return;
        };
        self.sync_metrics_for_pane(pane_id);
    }

    fn is_pane_strict_danger_guard(&self, pane_id: PaneId) -> bool {
        let Some(pane) = self.panes.get(&pane_id) else {
            return false;
        };
        let host_id = pane.summary.host_id;
        if let Some(&override_val) = self.strict_danger_guard_overrides.get(&host_id) {
            return override_val;
        }
        self.vault
            .host_strict_danger_guard(host_id)
            .unwrap_or(false)
    }

    fn set_host_strict_danger_guard(&mut self, host_id: HostId, enabled: bool) -> bool {
        DesktopHost::set_host_strict_danger_guard(self, host_id, enabled);
        true
    }

    fn on_host_reconnecting(&mut self, host_id: HostId) {
        handle_host_reconnecting(host_id, self.session_bridge.as_mut(), &mut self.metrics);
    }

    fn on_transport_reconnected(&mut self, host_id: HostId, transport_key: &TransportKey) {
        let focused_pane = self.layout.focused_pane_id.and_then(|pid| {
            self.panes
                .get(&pid)
                .map(|p| (pid, p.summary.host_id, p.summary.host_label.clone()))
        });
        let _report = handle_transport_reconnected(
            host_id,
            transport_key,
            focused_pane,
            self.session_bridge.as_mut(),
            &mut self.tunnel,
            &self.sftp,
            &mut self.metrics,
        );
    }

    fn trigger_manual_reconnect(&mut self, host_id: HostId) -> bool {
        self.session_bridge
            .as_ref()
            .is_some_and(|bridge| bridge.trigger_manual_reconnect_host(host_id))
    }

    fn is_host_auto_expect(&self, host_id: HostId) -> bool {
        if let Some(&override_val) = self.auto_expect_overrides.get(&host_id) {
            return override_val;
        }
        self.vault.host_auto_expect(host_id).unwrap_or(false)
    }

    fn set_host_auto_expect(&mut self, host_id: HostId, enabled: bool) -> bool {
        DesktopHost::set_host_auto_expect(self, host_id, enabled);
        true
    }

    fn current_totp_for_host(&self, host_id: HostId) -> Option<String> {
        self.vault.current_totp_for_host(host_id)
    }

    fn drain_update_events(&mut self) -> Vec<UpdateEvent> {
        self.updater.drain_events()
    }

    fn handle_update_command(&mut self, cmd: AppCommand) -> bool {
        match cmd {
            AppCommand::CheckForUpdates => {
                let settings = self.vault.update_settings();
                self.updater.trigger_check(settings)
            }
            AppCommand::DownloadAvailableUpdate => self.updater.trigger_download(),
            AppCommand::SkipUpdateVersion { version } => {
                self.updater.clear_candidate_if_version(&version);
                true
            }
            AppCommand::UpdateSettingsChanged(_) => {
                self.updater.clear_candidate();
                true
            }
            AppCommand::ApplyStagedUpdateAndRestart => {
                self.vault.request_persist_flush_barrier(&mut self.events);
                true
            }
            _ => false,
        }
    }

    fn updater_launcher_version(&self) -> Option<String> {
        self.updater.launcher_version()
    }

    fn sync_host_providers(
        &mut self,
        providers: Vec<plugin_runtime::HostProviderInput>,
        limits: plugin_runtime::VmLimits,
    ) -> bool {
        self.host_providers
            .sync_providers_if_changed(providers, limits)
    }

    fn wake_ui(&self) {
        DesktopHost::wake_ui(self);
    }

    fn trigger_host_provider_refresh(
        &mut self,
        providers: Vec<plugin_runtime::HostProviderInput>,
        limits: plugin_runtime::VmLimits,
    ) -> bool {
        self.host_providers.trigger_refresh(providers, limits)
    }

    fn ingest_host_providers(&mut self) -> bool {
        self.host_providers.ingest(&mut self.events)
    }

    fn host_provider_statuses(&self) -> Vec<app_kernel::HostProviderStatusSummary> {
        self.host_providers.status_summaries()
    }

    fn promote_provider_host_to_vault(
        &mut self,
        host_id: HostId,
    ) -> Result<(HostId, String), String> {
        let (_, _, entry) = self
            .host_providers
            .find_host(host_id)
            .ok_or_else(|| "未找到该只读主机清单条目，请刷新主机清单后重试".to_owned())?;
        let entry_cloned = entry.clone();
        self.vault.promote_provider_host_to_vault(&entry_cloned)
    }

    fn submit_plugin_install(&mut self, source_path: PathBuf, user_plugins_dir: PathBuf) -> bool {
        self.plugin_installer
            .submit_install(source_path, user_plugins_dir)
    }

    fn submit_plugin_uninstall(&mut self, plugin_id: String, user_plugins_dir: PathBuf) -> bool {
        self.plugin_installer
            .submit_uninstall(plugin_id, user_plugins_dir)
    }

    fn drain_plugin_installer_outcomes(&mut self) -> Vec<PluginInstallerOutcome> {
        self.plugin_installer.drain_outcomes()
    }
}
