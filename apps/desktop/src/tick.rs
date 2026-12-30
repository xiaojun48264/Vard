//! Strict unidirectional 4-phase tick loop (`Ingest -> Derive -> React -> Persist`).
//!
//! Designed for deterministic unit testing via Fake `*Host` adapters without booting GPU or Tokio
//! (`docs/architecture.md` §5, §8).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;

use app_kernel::{
    AppCommand, AppEvent, Bind, BindAction, CommandBatchSource, DEFAULT_BINDS, Environment,
    FleetDangerPreflight, FleetHostSelector, HostExplorerHost, HostId, KeyChord, KeyRouteOutcome,
    KeybindOverrides, MetricsHost, OpenHostTarget, Osc52ClipboardPolicy, PaneId, PersistTarget,
    PluginKind, PluginSafeAction, PluginSettings, PluginTrustState, PtySendResult, RedactedString,
    SelectionExtractPurpose, SftpHost, SftpTargetContext, SnippetsHost, SplitAxis, SplitId, TabId,
    TerminalAppearanceSettings, TerminalHost, TunnelHost, UpdateEvent, UpdatePhase, UpdateSettings,
    UpdateStatusProjection, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode,
    WorkspaceHost, WorkspaceLayout, WorkspaceVisibilityDiff, effective_binds,
    is_reserved_builtin_plugin_id, is_valid_plugin_id, resolve_bind_with, route_key_layered,
    validate_keybind_override,
};
use app_kit::EnvironmentTokens;
use bytes::Bytes;
use feature_host_explorer::{HostExplorerAction, HostExplorerState};
use feature_metrics_bar::MetricsBarState;
use feature_port_forward::{PortForwardAction, PortForwardState};
use feature_sftp_browser::SftpBrowserState;
use feature_snippets::{SnippetsAction, SnippetsState};
use feature_terminal_surface::{HoverLinkAction, TerminalSurfaceState};
use plugin_runtime::{
    AutoExpectContext, AutoExpectDecision, AutoExpectStage, DangerCheckContext, DangerGuardVerdict,
    DangerSeverity, HighlightCacheStats, PaneHighlightCache, PluginCommandContext, PluginRuntime,
    PluginRuntimeConfig, TerminalHoverContext, extract_hover_token_from_row,
};
use rune_kit::shell::{PaneState, TabDragState};
use ssh_core::{
    AuthChallenge, ContainerExecConfig, FleetBatchRequest, FleetTarget, NetworkRecoveryEvent,
    SerialConfig, SshEvent, TransportKey, TransportSessionState,
};
use vt_core::{
    GridPos, KeyEncoder, MouseButton, PtyOutbound, TerminalKey, TerminalModifiers,
    VtAppearanceConfig, VtControl, encode_paste,
};
use zeroize::Zeroize;

use crate::auth_dialog::{AuthDialogAction, AuthDialogState};
use crate::client_import::{ClientImportInput, ClientImportParseOutcome};
use crate::danger_dialog::{
    BlockedCommandBatch, DangerDialogAction, DangerGuardDialogState, DangerTargetPane,
};
use crate::plugin_installer::PluginInstallerOutcome;
use crate::ui_overlays::{DesktopShellUi, PluginTrustDialogState, RightDrawerTab};

/// Default persistence debounce window (`docs/architecture.md` §5 Phase 4).
pub const PERSIST_DEBOUNCE_SECS: f64 = 0.5;
/// Bounded UI-side retry queue capacity when `tx_pty_input` returns `PtySendResult::Full`.
pub const PENDING_PTY_OUTBOUND_CAPACITY: usize = 64;
/// Default timed write-unlock duration for a read-only locked **Pane** (10 minutes).
pub const PANE_TIMED_UNLOCK_DURATION_SECS: u64 = 600;

/// Per-**Pane** production read-only lock state with optional timed write unlock.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PaneReadOnlyLock {
    /// Whether the **Pane** is locked read-only (persists even while a timed unlock is active).
    pub locked: bool,
    /// Deadline (in `FrameCtx.now_secs` seconds) until which PTY writes are temporarily allowed.
    pub timed_unlock_until_secs: Option<f64>,
}

impl PaneReadOnlyLock {
    /// Returns `true` when PTY writes must currently be blocked for this **Pane**.
    pub fn is_write_locked(&self, now_secs: f64) -> bool {
        self.locked
            && match self.timed_unlock_until_secs {
                Some(until) => now_secs >= until,
                None => true,
            }
    }

    /// Remaining whole seconds of an active timed write unlock (`ceil` for live countdown badges).
    pub fn unlock_remaining_secs(&self, now_secs: f64) -> Option<u64> {
        self.timed_unlock_until_secs
            .filter(|until| *until > now_secs)
            .map(|until| ((until - now_secs).ceil() as u64).max(1))
    }
}

/// Per-frame timing and appearance context passed into `run_tick`.
#[derive(Clone, Copy, Debug)]
pub struct FrameCtx {
    pub now_secs: f64,
    pub dark: bool,
}

/// Interactive actions targeting a **Pane**'s in-terminal find bar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminalFindAction {
    Open,
    Toggle,
    Close,
    SyncFromEdit,
    SetQuery(String),
    SearchText(String),
    ToggleCaseSensitive,
    ToggleRegex,
    Step(i32),
}

/// UI inputs buffered before `phase_react` runs.
#[derive(Clone, Debug, PartialEq)]
pub enum TickInput {
    SyncVault {
        test: bool,
    },
    OpenContainerExec(ContainerExecConfig),
    OpenSerial(SerialConfig),
    PaneFind {
        pane_id: PaneId,
        action: TerminalFindAction,
    },
    Key {
        key: TerminalKey,
        mods: TerminalModifiers,
    },
    /// Key event originating in a detached secondary OS window (which renders only Vault lock,
    /// `context_menu`, `danger_dialog`, and `auth_dialog`, never invisible main-window modals).
    DetachedKey {
        key: TerminalKey,
        mods: TerminalModifiers,
    },
    ScrollLines(i32),
    ViewportOrigin {
        x_pt: f32,
        y_pt: f32,
    },
    ViewportResized {
        width_pt: f32,
        height_pt: f32,
    },
    PaneViewportOrigin {
        pane_id: PaneId,
        x_pt: f32,
        y_pt: f32,
    },
    PaneViewportResized {
        pane_id: PaneId,
        width_pt: f32,
        height_pt: f32,
    },
    SetVisible(bool),
    Paste(String),
    /// Explicit terminal-targeted clipboard paste (e.g. from the terminal context menu "粘贴").
    /// Always respects Vault lock, blocking modals, read-only lock, and **Danger Guard**, without
    /// being silently diverted by an open right-drawer input.
    TerminalPanePaste {
        pane_id: PaneId,
        text: String,
    },
    Osc52Result {
        request_id: u64,
        text: Option<RedactedString>,
    },
    ImePreedit {
        text: String,
        cursor_range: Option<(usize, usize)>,
    },
    ImeCommit(String),
    ImeCancel,
    PointerDown {
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
    },
    PointerDrag {
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
    },
    PointerUp {
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
        cancelled: bool,
    },
    PointerMove {
        x_pt: f32,
        y_pt: f32,
        mods: TerminalModifiers,
    },
    Wheel {
        x_pt: f32,
        y_pt: f32,
        delta_lines: i32,
        mods: TerminalModifiers,
    },
    PanePointerDown {
        pane_id: PaneId,
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
        clicks: u32,
    },
    PanePointerDrag {
        pane_id: PaneId,
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
    },
    PanePointerUp {
        pane_id: PaneId,
        x_pt: f32,
        y_pt: f32,
        button: MouseButton,
        mods: TerminalModifiers,
        cancelled: bool,
    },
    PanePointerMove {
        pane_id: PaneId,
        x_pt: f32,
        y_pt: f32,
        mods: TerminalModifiers,
    },
    PanePointerLeave {
        pane_id: PaneId,
    },
    PaneWheel {
        pane_id: PaneId,
        x_pt: f32,
        y_pt: f32,
        delta_lines: i32,
        mods: TerminalModifiers,
    },
    PaneHoverCardHovered {
        pane_id: PaneId,
        hovered: bool,
    },
    PaneHoverLinkAction {
        pane_id: PaneId,
        action: HoverLinkAction,
    },
    PanePluginHoverAction {
        pane_id: PaneId,
        action_id: String,
    },
    PointerSelectStart {
        x_pt: f32,
        y_pt: f32,
    },
    PointerSelectMove {
        x_pt: f32,
        y_pt: f32,
    },
    PointerSelectEnd {
        x_pt: f32,
        y_pt: f32,
        cancelled: bool,
    },
    PointerHover {
        x_pt: f32,
        y_pt: f32,
    },
    PointerLeave,
    HoverCardHovered(bool),
    HoverLinkAction(HoverLinkAction),
    AuthDialog(AuthDialogAction),
    DangerDialog(DangerDialogAction),
    ClientImport(ClientImportInput),
    HostExplorer(HostExplorerAction),
    PortForward(PortForwardAction),
    Snippets(SnippetsAction),
    SaveSelectionAsSnippet {
        text: String,
    },
    AiAssistant(crate::ai_assistant::AiAssistantAction),
    AiSelectionAction {
        pane_id: PaneId,
        action: feature_terminal_surface::AiSelectionPopoverAction,
    },
    AiSelectionExtracted {
        pane_id: PaneId,
        purpose: SelectionExtractPurpose,
        text: String,
    },
    ConfirmUpdateRestart,
    CancelUpdateRestart,
    WindowFocusChanged(bool),
    Command(AppCommand),
}

/// Kind of adjacent non-SSH transport opened from the creation modal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdjacentTransportKind {
    Container,
    Serial,
}

/// Completion of a background Container Exec / Serial Pane open.
#[derive(Clone, Debug)]
pub struct AdjacentOpenResult {
    pub kind: AdjacentTransportKind,
    pub outcome: Result<OpenHostPaneOutcome, String>,
}

/// Result of opening a **Host** into a new workspace **Pane** (split or new **Tab**).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenHostPaneOutcome {
    pub host_id: HostId,
    pub tab_id: TabId,
    pub pane_id: PaneId,
    pub split_id: Option<SplitId>,
    pub parent_pane_id: Option<PaneId>,
    pub split_axis: Option<SplitAxis>,
    pub created_tab: bool,
    pub visibility: WorkspaceVisibilityDiff,
}

/// Result of instantiating a saved workspace layout preset as a new **Tab**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchWorkspacePresetOutcome {
    pub tab_id: TabId,
    pub focused_pane_id: PaneId,
    pub panes: Vec<(PaneId, HostId)>,
    pub visibility: WorkspaceVisibilityDiff,
}

/// Tier-4 host seam required by the 4-phase tick loop and central `AppCommand` router.
///
/// Keeping `send_vt_control` and `try_send_pty` here (rather than on Tier-2 `TerminalHost`)
/// guarantees features route all side-effecting PTY/VT traffic through `AppCommand`.
pub trait TickHost:
    TerminalHost
    + WorkspaceHost
    + VaultHost
    + HostExplorerHost
    + SftpHost
    + MetricsHost
    + TunnelHost
    + SnippetsHost
{
    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool;
    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult;
    fn request_copy_selection(&mut self, pane_id: PaneId, start: GridPos, end: GridPos) -> bool;
    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)>;
    fn request_extract_selection(
        &mut self,
        pane_id: PaneId,
        start: GridPos,
        end: GridPos,
        purpose: SelectionExtractPurpose,
    ) -> bool {
        let _ = purpose;
        self.request_copy_selection(pane_id, start, end)
    }
    fn drain_completed_extracts(&mut self) -> Vec<(PaneId, SelectionExtractPurpose, String)> {
        self.drain_completed_copies()
            .into_iter()
            .map(|(pane_id, text)| (pane_id, SelectionExtractPurpose::Clipboard, text))
            .collect()
    }
    /// Requests the last completed OSC 133 command output from `pane_id`'s VT Worker.
    fn request_copy_last_command_output(&mut self, _pane_id: PaneId) -> bool {
        false
    }
    /// Non-blocking drain of completed `CopyLastCommandOutput` replies.
    fn drain_completed_last_command_outputs(&mut self) -> Vec<(PaneId, Option<String>)> {
        Vec::new()
    }
    /// Requests the last completed OSC 133 command output for AI context assembly (does not copy
    /// to the clipboard or emit a notice).
    fn request_ai_last_command_output(&mut self, _pane_id: PaneId) -> bool {
        false
    }
    /// Non-blocking drain of AI-context last-command-output replies.
    fn drain_ai_last_command_outputs(&mut self) -> Vec<(PaneId, Option<String>)> {
        Vec::new()
    }
    /// Submits an off-UI-thread OpenAI-compatible chat request to the background AI worker.
    fn submit_ai_chat(
        &mut self,
        _spec: crate::ai_runtime::AiChatRequestSpec,
    ) -> Result<u64, String> {
        Err("AI 助手后台服务不可用。".to_owned())
    }
    /// Requests cancellation of an in-flight AI request.
    fn cancel_ai_chat(&mut self, _request_id: u64) -> bool {
        false
    }
    /// Cancels all in-flight AI requests (Vault lock / shutdown).
    fn cancel_all_ai_chat(&mut self) {}
    /// Non-blocking drain of streaming AI worker events (`Ingest`).
    fn drain_ai_events(&mut self) -> Vec<crate::ai_runtime::AiChatEvent> {
        Vec::new()
    }
    /// Non-blocking drain of Fleet Batch Run rows produced by the background SSH runtime.
    fn drain_fleet_results(&mut self) -> Vec<app_kernel::FleetHostResult> {
        Vec::new()
    }
    fn fleet_targets(&self, _selector: &FleetHostSelector) -> Result<Vec<FleetTarget>, String> {
        Err("批量执行不可用".to_owned())
    }
    fn fleet_targets_for_ids(&self, _host_ids: &[HostId]) -> Result<Vec<FleetTarget>, String> {
        Err("批量执行不可用".to_owned())
    }
    fn start_fleet_batch(&mut self, _request: FleetBatchRequest) -> Result<(), String> {
        Err("批量执行不可用".to_owned())
    }
    fn cancel_fleet_host(&mut self, _host_id: HostId) -> bool {
        false
    }
    fn cancel_fleet_runs(&mut self) -> bool {
        false
    }
    /// Closes all active host-side SFTP safe-edit sessions and deletes their private temp dirs
    /// without blocking the UI thread (called on **Vault** lock).
    fn close_all_sftp_edit_sessions(&mut self) {}
    /// Dispatches a non-blocking OS desktop notification for a completed background command.
    fn send_desktop_notification(&mut self, _pane_id: PaneId, _title: String, _body: String) {}
    fn pop_command(&mut self) -> Option<AppCommand>;
    fn take_layout_dirty(&mut self) -> bool;
    /// Schedules asynchronous background persistence (never performs sync I/O on the UI thread).
    fn schedule_async_persist(&mut self);
    /// Non-blocking drain of pending `AuthChallenge` handshakes from `ssh-core`.
    fn drain_auth_challenges(&mut self) -> Vec<AuthChallenge> {
        Vec::new()
    }
    /// Non-blocking drain of `ssh-core` session lifecycle events.
    fn drain_ssh_events(&mut self) -> Vec<SshEvent> {
        Vec::new()
    }
    /// Non-blocking drain of OS sleep/wake and network-change recovery events.
    fn drain_network_recovery_events(&mut self) -> Vec<NetworkRecoveryEvent> {
        Vec::new()
    }
    /// Applies queued `tmux -CC` control-mode notifications and returns `true` when the workspace
    /// layout/titles changed.
    fn ingest_tmux_control(&mut self) -> bool {
        false
    }
    /// Non-blocking drain of per-**Pane** `tmux -CC` `%output` backpressure drop counts.
    fn drain_tmux_backpressure_drops(&mut self) -> Vec<(PaneId, u64)> {
        Vec::new()
    }
    /// Updates the Pane's connected indicator in workspace metadata.
    fn set_pane_connected(&mut self, _pane_id: PaneId, _connected: bool) {}

    /// Updates connected state across all Panes targeting `host_id` (falling back to
    /// `fallback_pane` for single-pane fake hosts).
    fn set_host_connected(&mut self, _host_id: HostId, fallback_pane: PaneId, connected: bool) {
        self.set_pane_connected(fallback_pane, connected);
    }

    /// Opens a **Host** into a new workspace **Pane** reusing `SessionPool`.
    fn open_host_pane(
        &mut self,
        _host_id: HostId,
        _target: OpenHostTarget,
    ) -> Result<OpenHostPaneOutcome, String> {
        Err("当前宿主不支持打开主机终端窗格".to_owned())
    }

    /// Opens a native OS local shell **Tab** (`ConPTY` / `openpty`) tagged `本地终端`.
    fn open_local_shell_tab(&mut self) -> Result<OpenHostPaneOutcome, String> {
        Err("当前宿主不支持打开本地终端标签页".to_owned())
    }

    /// Queues an interactive container exec **Tab** (`docker exec -it` / `kubectl exec -it`).
    fn open_container_exec_tab(&mut self, _config: ContainerExecConfig) -> Result<(), String> {
        Err("当前宿主不支持打开容器终端".to_owned())
    }

    /// Queues a local serial console **Tab** over background reader/writer threads.
    fn open_serial_tab(&mut self, _config: SerialConfig) -> Result<(), String> {
        Err("当前宿主不支持打开串口终端".to_owned())
    }

    /// Non-blocking drain of background Container Exec / Serial Pane open completions.
    fn drain_adjacent_open_results(&mut self) -> Vec<AdjacentOpenResult> {
        Vec::new()
    }

    /// Creates a new **Tab** reproducing the exact split-pane topology from `preset` and connects
    /// each leaf's assigned **Host**.
    fn launch_workspace_preset_tab(
        &mut self,
        _preset: &app_kernel::WorkspacePresetRecord,
    ) -> Result<LaunchWorkspacePresetOutcome, String> {
        Err("当前宿主不支持启动工作区预设".to_owned())
    }

    /// Manually starts or stops asciinema v2 (`.cast`) session recording for `pane_id`.
    fn toggle_pane_recording(&mut self, _pane_id: PaneId) -> bool {
        false
    }

    /// Elapsed recording duration in seconds for `pane_id` when recording is active.
    fn pane_recording_elapsed_secs(&self, _pane_id: PaneId) -> Option<u64> {
        None
    }

    /// Active `.cast` file path for `pane_id` when recording is active.
    fn pane_recording_path(&self, _pane_id: PaneId) -> Option<String> {
        None
    }

    fn take_vault_dirty(&mut self) -> bool {
        false
    }

    fn take_vard_ssh_config_dirty(&mut self) -> bool {
        false
    }

    fn schedule_async_persist_target(&mut self, target: PersistTarget) {
        if target == PersistTarget::Layout {
            self.schedule_async_persist();
        }
    }

    /// Non-blocking Vault/layout persist `Ingest` hook (persist completions + auto-lock evaluation).
    fn ingest_vault(&mut self, _now_secs: f64) -> bool {
        false
    }

    fn start_vault_sync(&mut self, _request: crate::vault_sync::Request) -> Result<(), String> {
        Err("同步不可用".into())
    }
    fn poll_vault_sync(&mut self) -> Option<crate::vault_sync::Reply> {
        None
    }
    fn last_vault_sync(&self) -> Option<u64> {
        None
    }

    /// Refreshes Vault idle timer on user activity while unlocked.
    fn record_vault_activity(&mut self, _now_secs: f64) {}

    /// Executes a Vault lifecycle `AppCommand` during `React`.
    fn handle_vault_command(&mut self, _cmd: AppCommand, _now_secs: f64) -> bool {
        false
    }

    /// Returns `true` while an asynchronous Vault DEK envelope switch is executing off the UI thread.
    fn vault_envelope_switch_in_flight(&self) -> bool {
        false
    }

    /// Returns `true` while an asynchronous Vault unlock / initialization is executing off the UI thread.
    fn vault_unlock_in_flight(&self) -> bool {
        false
    }

    /// Returns `true` while an asynchronous encrypted backup export or import is executing off the UI thread.
    fn vault_backup_in_flight(&self) -> bool {
        false
    }

    /// Returns the most recent encrypted backup failure message from the background worker.
    fn vault_last_backup_error(&self) -> Option<String> {
        None
    }

    fn certificate_preview(
        &mut self,
        _identity: &str,
        _explicit: &str,
        _now: f64,
    ) -> Option<app_kernel::SshCertSummary> {
        None
    }

    fn ssh_keys(&self) -> Vec<app_kernel::SshKeySummary> {
        Vec::new()
    }

    fn known_hosts(&self) -> Vec<app_kernel::KnownHostEntrySummary> {
        Vec::new()
    }

    fn ssh_keygen_in_flight(&self) -> bool {
        false
    }

    fn ssh_key_deploy_in_flight(&self) -> bool {
        false
    }

    fn ssh_known_hosts_in_flight(&self) -> bool {
        false
    }

    fn last_ssh_key_notice(&self) -> Option<String> {
        None
    }

    fn last_ssh_key_error(&self) -> Option<String> {
        None
    }

    fn last_known_hosts_notice(&self) -> Option<String> {
        None
    }

    fn last_known_hosts_error(&self) -> Option<String> {
        None
    }

    fn handle_deploy_public_key(&mut self, _host_id: HostId, _public_key_openssh: String) -> bool {
        false
    }

    /// Dispatches an SFTP I/O `AppCommand` non-blockingly off the UI thread during `React`.
    fn handle_sftp_command(&mut self, _cmd: AppCommand) -> bool {
        false
    }

    /// Synchronizes background lightweight metrics collection with `(enabled, target_pane)`.
    fn sync_metrics_collection(&mut self, _enabled: bool, _target_pane: Option<PaneId>) {}

    /// Dispatches a non-blocking **Tunnel** start/stop command off the UI thread during `React`.
    fn handle_tunnel_command(&mut self, _cmd: AppCommand) -> bool {
        false
    }

    /// Whether per-**Host** strict screen-scraping mode is explicitly enabled for `pane_id` on
    /// Alternate Screen (`ADR-0004`, e.g. `prod` strict mode without OSC 133 passthrough).
    fn is_pane_strict_danger_guard(&self, _pane_id: PaneId) -> bool {
        false
    }

    /// Persists/records a per-**Host** strict Danger Guard override on the host.
    ///
    /// Returns `true` when the host owns the policy state (e.g. `DesktopHost` + Vault); returns
    /// `false` for lightweight fake hosts so `AppState` keeps the local override.
    fn set_host_strict_danger_guard(&mut self, _host_id: HostId, _enabled: bool) -> bool {
        false
    }

    /// Notifies the host that `host_id`'s **Transport Session** entered `Reconnecting` so it can
    /// suspend active channels cleanly while preserving every Pane's VT Worker & scrollback.
    fn on_host_reconnecting(&mut self, _host_id: HostId) {}

    /// Notifies the host that `host_id`'s **Transport Session** has re-authenticated so it can
    /// rebuild PTY **Channels**, **Tunnels**, SFTP transfers, and lightweight Metrics.
    fn on_transport_reconnected(&mut self, _host_id: HostId, _transport_key: &TransportKey) {}

    /// Synchronously wakes any active reconnect backoff sleep for `host_id` (non-blocking, Red
    /// Line #4).
    fn trigger_manual_reconnect(&mut self, _host_id: HostId) -> bool {
        false
    }

    /// Whether `auto-expect` rules are explicitly enabled for `host_id`.
    fn is_host_auto_expect(&self, _host_id: HostId) -> bool {
        false
    }

    /// Persists/records a per-**Host** `auto-expect` override on the host.
    ///
    /// Returns `true` when the host owns the policy state (e.g. `DesktopHost` + Vault); returns
    /// `false` for lightweight fake hosts so `AppState` keeps the local override.
    fn set_host_auto_expect(&mut self, _host_id: HostId, _enabled: bool) -> bool {
        false
    }

    /// Generates the live RFC 6238 TOTP code for `host_id` when configured in the **Vault**.
    fn current_totp_for_host(&self, _host_id: HostId) -> Option<String> {
        None
    }

    /// Whether `pane_id` is currently in an interactive bastion/authentication stage.
    fn is_pane_bastion_interaction(&self, _pane_id: PaneId) -> bool {
        false
    }

    /// Non-blocking drain of off-UI-thread updater runtime events (`Ingest`).
    fn drain_update_events(&mut self) -> Vec<UpdateEvent> {
        Vec::new()
    }

    /// Synchronizes active trusted `host-provider` plugin inputs with the off-UI-thread refresh
    /// worker whenever the trusted set or SHA-256 digests change.
    fn sync_host_providers(
        &mut self,
        _providers: Vec<plugin_runtime::HostProviderInput>,
        _limits: plugin_runtime::VmLimits,
    ) -> bool {
        false
    }

    /// Triggers a non-blocking background refresh of all trusted `host-provider` plugins.
    fn trigger_host_provider_refresh(
        &mut self,
        _providers: Vec<plugin_runtime::HostProviderInput>,
        _limits: plugin_runtime::VmLimits,
    ) -> bool {
        false
    }

    /// Non-blocking `Ingest` drain of completed `host-provider` background refresh batches.
    fn ingest_host_providers(&mut self) -> bool {
        false
    }

    /// Returns read-only per-provider status & diagnostic summaries.
    fn host_provider_statuses(&self) -> Vec<app_kernel::HostProviderStatusSummary> {
        Vec::new()
    }

    /// Promotes a read-only `host-provider` **Host** into the encrypted **Vault** without
    /// modifying `~/.ssh/config`.
    fn promote_provider_host_to_vault(
        &mut self,
        _host_id: HostId,
    ) -> Result<(HostId, String), String> {
        Err("当前宿主不支持将只读主机导入凭据库".to_owned())
    }

    /// Submits an off-UI-thread local plugin folder / `.zip` install job.
    fn submit_plugin_install(&mut self, _source_path: PathBuf, _user_plugins_dir: PathBuf) -> bool {
        false
    }

    /// Submits an off-UI-thread external plugin uninstall job.
    fn submit_plugin_uninstall(&mut self, _plugin_id: String, _user_plugins_dir: PathBuf) -> bool {
        false
    }

    /// Non-blocking `Ingest` drain of completed local plugin install/uninstall jobs.
    fn drain_plugin_installer_outcomes(&mut self) -> Vec<PluginInstallerOutcome> {
        Vec::new()
    }

    /// Dispatches an updater command (`CheckForUpdates`, `DownloadAvailableUpdate`,
    /// `SkipUpdateVersion`, `ApplyStagedUpdateAndRestart`) off the UI thread (`React`).
    fn handle_update_command(&mut self, _cmd: AppCommand) -> bool {
        false
    }

    /// Non-blocking UI wake signal scheduling a reactive follow-up frame when Phase 3 (`React`)
    /// invalidates projections that must refresh on the next `Ingest -> Derive` tick.
    fn wake_ui(&self) {}

    /// Returns the running thin-launcher version (`VARD_LAUNCHER_VERSION`), if present.
    fn updater_launcher_version(&self) -> Option<String> {
        None
    }

    /// Submits a non-blocking background local legacy-client import parse request.
    fn start_client_import_parse(
        &mut self,
        _source: vault_core::ClientImportSource,
        _root_dir: PathBuf,
    ) -> Result<(), String> {
        Err("当前宿主不支持本地客户端导入".to_owned())
    }

    /// Non-blocking drain of completed background local client import parse outcomes.
    fn drain_client_import_outcomes(&mut self) -> Vec<ClientImportParseOutcome> {
        Vec::new()
    }

    /// Applies a parsed local client import report into the in-memory Vault (Phase 4 persists).
    fn apply_client_import(
        &mut self,
        _report: &vault_core::ClientImportReport,
        _policy: vault_core::ClientImportConflictPolicy,
        _now_secs: f64,
    ) -> Result<vault_core::ClientImportApplySummary, String> {
        Err("当前宿主不支持本地客户端导入".to_owned())
    }

    /// Appends a redacted local audit event for `id` off the UI thread.
    fn audit_event(&mut self, _id: HostId, _kind: app_kernel::audit::AuditKind) {}
}

/// Visible UI trigger notice emitted when `auto-expect` fires or rate-limits on a **Pane**.
#[derive(Clone, Debug, PartialEq)]
pub struct AutoExpectNotice {
    pub pane_id: PaneId,
    pub rule_id: String,
    pub summary: String,
    pub rate_limited: bool,
    pub triggered_at_secs: f64,
}

/// Background-**Tab** OSC 133 command completion or failure indicator shown in the `TabStrip`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabCommandAlert {
    pub pane_id: PaneId,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub command_line: Option<String>,
    pub pulse_seq: u32,
}

impl TabCommandAlert {
    pub fn is_error(&self) -> bool {
        self.exit_code.is_some_and(|code| code != 0)
    }
}

/// Formats a concise Simplified Chinese hover tooltip describing duration, exit status, and
/// command line for a background-**Tab** OSC 133 completion indicator.
pub fn format_command_alert_tooltip(alert: &TabCommandAlert) -> String {
    let duration = if alert.duration_ms >= 60_000 {
        let total_secs = alert.duration_ms / 1_000;
        let mins = total_secs / 60;
        let secs = total_secs % 60;
        format!("{mins}分{secs}秒")
    } else if alert.duration_ms >= 1_000 {
        format!("{:.1}秒", alert.duration_ms as f64 / 1_000.0)
    } else {
        format!("{}毫秒", alert.duration_ms)
    };
    let status = match alert.exit_code {
        Some(0) => "命令已完成（退出码 0）".to_owned(),
        Some(code) => format!("命令执行失败（退出码 {code}）"),
        None => "命令已完成".to_owned(),
    };
    match alert
        .command_line
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(cmd) => format!("{status} · 耗时 {duration}\n{cmd}"),
        None => format!("{status} · 耗时 {duration}"),
    }
}

/// Visual severity tone for floating Toast notifications across the desktop shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalNoticeTone {
    Consent,
    Info,
    Loading,
    Success,
    Error,
    Warning,
}

/// Visual tone for unified async & status floating Toasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastTone {
    Loading,
    Success,
    Error,
    Warning,
    Info,
}

pub const ASYNC_TOAST_UPDATER_SLOT: &str = "updater";
pub const ASYNC_TOAST_SSH_KEYGEN_SLOT: &str = "ssh-keygen";
pub const ASYNC_TOAST_SSH_DEPLOY_SLOT: &str = "ssh-deploy";
pub const ASYNC_TOAST_KNOWN_HOSTS_SLOT: &str = "known-hosts";
pub const ASYNC_TOAST_VAULT_SYNC_SLOT: &str = "vault-sync";
pub const ASYNC_TOAST_VAULT_SECURITY_SLOT: &str = "vault-security";
pub const ASYNC_TOAST_VAULT_BACKUP_SLOT: &str = "vault-backup";
pub const ASYNC_TOAST_PLUGIN_INSTALLER_SLOT: &str = "plugin-installer";
pub const ASYNC_TOAST_HOST_PROVIDERS_SLOT: &str = "host-providers";
pub const ASYNC_TOAST_ADJACENT_SLOT: &str = "adjacent-session";

pub const ASYNC_TOAST_SSH_KEYGEN_KEY: &str = "vard-async-toast-ssh-keygen";
pub const ASYNC_TOAST_SSH_DEPLOY_KEY: &str = "vard-async-toast-ssh-deploy";
pub const ASYNC_TOAST_KNOWN_HOSTS_KEY: &str = "vard-async-toast-known-hosts";
pub const ASYNC_TOAST_VAULT_SYNC_KEY: &str = "vard-async-toast-vault-sync";
pub const ASYNC_TOAST_VAULT_SECURITY_KEY: &str = "vard-async-toast-vault-security";
pub const ASYNC_TOAST_VAULT_BACKUP_KEY: &str = "vard-async-toast-vault-backup";
pub const ASYNC_TOAST_PLUGIN_INSTALLER_KEY: &str = "vard-async-toast-plugin-installer";
pub const ASYNC_TOAST_HOST_PROVIDERS_KEY: &str = "vard-async-toast-host-providers";
pub const ASYNC_TOAST_ADJACENT_KEY: &str = "vard-async-toast-adjacent-session";

/// Keyed async operation Toast that stays resident while `Loading` and transitions in-place
/// (reusing the exact same Rune element key / Toast instance) to `Success` or `Error` before
/// auto-dismissing after `TERMINAL_NOTICE_LIFETIME_SECS`.
#[derive(Clone, Debug, PartialEq)]
pub struct AsyncToastEntry {
    pub slot: &'static str,
    pub key: &'static str,
    pub tone: ToastTone,
    pub badge: String,
    pub message: String,
    pub settled_at_secs: Option<f64>,
}

/// Resolved terminal state (`Success` / `Error`) shown in-place on `STATUS_BANNER_KEY` after a
/// `Reconnecting` / `Connecting` Loading toast completes.
#[derive(Clone, Debug, PartialEq)]
pub struct StatusToastResolved {
    pub tone: ToastTone,
    pub badge: String,
    pub message: String,
    pub created_at_secs: f64,
}

/// Minimum display duration per active SSH connection step (`Dialing` → `Authenticating` →
/// `OpeningPty`) so fast connections still present a crisp, complete visual progression instead
/// of flashing past in a single frame.
pub const CONNECT_ANIM_MIN_STEP_SECS: f64 = 0.20;

/// Brief confirmation hold showing all three pipeline steps completed (`Completed`) before
/// smoothly revealing the live terminal viewport (~0.78s total on instant connections).
pub const CONNECT_ANIM_COMPLETE_HOLD_SECS: f64 = 0.18;

/// Live connection stage tracked per remote SSH **Host** for the in-pane connection status view
/// rendered before the terminal becomes active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveConnectStep {
    Dialing,
    Authenticating,
    OpeningPty,
    Completed,
    Failed,
}

impl LiveConnectStep {
    pub const fn rank(self) -> u8 {
        match self {
            Self::Dialing => 0,
            Self::Authenticating => 1,
            Self::OpeningPty => 2,
            Self::Completed => 3,
            Self::Failed => 4,
        }
    }
}

/// Observable per-**Host** SSH connection progress and timestamped trace log.
#[derive(Clone, Debug, PartialEq)]
pub struct HostConnectionProgress {
    pub started_at_secs: f64,
    pub finished_at_secs: Option<f64>,
    /// True backend SSH connection step (never artificially delayed).
    pub step: LiveConnectStep,
    /// Choreographed UI step displayed in the connection card. Never advances ahead of `step`, and
    /// holds each step for at least `CONNECT_ANIM_MIN_STEP_SECS` during initial connect / reconnect.
    pub display_step: LiveConnectStep,
    /// Timestamp when `display_step` was entered.
    pub display_step_entered_at_secs: f64,
    /// `true` while an initial SSH connection or explicit reconnect is playing the complete
    /// in-pane connection animation. Cleared once `Completed` hold finishes or on failure.
    pub reveal_animation_active: bool,
    /// `true` when an explicit initial connect / reconnect failed and should present the in-pane
    /// failure card until retried or dismissed.
    pub showing_failed_card: bool,
    pub failed_step: Option<LiveConnectStep>,
    pub endpoint: String,
    pub jump_label: Option<String>,
    pub auth_hint: String,
    pub log_lines: Vec<String>,
    pub has_ever_connected: bool,
}

impl HostConnectionProgress {
    pub fn advance_backend_step(&mut self, next: LiveConnectStep) {
        if self.step == LiveConnectStep::Failed || next == LiveConnectStep::Failed {
            return;
        }
        if next.rank() > self.step.rank() {
            self.step = next;
        }
    }

    pub fn mark_backend_connected(&mut self, now_secs: f64) {
        self.has_ever_connected = true;
        self.showing_failed_card = false;
        self.failed_step = None;
        self.step = LiveConnectStep::Completed;
        if !self.reveal_animation_active {
            self.display_step = LiveConnectStep::Completed;
            self.display_step_entered_at_secs = now_secs;
            if self.finished_at_secs.is_none() {
                self.finished_at_secs = Some(now_secs);
            }
        }
    }

    pub fn restart_for_reconnect(&mut self, now_secs: f64) {
        self.started_at_secs = now_secs;
        self.finished_at_secs = None;
        self.step = LiveConnectStep::Dialing;
        self.display_step = LiveConnectStep::Dialing;
        self.display_step_entered_at_secs = now_secs;
        self.reveal_animation_active = true;
        self.showing_failed_card = false;
        self.failed_step = None;
        self.log_lines.clear();
        if let Some(jump) = self.jump_label.as_deref() {
            self.push_log(
                now_secs,
                format!("正在通过 {jump} 重新连接 {} ...", self.endpoint),
            );
        } else {
            self.push_log(now_secs, format!("正在重新连接到 {} ...", self.endpoint));
        }
    }

    pub fn mark_failed(&mut self, now_secs: f64) {
        if self.step != LiveConnectStep::Failed {
            self.failed_step = Some(self.step);
            self.finished_at_secs = Some(now_secs);
            self.step = LiveConnectStep::Failed;
            self.display_step = LiveConnectStep::Failed;
            self.display_step_entered_at_secs = now_secs;
            self.reveal_animation_active = false;
            self.showing_failed_card = true;
        }
    }

    /// Advances the choreographed visual step (`display_step`) at most one stage per wakeup when
    /// the real backend `step` is already ahead and the minimum step display duration has elapsed.
    pub fn advance_animation(&mut self, now_secs: f64) -> bool {
        if !self.reveal_animation_active {
            return false;
        }
        match self.display_step {
            LiveConnectStep::Failed => {
                self.reveal_animation_active = false;
                true
            }
            LiveConnectStep::Completed => {
                if now_secs - self.display_step_entered_at_secs + 1e-6
                    >= CONNECT_ANIM_COMPLETE_HOLD_SECS
                {
                    self.reveal_animation_active = false;
                    true
                } else {
                    false
                }
            }
            LiveConnectStep::Dialing
            | LiveConnectStep::Authenticating
            | LiveConnectStep::OpeningPty => {
                if self.step.rank() <= self.display_step.rank() {
                    return false;
                }
                if now_secs - self.display_step_entered_at_secs + 1e-6 < CONNECT_ANIM_MIN_STEP_SECS
                {
                    return false;
                }
                let next_display = match self.display_step {
                    LiveConnectStep::Dialing => LiveConnectStep::Authenticating,
                    LiveConnectStep::Authenticating => LiveConnectStep::OpeningPty,
                    LiveConnectStep::OpeningPty => LiveConnectStep::Completed,
                    other => other,
                };
                self.display_step = next_display;
                self.display_step_entered_at_secs = now_secs;
                match next_display {
                    LiveConnectStep::Authenticating => {
                        let already_logged = self.log_lines.iter().any(|l| {
                            l.contains("指纹") || l.contains("验证") || l.contains("认证")
                        });
                        if !already_logged {
                            self.push_log(
                                now_secs,
                                format!("加密传输通道已建立，正在进行{}", self.auth_hint),
                            );
                        }
                    }
                    LiveConnectStep::OpeningPty => {
                        let already_logged =
                            self.log_lines.iter().any(|l| l.contains("分配远程终端"));
                        if !already_logged {
                            self.push_log(now_secs, "身份认证通过，正在分配远程终端通道...");
                        }
                    }
                    LiveConnectStep::Completed => {
                        self.finished_at_secs = Some(now_secs);
                        self.push_log(now_secs, "远程终端已就绪");
                    }
                    LiveConnectStep::Dialing | LiveConnectStep::Failed => {}
                }
                true
            }
        }
    }

    pub fn next_wake_secs(&self, now_secs: f64) -> Option<f64> {
        if !self.reveal_animation_active {
            return None;
        }
        match self.display_step {
            LiveConnectStep::Failed => None,
            LiveConnectStep::Completed => {
                let rem = CONNECT_ANIM_COMPLETE_HOLD_SECS
                    - (now_secs - self.display_step_entered_at_secs).max(0.0);
                Some(rem.max(0.01))
            }
            LiveConnectStep::Dialing
            | LiveConnectStep::Authenticating
            | LiveConnectStep::OpeningPty => {
                if self.step.rank() > self.display_step.rank() {
                    let rem = CONNECT_ANIM_MIN_STEP_SECS
                        - (now_secs - self.display_step_entered_at_secs).max(0.0);
                    Some(rem.clamp(0.01, 0.1))
                } else {
                    Some(0.1)
                }
            }
        }
    }

    pub fn elapsed_secs(&self, now_secs: f64) -> f64 {
        let end = self.finished_at_secs.unwrap_or(now_secs);
        (end - self.started_at_secs).max(0.0)
    }

    pub fn push_log(&mut self, now_secs: f64, message: impl Into<String>) {
        let elapsed = (now_secs - self.started_at_secs).max(0.0);
        let line = format!("[{elapsed:.1}s] {}", message.into());
        if self.log_lines.last().map(String::as_str) != Some(line.as_str()) {
            self.log_lines.push(line);
            if self.log_lines.len() > 24 {
                let overflow = self.log_lines.len() - 24;
                self.log_lines.drain(..overflow);
            }
        }
    }
}

/// Non-blocking transient Toast notification surfaced in the top-right floating Toast stack.
#[derive(Clone, Debug, PartialEq)]
pub struct TerminalErgonomicsNotice {
    pub pane_id: PaneId,
    pub tone: TerminalNoticeTone,
    pub badge: String,
    pub message: String,
    pub created_at_secs: f64,
}

/// Auto-dismiss lifetime for subtle terminal ergonomics toast notices.
pub const TERMINAL_NOTICE_LIFETIME_SECS: f64 = 5.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PluginHoverEvalKey {
    pane_id: PaneId,
    snapshot_revision: u64,
    hover_generation: u64,
    row: usize,
    col: u16,
}

#[derive(Debug, Clone, Copy)]
struct ClipboardConsent {
    id: u64,
    pane: PaneId,
    host: HostId,
    env: Environment,
    approved: bool,
    received_at: std::time::Instant,
}

impl AppState {
    pub fn osc52_consent_id(&self) -> Option<u64> {
        self.pending_osc52_clipboard_read
            .filter(|r| !r.approved)
            .map(|r| r.id)
    }
    pub(crate) fn awaiting_osc52_result(&self, request_id: u64) -> bool {
        self.pending_osc52_clipboard_read.is_some_and(|r| {
            r.approved
                && r.id == request_id
                && r.received_at.elapsed().as_secs_f64() < TERMINAL_NOTICE_LIFETIME_SECS
        })
    }

    fn validate_consent(&mut self, host: &dyn TickHost, now: f64) {
        let Some(r) = self.pending_osc52_clipboard_read else {
            return;
        };
        if !self.window_focused
            || r.received_at.elapsed().as_secs_f64() >= TERMINAL_NOTICE_LIFETIME_SECS
            || !self
                .terminals
                .get(&r.pane)
                .is_some_and(TerminalSurfaceState::visible)
            || self.has_blocking_modal()
            || !self.vault_status.lock_state.is_unlocked()
            || host.focused_pane() != Some(r.pane)
            || self.focused_pane_id != Some(r.pane)
            || !host.osc52_clipboard_policy().allows_read(r.env)
            || !host.pane_summary(r.pane).is_some_and(|s| {
                s.connected
                    && s.host_id == r.host
                    && s.environment == r.env
                    && s.tab_id == self.active_tab_id
            })
            || !self.terminal_notice.as_ref().is_some_and(|n| {
                n.tone == TerminalNoticeTone::Consent
                    && n.pane_id == r.pane
                    && now - n.created_at_secs < TERMINAL_NOTICE_LIFETIME_SECS
            })
        {
            self.cancel_consent();
        }
    }
    fn cancel_consent(&mut self) {
        self.pending_osc52_clipboard_read = None;
        if self
            .terminal_notice
            .as_ref()
            .is_some_and(|n| n.tone == TerminalNoticeTone::Consent)
        {
            self.terminal_notice = None;
        }
    }
}

/// Debounced remote Linux `/proc` CWD probe scheduled after pressing `Enter` in a non-OSC-7
/// terminal **Pane** while SFTP Terminal -> SFTP sync (`follow_cwd`) is active.
#[derive(Clone, Copy, Debug, PartialEq)]
struct PendingCwdProbe {
    host_id: HostId,
    pane_id: PaneId,
    due_secs: f64,
}

/// Delay after pressing `Enter` in a terminal **Pane** before dispatching the read-only `/proc`
/// CWD probe so a `cd` command has time to execute on the remote shell.
const CWD_PROBE_AFTER_ENTER_DELAY_SECS: f64 = 0.25;

/// Root desktop state aggregating `app-kernel` derived state and Tier-2 feature slices across
/// multiple **Tabs** and nested **Pane** splits.
#[derive(Debug)]
pub struct AppState {
    pub terminals: BTreeMap<PaneId, TerminalSurfaceState>,
    pub host_explorer: HostExplorerState,
    pub sftp: SftpBrowserState,
    pub sftp_inspector: PaneState,
    pub workspace_layout: WorkspaceLayout,
    pub tab_drag: TabDragState,
    pub active_tokens: EnvironmentTokens,
    pub auth_dialog: AuthDialogState,
    pub danger_dialog: DangerGuardDialogState,
    pub plugin_runtime: PluginRuntime,
    pub auto_expect_notice: Option<AutoExpectNotice>,
    pub terminal_notice: Option<TerminalErgonomicsNotice>,
    pub async_toasts: Vec<AsyncToastEntry>,
    pub status_toast_resolved: Option<StatusToastResolved>,
    pub status_toast_non_loading_since: Option<f64>,
    pub status_toast_dismissed: bool,
    pub window_focused: bool,
    pub osc52_clipboard_policy: Osc52ClipboardPolicy,
    pub desktop_notify_on_command_finish: bool,
    /// One explicit, single-use OSC 52 read consent awaiting a user paste action.
    pending_osc52_clipboard_read: Option<ClipboardConsent>,
    pub transport_state: TransportSessionState,
    pub last_transport_error: Option<String>,
    pub host_transport_states: BTreeMap<HostId, TransportSessionState>,
    pub host_transport_errors: BTreeMap<HostId, String>,
    pub host_connection_progress: BTreeMap<HostId, HostConnectionProgress>,
    pub vault_status: VaultStatusProjection,
    pub vault_unlock_in_flight: bool,
    pub vault_password_input: RedactedString,
    pub vault_password_edit: rune::TextEdit,
    pub metrics_bar: MetricsBarState,
    pub port_forward: PortForwardState,
    pub snippets: SnippetsState,
    pub fleet_results: crate::fleet_view::FleetResultsModel,
    pub fleet_ui: crate::fleet_view::FleetUiState,
    pub ai_provider: app_kernel::AiProviderProjection,
    pub ai_assistant: Box<crate::ai_assistant::AiAssistantState>,
    pub shell_ui: DesktopShellUi,
    pub audit_view: crate::audit_view::AuditViewState,
    pub terminal_appearance: TerminalAppearanceSettings,
    pub keybind_overrides: KeybindOverrides,
    pub effective_binds: Vec<Bind>,
    pub update_settings: UpdateSettings,
    pub update_status: UpdateStatusProjection,
    pub pending_update_restart: Option<String>,
    pub tab_command_alerts: BTreeMap<TabId, TabCommandAlert>,
    /// Per-**Tab** interactive multi-**Pane** broadcast targets (presence = broadcast active).
    pub broadcast_tabs: HashMap<TabId, std::collections::BTreeSet<PaneId>>,
    /// Per-**Pane** production read-only lock state + timed write unlock deadlines.
    pub pane_locks: HashMap<PaneId, PaneReadOnlyLock>,
    /// Derived live countdown seconds (`ceil`) for active timed write unlocks.
    pub pane_unlock_countdowns: HashMap<PaneId, u64>,
    /// Persisted `prod` default read-only lock policy for newly opened **Panes**.
    pub prod_read_only_default: bool,
    pub manual_reconnect_count: u64,
    active_tab_id: TabId,
    tab_alert_pulse_seq: u32,
    focused_pane_id: Option<PaneId>,
    pending_inputs: VecDeque<TickInput>,
    pending_pty_outbound: VecDeque<(PaneId, PtyOutbound)>,
    pending_pane_plugin_cleanup: Vec<PaneId>,
    pending_auth_audits: Vec<(HostId, app_kernel::audit::AuditKind)>,
    pending_adjacent_opens: Vec<AdjacentOpenResult>,
    pending_vault_lock_cleanup: bool,
    tmux_sync_pending: bool,
    last_key_handled: bool,
    last_synced_metrics_collection: Option<(bool, Option<PaneId>)>,
    layout_dirty_since: Option<f64>,
    vault_dirty_since: Option<f64>,
    vard_ssh_config_dirty_since: Option<f64>,
    strict_danger_guard_hosts: HashMap<HostId, bool>,
    highlight_caches: BTreeMap<PaneId, PaneHighlightCache>,
    last_plugin_commands_key: Option<(u64, PluginCommandContext)>,
    plugin_hover_eval_cache: BTreeMap<PaneId, PluginHoverEvalKey>,
    plugin_derive_dirty: bool,
    host_providers_sync_needed: bool,
    last_host_plugin_settings: Option<PluginSettings>,
    last_host_terminal_appearance: Option<TerminalAppearanceSettings>,
    last_host_keybind_overrides: Option<KeybindOverrides>,
    last_host_update_settings: Option<UpdateSettings>,
    last_host_osc52_policy: Option<Osc52ClipboardPolicy>,
    last_host_desktop_notify: Option<bool>,
    last_host_prod_read_only_default: Option<bool>,
    pending_terminal_appearance_sync: bool,
    auto_expect_hosts: HashMap<HostId, bool>,
    bastion_interaction_panes: HashSet<PaneId>,
    post_connect_bastion_panes: HashSet<PaneId>,
    synced_output_line_enabled: BTreeMap<PaneId, bool>,
    synced_osc52_read_allowed: BTreeMap<PaneId, bool>,
    osc7_capable_panes: HashSet<PaneId>,
    pending_cwd_probe: Option<PendingCwdProbe>,
    last_sftp_sync_pane: Option<PaneId>,
    auto_opened_transfer_ids: HashSet<app_kernel::SftpTransferId>,
}

impl AppState {
    pub fn new(pane_id: PaneId) -> Self {
        let layout = WorkspaceLayout::single_pane(TabId(1), pane_id, "Tab 1");
        Self::from_layout(&layout)
    }

    /// Initializes `AppState` from a live or restored [`WorkspaceLayout`], setting background
    /// **Tab** and detached **Pane**s to `visible = false` so they incur zero snapshot polling.
    pub fn from_layout(layout: &WorkspaceLayout) -> Self {
        let visible_set: HashSet<PaneId> = layout.visible_pane_ids().into_iter().collect();
        let mut terminals = BTreeMap::new();
        for pane_id in layout.all_pane_ids() {
            let visible = visible_set.contains(&pane_id);
            let focused = layout.focused_pane_id == Some(pane_id);
            terminals.insert(
                pane_id,
                TerminalSurfaceState::with_initial_state(pane_id, visible, focused),
            );
        }

        Self {
            terminals,
            host_explorer: HostExplorerState::new(),
            sftp: SftpBrowserState::new(),
            sftp_inspector: PaneState::new(372.0).range(280.0, 520.0).collapsed(),
            workspace_layout: layout.clone(),
            tab_drag: TabDragState::default(),
            active_tokens: EnvironmentTokens::for_environment(Environment::Dev, true),
            auth_dialog: AuthDialogState::default(),
            danger_dialog: DangerGuardDialogState::default(),
            plugin_runtime: PluginRuntime::new(PluginRuntimeConfig::default())
                .expect("bundled default Psychoscript plugins must always load"),
            auto_expect_notice: None,
            terminal_notice: None,
            async_toasts: Vec::new(),
            status_toast_resolved: None,
            status_toast_non_loading_since: None,
            status_toast_dismissed: false,
            window_focused: true,
            osc52_clipboard_policy: Osc52ClipboardPolicy::default(),
            desktop_notify_on_command_finish: true,
            pending_osc52_clipboard_read: None,
            transport_state: TransportSessionState::Disconnected,
            last_transport_error: None,
            host_transport_states: BTreeMap::new(),
            host_transport_errors: BTreeMap::new(),
            host_connection_progress: BTreeMap::new(),
            vault_status: VaultStatusProjection {
                lock_state: VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Keyring,
                },
                host_count: 0,
                snippet_count: 0,
                tunnel_count: 0,
                ssh_config_diagnostics: Vec::new(),
                managed_export_enabled: false,
                managed_include_configured: false,
                auto_lock_timeout_secs: None,
                sync_right_drawer_across_tabs: false,
                last_error: None,
            },
            vault_unlock_in_flight: false,
            vault_password_input: RedactedString::default(),
            vault_password_edit: rune::TextEdit::default(),
            metrics_bar: MetricsBarState::new(),
            port_forward: PortForwardState::new(),
            snippets: SnippetsState::new(),
            fleet_results: crate::fleet_view::FleetResultsModel::default(),
            fleet_ui: crate::fleet_view::FleetUiState::default(),
            ai_provider: app_kernel::AiProviderProjection::default(),
            ai_assistant: Box::default(),
            shell_ui: DesktopShellUi::new(),
            audit_view: crate::audit_view::AuditViewState::default(),
            terminal_appearance: TerminalAppearanceSettings::default(),
            keybind_overrides: KeybindOverrides::new(),
            effective_binds: DEFAULT_BINDS.to_vec(),
            update_settings: UpdateSettings::default(),
            update_status: UpdateStatusProjection::default(),
            pending_update_restart: None,
            tab_command_alerts: BTreeMap::new(),
            broadcast_tabs: HashMap::new(),
            pane_locks: HashMap::new(),
            pane_unlock_countdowns: HashMap::new(),
            prod_read_only_default: true,
            manual_reconnect_count: 0,
            active_tab_id: layout.active_tab_id,
            tab_alert_pulse_seq: 0,
            focused_pane_id: layout.focused_pane_id,
            pending_inputs: VecDeque::new(),
            pending_pty_outbound: VecDeque::new(),
            pending_pane_plugin_cleanup: Vec::new(),
            pending_auth_audits: Vec::new(),
            pending_adjacent_opens: Vec::new(),
            pending_vault_lock_cleanup: false,
            tmux_sync_pending: false,
            last_key_handled: false,
            last_synced_metrics_collection: None,
            layout_dirty_since: None,
            vault_dirty_since: None,
            vard_ssh_config_dirty_since: None,
            strict_danger_guard_hosts: HashMap::new(),
            highlight_caches: BTreeMap::new(),
            last_plugin_commands_key: None,
            plugin_hover_eval_cache: BTreeMap::new(),
            plugin_derive_dirty: false,
            host_providers_sync_needed: true,
            last_host_plugin_settings: None,
            last_host_terminal_appearance: None,
            last_host_keybind_overrides: None,
            last_host_update_settings: None,
            last_host_osc52_policy: None,
            last_host_desktop_notify: None,
            last_host_prod_read_only_default: None,
            pending_terminal_appearance_sync: false,
            auto_expect_hosts: HashMap::new(),
            bastion_interaction_panes: HashSet::new(),
            post_connect_bastion_panes: HashSet::new(),
            synced_output_line_enabled: BTreeMap::new(),
            synced_osc52_read_allowed: BTreeMap::new(),
            osc7_capable_panes: HashSet::new(),
            pending_cwd_probe: None,
            last_sftp_sync_pane: layout.focused_pane_id,
            auto_opened_transfer_ids: HashSet::new(),
        }
    }

    /// Replaces the default `PluginRuntime` (e.g. with `--plugin-hot` / `--plugins-dir` config),
    /// preserving any already-synced [`PluginSettings`] from the host without clobbering settings
    /// pre-applied on `plugin_runtime` when no host settings have been synced yet.
    pub fn with_plugin_runtime(mut self, mut plugin_runtime: PluginRuntime) -> Self {
        if let Some(synced) = self.last_host_plugin_settings.clone() {
            plugin_runtime.apply_settings(synced);
        }
        self.plugin_runtime = plugin_runtime;
        self.last_plugin_commands_key = None;
        self.plugin_hover_eval_cache.clear();
        self.host_providers_sync_needed = true;
        self
    }

    /// Applies persisted [`PluginSettings`] into `plugin_runtime` and records the synced snapshot.
    pub fn sync_plugin_settings(&mut self, settings: PluginSettings) {
        self.last_host_plugin_settings = Some(settings.clone());
        self.plugin_runtime.apply_settings(settings);
        self.last_plugin_commands_key = None;
        self.plugin_hover_eval_cache.clear();
        self.host_providers_sync_needed = true;
    }

    /// Enables or disables per-**Host** strict screen-scraping mode on Alternate Screen (`ADR-0004`).
    pub fn set_host_strict_danger_guard(&mut self, host_id: HostId, enabled: bool) {
        self.strict_danger_guard_hosts.insert(host_id, enabled);
    }

    pub fn is_host_strict_danger_guard(&self, host_id: HostId) -> bool {
        self.strict_danger_guard_hosts
            .get(&host_id)
            .copied()
            .unwrap_or(false)
    }

    pub fn strict_danger_guard_override(&self, host_id: HostId) -> Option<bool> {
        self.strict_danger_guard_hosts.get(&host_id).copied()
    }

    /// Explicitly binds or unbinds `auto-expect` rules on a **Host**.
    pub fn set_host_auto_expect(&mut self, host_id: HostId, enabled: bool) {
        self.auto_expect_hosts.insert(host_id, enabled);
    }

    pub fn is_host_auto_expect(&self, host_id: HostId) -> bool {
        self.auto_expect_hosts
            .get(&host_id)
            .copied()
            .unwrap_or(false)
    }

    pub fn auto_expect_override(&self, host_id: HostId) -> Option<bool> {
        self.auto_expect_hosts.get(&host_id).copied()
    }

    /// Marks or clears a **Pane**'s interactive bastion/authentication stage for `auto-expect`.
    pub fn set_pane_bastion_interaction(&mut self, pane_id: PaneId, active: bool) {
        if active {
            self.bastion_interaction_panes.insert(pane_id);
        } else {
            self.bastion_interaction_panes.remove(&pane_id);
            self.post_connect_bastion_panes.remove(&pane_id);
        }
    }

    pub fn is_pane_bastion_interaction(&self, pane_id: PaneId) -> bool {
        self.bastion_interaction_panes.contains(&pane_id)
            || self.post_connect_bastion_panes.contains(&pane_id)
    }

    /// Observable dirty-row `log-highlighter` cache statistics for one **Pane**.
    pub fn highlight_cache_stats(&self, pane_id: PaneId) -> Option<HighlightCacheStats> {
        self.highlight_caches
            .get(&pane_id)
            .map(PaneHighlightCache::stats)
    }

    pub fn active_tab_id(&self) -> TabId {
        self.active_tab_id
    }

    pub fn tab_command_alert(&self, tab_id: TabId) -> Option<&TabCommandAlert> {
        self.tab_command_alerts.get(&tab_id)
    }

    pub fn focused_pane_id(&self) -> Option<PaneId> {
        self.focused_pane_id
    }

    pub fn terminal(&self, pane_id: PaneId) -> Option<&TerminalSurfaceState> {
        self.terminals.get(&pane_id)
    }

    pub fn terminal_mut(&mut self, pane_id: PaneId) -> Option<&mut TerminalSurfaceState> {
        self.terminals.get_mut(&pane_id)
    }

    pub fn focused_terminal(&self) -> Option<&TerminalSurfaceState> {
        self.focused_pane_id.and_then(|id| self.terminals.get(&id))
    }

    pub fn focused_terminal_mut(&mut self) -> Option<&mut TerminalSurfaceState> {
        self.focused_pane_id
            .and_then(|id| self.terminals.get_mut(&id))
    }

    pub fn push_input(&mut self, input: TickInput) {
        self.pending_inputs.push_back(input);
    }

    /// Number of outbound PTY messages currently buffered in the bounded retry queue.
    pub fn pending_pty_outbound_len(&self) -> usize {
        self.pending_pty_outbound.len()
    }

    /// Whether the most recently processed `TickInput::Key` was consumed by either the active
    /// `AuthDialog` or the focused terminal Pane.
    pub fn last_key_handled(&self) -> bool {
        self.last_key_handled
    }

    /// Whether any high-priority security or destructive-confirmation modal is currently open
    /// (`DangerGuardDialog`, `AuthDialog`, `PluginTrustDialog`, `DeleteConfirm`,
    /// `UpdateRestartConfirm`, SFTP `prod` sync delete confirm, or Fleet confirmation).
    pub fn has_security_modal(&self) -> bool {
        self.danger_dialog.is_open()
            || self.auth_dialog.is_open()
            || self.shell_ui.plugin_trust_dialog.is_some()
            || self.shell_ui.delete_confirm.is_some()
            || self.shell_ui.update_restart_confirm.is_some()
            || self.sftp.is_sync_delete_confirm_open()
            || self.fleet_ui.pending_request.is_some()
    }

    /// Whether a security modal or top overlay visually stacked above `auth_dialog` (Overlay 7b)
    /// is open (`update_restart_confirm` 11, `sftp.is_sync_delete_confirm_open` 10b,
    /// `delete_confirm` 10, `context_menu` 9, `danger_dialog` 8, `fleet_ui.pending_request` 7c).
    fn has_modal_above_auth_dialog(&self) -> bool {
        self.shell_ui.update_restart_confirm.is_some()
            || self.sftp.is_sync_delete_confirm_open()
            || self.shell_ui.delete_confirm.is_some()
            || self.shell_ui.context_menu.is_some()
            || self.danger_dialog.is_open()
            || self.fleet_ui.pending_request.is_some()
    }

    /// Whether any shell-level modal (Settings, Vault backup, SSH diagnostics, delete
    /// confirmation, plugin trust approval, or update restart confirmation) is open and must trap
    /// clipboard/IME input.
    pub fn has_shell_blocking_modal(&self) -> bool {
        self.shell_ui.delete_confirm.is_some()
            || self.shell_ui.plugin_trust_dialog.is_some()
            || self.shell_ui.update_restart_confirm.is_some()
            || self.shell_ui.workspace_preset_modal.is_some()
            || self.shell_ui.adjacent_session.is_some()
            || self.shell_ui.client_import.is_open()
            || self.shell_ui.vault_backup.is_open()
            || self.shell_ui.settings_open
            || self.shell_ui.ssh_diag_open
            || self.audit_view.open
    }

    /// Whether an SFTP preview/diff/sync modal is currently blocking terminal input.
    pub fn has_sftp_blocking_modal(&self) -> bool {
        self.sftp.is_sync_delete_confirm_open()
            || self.sftp.is_sync_preview_open()
            || self.sftp.is_preview_modal_open()
            || self.sftp.is_diff_modal_open()
            || self.sftp.is_chmod_modal_open()
    }

    /// Whether any full-screen/top-level modal currently blocks terminal viewport interactions.
    pub fn has_blocking_modal(&self) -> bool {
        self.has_security_modal()
            || self.has_sftp_blocking_modal()
            || self.host_explorer.is_modal_open()
            || self.has_shell_blocking_modal()
    }

    /// Whether `Escape` must bypass native `TextInput` focus in `on_key_capture` so active
    /// confirmation, audit, SFTP, or data-entry modals can always be dismissed cleanly.
    pub fn has_escape_capturing_modal(&self) -> bool {
        self.audit_view.open
            || self.has_security_modal()
            || self.shell_ui.context_menu.is_some()
            || self.has_sftp_blocking_modal()
            || self.shell_ui.workspace_preset_modal.is_some()
            || self.shell_ui.vault_backup.is_open()
            || self.shell_ui.client_import.is_open()
            || self.shell_ui.adjacent_session.is_some()
    }

    /// Whether Phase 2 (`Derive`) has pending UI projection updates invalidated by Phase 3 (`React`).
    pub fn needs_derive(&self) -> bool {
        self.host_explorer.needs_derive()
            || self.snippets.needs_derive()
            || self.plugin_derive_dirty
            || self.host_providers_sync_needed
    }

    /// Returns `true` when PTY writes (keyboard input, paste, **Snippet** broadcast) must be
    /// blocked for `pane_id` at `now_secs` because its read-only lock is engaged and no timed
    /// write unlock is currently active.
    pub fn is_pane_write_locked(&self, pane_id: PaneId, now_secs: f64) -> bool {
        self.pane_locks
            .get(&pane_id)
            .is_some_and(|lock| lock.is_write_locked(now_secs))
    }

    /// Returns `true` when `pane_id` has its read-only lock engaged (even during a timed unlock).
    pub fn is_pane_read_only_locked(&self, pane_id: PaneId) -> bool {
        self.pane_locks
            .get(&pane_id)
            .is_some_and(|lock| lock.locked)
    }

    /// Remaining whole seconds of `pane_id`'s active timed write unlock, if any.
    pub fn pane_write_unlock_remaining(&self, pane_id: PaneId, now_secs: f64) -> Option<u64> {
        self.pane_locks
            .get(&pane_id)
            .and_then(|lock| lock.unlock_remaining_secs(now_secs))
    }

    /// Cached countdown seconds for `pane_id` derived during `Derive`/`React`.
    pub fn pane_unlock_countdown_secs(&self, pane_id: PaneId) -> Option<u64> {
        self.pane_unlock_countdowns.get(&pane_id).copied()
    }

    /// Explicitly sets `pane_id`'s read-only lock state (clearing any timed write unlock).
    pub fn set_pane_read_only_lock(&mut self, pane_id: PaneId, locked: bool) -> bool {
        let next = PaneReadOnlyLock {
            locked,
            timed_unlock_until_secs: None,
        };
        let prev = self.pane_locks.insert(pane_id, next);
        let countdown_changed = self.pane_unlock_countdowns.remove(&pane_id).is_some();
        prev != Some(next) || countdown_changed
    }

    /// Toggles `pane_id`'s effective write lock at `now_secs` (clearing any timed write unlock).
    ///
    /// Clicking the countdown badge while a timed write unlock is active (`is_pane_write_locked ==
    /// false`) re-engages the read-only lock immediately instead of disabling it.
    pub fn toggle_pane_read_only_lock(&mut self, pane_id: PaneId, now_secs: f64) -> bool {
        let next_locked = !self.is_pane_write_locked(pane_id, now_secs);
        self.set_pane_read_only_lock(pane_id, next_locked)
    }

    /// Temporarily allows PTY writes to a locked `pane_id` for `duration_secs`, automatically
    /// re-engaging the read-only lock when the deadline expires.
    pub fn timed_unlock_pane_writes(
        &mut self,
        pane_id: PaneId,
        now_secs: f64,
        duration_secs: u64,
    ) -> bool {
        let Some(lock) = self.pane_locks.get_mut(&pane_id) else {
            return false;
        };
        if !lock.locked || duration_secs == 0 {
            return false;
        }
        let deadline = now_secs + duration_secs as f64;
        lock.timed_unlock_until_secs = Some(deadline);
        self.pane_unlock_countdowns.insert(pane_id, duration_secs);
        true
    }

    /// Deterministically clears expired timed write unlocks during `React`, restoring read-only
    /// lock with zero PTY bytes transmitted.
    pub fn expire_pane_write_unlocks(&mut self, now_secs: f64) -> bool {
        let mut changed = false;
        let mut expired = Vec::new();
        for (&pane_id, lock) in &mut self.pane_locks {
            if let Some(until) = lock.timed_unlock_until_secs
                && now_secs >= until
            {
                lock.timed_unlock_until_secs = None;
                expired.push(pane_id);
                changed = true;
            }
        }
        for pane_id in expired {
            self.pane_unlock_countdowns.remove(&pane_id);
        }
        changed
    }

    /// Seconds until the next timed write unlock countdown/expiry boundary, used to schedule a
    /// bounded `Tx::wake_after` poll without busy spinning.
    pub fn next_timed_unlock_wake_secs(&self, now_secs: f64) -> Option<f64> {
        self.pane_locks
            .values()
            .filter_map(|lock| lock.timed_unlock_until_secs)
            .filter(|until| *until > now_secs)
            .map(|until| until - now_secs)
            .min_by(f64::total_cmp)
    }

    /// Seconds until a scheduled post-Enter terminal CWD probe becomes due, used to schedule a
    /// bounded `Tx::wake_after` wakeup without busy spinning.
    pub fn next_pending_cwd_probe_wake_secs(&self, now_secs: f64) -> Option<f64> {
        self.pending_cwd_probe
            .map(|probe| (probe.due_secs - now_secs).max(0.01))
    }

    /// Creates or updates a keyed async Toast in place so the exact same Toast instance
    /// transitions smoothly between `Loading` (persistent) and `Success`/`Error` (auto-dismiss).
    pub fn upsert_async_toast(
        &mut self,
        slot: &'static str,
        key: &'static str,
        tone: ToastTone,
        badge: impl Into<String>,
        message: impl Into<String>,
        now_secs: f64,
    ) {
        let settled_at_secs = if tone == ToastTone::Loading {
            None
        } else {
            Some(now_secs)
        };
        let badge = badge.into();
        let message = message.into();
        if let Some(existing) = self.async_toasts.iter_mut().find(|e| e.slot == slot) {
            existing.key = key;
            existing.tone = tone;
            existing.badge = badge;
            existing.message = message;
            existing.settled_at_secs = settled_at_secs;
            return;
        }
        self.async_toasts.push(AsyncToastEntry {
            slot,
            key,
            tone,
            badge,
            message,
            settled_at_secs,
        });
    }

    /// Dismisses a keyed async Toast slot (used by the Toast close button).
    pub fn dismiss_async_toast(&mut self, slot: &str) -> bool {
        let before = self.async_toasts.len();
        self.async_toasts.retain(|entry| entry.slot != slot);
        self.async_toasts.len() != before
    }

    /// Seconds until the earliest auto-dismissing Toast expires (`Loading` toasts stay resident
    /// until transitioned to `Success`/`Error` or dismissed).
    pub fn next_terminal_notice_wake_secs(&self, now_secs: f64) -> Option<f64> {
        let mut min_rem: Option<f64> = None;
        let mut consider = |created_at: f64| {
            let rem = (TERMINAL_NOTICE_LIFETIME_SECS - (now_secs - created_at)).max(0.05);
            min_rem = Some(match min_rem {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        };
        if let Some(notice) = self.terminal_notice.as_ref()
            && notice.tone != TerminalNoticeTone::Loading
        {
            consider(notice.created_at_secs);
        }
        for toast in &self.async_toasts {
            if toast.tone != ToastTone::Loading
                && let Some(settled_at) = toast.settled_at_secs
            {
                consider(settled_at);
            }
        }
        if let Some(rec) = self.shell_ui.recording_toast.as_ref() {
            consider(rec.created_at_secs());
        }
        if let Some(ae) = self.auto_expect_notice.as_ref() {
            consider(ae.triggered_at_secs);
        }
        if let Some(resolved) = self.status_toast_resolved.as_ref() {
            consider(resolved.created_at_secs);
        }
        if let Some(since) = self.status_toast_non_loading_since
            && !self.status_toast_dismissed
        {
            consider(since);
        }
        min_rem
    }

    /// Bounded wakeup cadence while any **Host** is playing its initial SSH connection or
    /// reconnect progress animation so elapsed timers and choreographed step transitions stay
    /// crisp without busy-spinning.
    pub fn next_connecting_elapsed_wake_secs(&self, now_secs: f64) -> Option<f64> {
        let mut min_wake: Option<f64> = None;
        for progress in self.host_connection_progress.values() {
            if let Some(w) = progress.next_wake_secs(now_secs) {
                min_wake = Some(min_wake.map_or(w, |cur| cur.min(w)));
            }
        }
        min_wake
    }

    /// Initializes or resets live connection progress for `host_id` so the in-pane connection
    /// status animation renders during initial SSH connection (skipping animation on subsequent
    /// multiplexed tab opens for an already-connected host).
    pub fn begin_host_connection_progress(
        &mut self,
        host_id: HostId,
        endpoint: String,
        jump_label: Option<String>,
        auth_hint: String,
        now_secs: f64,
    ) {
        let has_ever_connected = self
            .host_connection_progress
            .get(&host_id)
            .is_some_and(|p| p.has_ever_connected);
        let mut progress = HostConnectionProgress {
            started_at_secs: now_secs,
            finished_at_secs: None,
            step: LiveConnectStep::Dialing,
            display_step: LiveConnectStep::Dialing,
            display_step_entered_at_secs: now_secs,
            reveal_animation_active: !has_ever_connected,
            showing_failed_card: false,
            failed_step: None,
            endpoint: endpoint.clone(),
            jump_label: jump_label.clone(),
            auth_hint: auth_hint.clone(),
            log_lines: Vec::new(),
            has_ever_connected,
        };
        if let Some(jump) = jump_label.as_deref() {
            progress.push_log(now_secs, format!("正在通过 {jump} 连接 {endpoint} ..."));
        } else {
            progress.push_log(now_secs, format!("正在建立到 {endpoint} 的 SSH 连接..."));
        }
        self.host_connection_progress.insert(host_id, progress);
    }

    /// Returns `true` when `pane_id` should display the in-pane SSH connection progress/failure
    /// view in place of its terminal viewport (during initial connect, explicit reconnect, failure
    /// recovery, or explicit headless design scenes).
    pub fn pane_shows_connection_canvas(
        &self,
        pane_id: PaneId,
        summary: &app_kernel::PaneSummary,
    ) -> bool {
        if self.focused_pane_id == Some(pane_id)
            && self.shell_ui.connection_stage.as_ref().is_some_and(|s| {
                matches!(
                    s,
                    crate::ui_overlays::ConnectionUiStage::Connecting { .. }
                        | crate::ui_overlays::ConnectionUiStage::Failed { .. }
                )
            })
        {
            return true;
        }
        if summary.is_local_transport() {
            return false;
        }
        if let Some(progress) = self.host_connection_progress.get(&summary.host_id)
            && (progress.reveal_animation_active || progress.showing_failed_card)
        {
            return true;
        }
        if summary.connected {
            return false;
        }
        let has_ever_connected = self
            .host_connection_progress
            .get(&summary.host_id)
            .is_some_and(|p| p.has_ever_connected);
        if has_ever_connected {
            return false;
        }
        let has_active_initial_progress = self
            .host_connection_progress
            .get(&summary.host_id)
            .is_some_and(|p| !p.has_ever_connected);
        let in_connecting_or_failed_state = matches!(
            self.host_transport_states.get(&summary.host_id),
            Some(TransportSessionState::Connecting | TransportSessionState::Disconnected)
        );
        has_active_initial_progress || in_connecting_or_failed_state
    }

    /// Total backpressure drop counter aggregated across all live **Pane**s.
    pub fn total_backpressure_drops(&self) -> u64 {
        self.terminals
            .values()
            .map(TerminalSurfaceState::backpressure_drops)
            .sum()
    }

    /// Returns `true` when interactive multi-**Pane** broadcast mode is active on `tab_id`.
    pub fn is_tab_broadcast_active(&self, tab_id: TabId) -> bool {
        self.broadcast_tabs.contains_key(&tab_id)
    }

    /// Returns live selected broadcast target **Panes** in deterministic layout order for `tab_id`.
    pub fn broadcast_targets_for_tab(&self, tab_id: TabId) -> Vec<PaneId> {
        let Some(selected) = self.broadcast_tabs.get(&tab_id) else {
            return Vec::new();
        };
        let Some(tab) = self.workspace_layout.tabs.iter().find(|t| t.id == tab_id) else {
            return Vec::new();
        };
        tab.pane_ids()
            .into_iter()
            .filter(|pid| selected.contains(pid))
            .collect()
    }

    /// Returns the active **Tab**'s broadcast target **Panes** when broadcast mode is enabled and
    /// at least one target **Pane** is selected.
    pub fn active_broadcast_targets(&self) -> Option<Vec<PaneId>> {
        if !self.is_tab_broadcast_active(self.active_tab_id) {
            return None;
        }
        let targets = self.broadcast_targets_for_tab(self.active_tab_id);
        (!targets.is_empty()).then_some(targets)
    }

    /// Toggles interactive broadcast mode on the active **Tab**. Enabling selects all live
    /// **Panes** in the active **Tab** by default.
    pub fn toggle_active_tab_broadcast(&mut self) -> (bool, usize) {
        let tab_id = self.active_tab_id;
        if self.broadcast_tabs.remove(&tab_id).is_some() {
            return (false, 0);
        }
        let pane_ids: std::collections::BTreeSet<PaneId> = self
            .workspace_layout
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .map(|t| t.pane_ids().into_iter().collect())
            .unwrap_or_default();
        if pane_ids.is_empty() {
            return (false, 0);
        }
        let count = pane_ids.len();
        self.broadcast_tabs.insert(tab_id, pane_ids);
        (true, count)
    }

    /// Includes or excludes `pane_id` in the active **Tab**'s broadcast target set.
    pub fn set_broadcast_pane_target(&mut self, pane_id: PaneId, enabled: bool) -> (bool, usize) {
        let tab_id = self.active_tab_id;
        let belongs_to_tab = self
            .workspace_layout
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .is_some_and(|t| t.pane_ids().contains(&pane_id));
        if !belongs_to_tab {
            let count = self.broadcast_targets_for_tab(tab_id).len();
            return (self.is_tab_broadcast_active(tab_id), count);
        }
        let targets = self.broadcast_tabs.entry(tab_id).or_default();
        if enabled {
            targets.insert(pane_id);
        } else {
            targets.remove(&pane_id);
        }
        (true, targets.len())
    }

    /// Selects or clears all **Panes** in the active **Tab** while broadcast mode is active.
    pub fn set_broadcast_all_panes_in_active_tab(&mut self, enabled: bool) -> (bool, usize) {
        let tab_id = self.active_tab_id;
        if !enabled {
            if let Some(targets) = self.broadcast_tabs.get_mut(&tab_id) {
                targets.clear();
            }
            return (self.is_tab_broadcast_active(tab_id), 0);
        }
        let pane_ids: std::collections::BTreeSet<PaneId> = self
            .workspace_layout
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .map(|t| t.pane_ids().into_iter().collect())
            .unwrap_or_default();
        let count = pane_ids.len();
        self.broadcast_tabs.insert(tab_id, pane_ids);
        (true, count)
    }

    fn prune_broadcast_state(&mut self) {
        let live_tabs: HashMap<TabId, std::collections::BTreeSet<PaneId>> = self
            .workspace_layout
            .tabs
            .iter()
            .map(|t| (t.id, t.pane_ids().into_iter().collect()))
            .collect();
        self.broadcast_tabs.retain(|tab_id, targets| {
            let Some(live_panes) = live_tabs.get(tab_id) else {
                return false;
            };
            targets.retain(|pid| live_panes.contains(pid));
            !live_panes.is_empty()
        });
    }
}

/// Executes one complete unidirectional 4-phase tick and returns `true` if any visible state changed.
pub fn run_tick(state: &mut AppState, host: &mut dyn TickHost, frame: &FrameCtx) -> bool {
    let mut changed = false;
    changed |= phase_ingest(state, host, frame);
    changed |= phase_derive(state, host, frame);
    changed |= phase_react(state, host, frame);
    phase_persist(state, host, frame);
    changed
}

/// Phase 1 (`Ingest`): non-blocking drain of cross-thread facts and dirty-gated snapshot swap.
pub fn phase_ingest(state: &mut AppState, host: &mut dyn TickHost, frame: &FrameCtx) -> bool {
    let mut changed = false;

    // Reconcile Vault lock state FIRST so same-tick auto-locks and locked ticks immediately
    // gate every subsequent cross-thread drain (SFTP, extracts, AI outputs, auth challenges,
    // tmux control, Fleet results, and adjacent opens) against post-lock state resurrection.
    changed |= host.ingest_vault(frame.now_secs);
    let latest_vault = host.vault_status();
    if state.vault_status != latest_vault {
        let locked_transition =
            state.vault_status.lock_state.is_unlocked() && !latest_vault.lock_state.is_unlocked();
        let unlocked_transition =
            !state.vault_status.lock_state.is_unlocked() && latest_vault.lock_state.is_unlocked();
        if locked_transition {
            state.pending_vault_lock_cleanup = true;
            reset_ui_on_vault_lock(state);
        } else if !latest_vault.lock_state.is_unlocked() {
            state.vault_dirty_since = None;
        }
        if unlocked_transition {
            state.tmux_sync_pending = true;
        }
        state.vault_status = latest_vault;
        changed = true;
    }
    let vault_unlocked = state.vault_status.lock_state.is_unlocked();

    for surface in state.terminals.values_mut() {
        changed |= surface.ingest(host);
    }

    // Apply newly ingested OSC 7 CWD transitions (and OSC 0/2 title CWD fallbacks for non-OSC-7
    // servers) immediately into WorkspaceHost metadata so Phase 2 (`Derive`) observes same-frame
    // directory changes for SFTP auto-follow.
    changed |= flush_ingested_cwd_updates(state, host);

    // Non-blocking drain of SFTP directory listings, transfer progress, and error events.
    // While locked, drain and discard late backend events so SFTP UI state is never repopulated.
    if vault_unlocked {
        changed |= state.sftp.ingest(host);
        let active_ids: HashSet<app_kernel::SftpTransferId> = state
            .sftp
            .active_transfers()
            .into_iter()
            .filter(|item| item.status.is_active())
            .map(|item| item.id)
            .collect();
        state
            .auto_opened_transfer_ids
            .retain(|id| active_ids.contains(id));
        let mut newly_active_transfer = false;
        for id in active_ids {
            if state.auto_opened_transfer_ids.insert(id) {
                newly_active_transfer = true;
            }
        }
        if newly_active_transfer {
            state.shell_ui.metrics_popover_open = false;
            state.shell_ui.transfer_popover_open = true;
            changed = true;
        }
        // Apply any probed terminal CWD updates immediately before Phase 2 (`Derive`) so
        // `PaneSummary.cwd` matches `SftpBrowserState::observed_pane_cwd` on the same tick
        // without marking the pane as OSC 7 capable.
        changed |= flush_probed_cwd_updates(host);
    } else {
        let _ = host.drain_sftp_events();
    }

    // Non-blocking drain of local audit log queries, exports, recording lists, and .cast frames.
    changed |= state.audit_view.poll();

    for outcome in host.drain_client_import_outcomes() {
        if vault_unlocked && state.shell_ui.client_import.complete_outcome(outcome) {
            let aliases: HashSet<String> = host
                .host_summaries()
                .into_iter()
                .map(|summary| summary.alias.to_ascii_lowercase())
                .collect();
            state.shell_ui.client_import.set_existing_aliases(aliases);
            changed = true;
        }
    }

    for (pane_id, purpose, text) in host.drain_completed_extracts() {
        if !vault_unlocked || text.is_empty() {
            continue;
        }
        match purpose {
            SelectionExtractPurpose::Clipboard => {
                TerminalHost::emit_event(host, AppEvent::ClipboardCopyReady { pane_id, text });
            }
            SelectionExtractPurpose::SearchInFind => {
                state
                    .pending_inputs
                    .push_back(TickInput::Command(AppCommand::FocusPane(pane_id)));
                state.pending_inputs.push_back(TickInput::PaneFind {
                    pane_id,
                    action: TerminalFindAction::SearchText(text),
                });
            }
            SelectionExtractPurpose::SaveAsSnippet => {
                state
                    .pending_inputs
                    .push_back(TickInput::SaveSelectionAsSnippet { text });
            }
            SelectionExtractPurpose::AiExplain
            | SelectionExtractPurpose::AiFix
            | SelectionExtractPurpose::AiAttachToAssistant => {
                state
                    .pending_inputs
                    .push_back(TickInput::AiSelectionExtracted {
                        pane_id,
                        purpose,
                        text,
                    });
            }
        }
        changed = true;
    }

    // Non-blocking drain of AI-context last-command-output replies (never touches clipboard).
    for (pane_id, output) in host.drain_ai_last_command_outputs() {
        if !vault_unlocked {
            continue;
        }
        match output {
            Some(text) if !text.trim().is_empty() => {
                let bounded = text
                    .chars()
                    .take(app_kernel::MAX_AI_MESSAGE_CHARS)
                    .collect::<String>();
                state
                    .ai_assistant
                    .last_command_outputs
                    .insert(pane_id, bounded);
            }
            _ => {
                state.ai_assistant.last_command_outputs.remove(&pane_id);
            }
        }
        changed = true;
    }

    // Non-blocking drain of streaming AI worker events (drawer + inline selection popover).
    for event in host.drain_ai_events() {
        if vault_unlocked {
            changed |= apply_ai_chat_event(state, event);
        }
    }

    if let Some(modal) = state.shell_ui.adjacent_session.as_mut() {
        changed |= modal.poll_discovery();
    }
    if let Some(export) = state.fleet_ui.export.as_ref()
        && let Ok(result) = export.rx.try_recv()
    {
        state.fleet_ui.notice = Some(match result {
            Ok(path) => format!("已导出批量执行报告：{}", path.display()),
            Err(err) => format!("批量执行报告导出失败：{err}"),
        });
        state.fleet_ui.export = None;
        changed = true;
    }

    for (pane_id, output) in host.drain_completed_last_command_outputs() {
        if !vault_unlocked {
            continue;
        }
        match output {
            Some(text) if !text.is_empty() => {
                let bytes = text.len();
                TerminalHost::emit_event(host, AppEvent::ClipboardCopyReady { pane_id, text });
                TerminalHost::emit_event(
                    host,
                    AppEvent::LastCommandOutputCopied { pane_id, bytes },
                );
                state.terminal_notice = Some(TerminalErgonomicsNotice {
                    pane_id,
                    tone: TerminalNoticeTone::Info,
                    badge: "命令输出".to_owned(),
                    message: "已复制上一条命令输出".to_owned(),
                    created_at_secs: frame.now_secs,
                });
            }
            _ => {
                TerminalHost::emit_event(host, AppEvent::LastCommandOutputUnavailable { pane_id });
                state.terminal_notice = Some(TerminalErgonomicsNotice {
                    pane_id,
                    tone: TerminalNoticeTone::Info,
                    badge: "命令输出".to_owned(),
                    message: "当前窗格暂无可复制的命令输出".to_owned(),
                    created_at_secs: frame.now_secs,
                });
            }
        }
        changed = true;
    }

    for challenge in host.drain_auth_challenges() {
        if state.vault_status.lock_state.is_unlocked() {
            let challenge_host_id = challenge.host_id;
            let challenge_msg = match &challenge.kind {
                ssh_core::AuthChallengeKind::HostKeyTofu { .. }
                | ssh_core::AuthChallengeKind::HostKeyMismatch { .. } => "正在校验远端主机指纹...",
                ssh_core::AuthChallengeKind::Passphrase { .. } => "等待输入私钥口令...",
                ssh_core::AuthChallengeKind::KeyboardInteractive { .. } => "等待交互式身份验证...",
                ssh_core::AuthChallengeKind::Totp => "等待动态验证码 (TOTP)...",
                ssh_core::AuthChallengeKind::Fido2Touch { .. } => "等待硬件安全密钥触碰确认...",
                ssh_core::AuthChallengeKind::Fido2Pin { .. } => "等待输入硬件安全密钥 PIN...",
                _ => "等待身份验证确认...",
            };
            if let Some(progress) = state.host_connection_progress.get_mut(&challenge_host_id)
                && (progress.reveal_animation_active || !progress.has_ever_connected)
            {
                progress.advance_backend_step(LiveConnectStep::Authenticating);
                progress.push_log(frame.now_secs, challenge_msg);
            }
            changed |= state.auth_dialog.enqueue(challenge);
        } else {
            let _ = challenge.reply.send(ssh_core::AuthResponse::Reject);
        }
    }
    let expired_auth_audits = state.auth_dialog.purge_closed();
    if !expired_auth_audits.is_empty() {
        state.pending_auth_audits.extend(expired_auth_audits);
        changed = true;
    }

    let ssh_target_pane = state
        .focused_pane_id
        .or_else(|| state.terminals.keys().next().copied())
        .unwrap_or(PaneId(1));
    for event in host.drain_ssh_events() {
        changed = true;
        // A replacement channel can reuse its PaneId. Resync the fresh worker and
        // discard any authorization for the old channel, even within one tick.
        let session_change = match &event {
            SshEvent::ChannelOpened { host_id, pane_id }
            | SshEvent::ChannelClosed {
                host_id, pane_id, ..
            } => Some((*host_id, *pane_id)),
            SshEvent::TransportReconnected { host_id, .. }
            | SshEvent::StateChanged { host_id, .. } => Some((*host_id, None)),
            SshEvent::Error { .. } => None,
        };
        if let Some((host_id, pane_id)) = session_change {
            if state
                .pending_osc52_clipboard_read
                .is_some_and(|r| r.host == host_id && pane_id.is_none_or(|id| id == r.pane))
            {
                state.cancel_consent();
            }
            if let Some(pane_id) = pane_id {
                state.synced_osc52_read_allowed.remove(&pane_id);
            } else {
                state
                    .synced_osc52_read_allowed
                    .retain(|id, _| host.pane_summary(*id).is_some_and(|p| p.host_id != host_id));
            }
        }
        match event {
            SshEvent::StateChanged {
                host_id,
                state: next_state,
            } => {
                let prev_state = state.host_transport_states.insert(host_id, next_state);
                if matches!(next_state, TransportSessionState::Reconnecting { .. }) {
                    host.on_host_reconnecting(host_id);
                }
                host.set_host_connected(
                    host_id,
                    ssh_target_pane,
                    next_state == TransportSessionState::Connected,
                );
                match next_state {
                    TransportSessionState::Connecting => {
                        if let Some(progress) = state.host_connection_progress.get_mut(&host_id)
                            && (progress.reveal_animation_active || !progress.has_ever_connected)
                            && progress.step == LiveConnectStep::Failed
                        {
                            progress.step = LiveConnectStep::Dialing;
                        }
                    }
                    TransportSessionState::Connected => {
                        state.host_transport_errors.remove(&host_id);
                        if let Some(progress) = state.host_connection_progress.get_mut(&host_id) {
                            if progress.reveal_animation_active || !progress.has_ever_connected {
                                progress.advance_backend_step(LiveConnectStep::OpeningPty);
                                if progress.display_step.rank()
                                    >= LiveConnectStep::OpeningPty.rank()
                                {
                                    progress.push_log(
                                        frame.now_secs,
                                        "传输通道已建立，正在分配远程终端...",
                                    );
                                }
                            }
                            progress.has_ever_connected = true;
                        }
                        if vault_unlocked && prev_state != Some(TransportSessionState::Connected) {
                            arm_post_connect_bastion_for_host(
                                state,
                                host,
                                host_id,
                                ssh_target_pane,
                            );
                        }
                    }
                    TransportSessionState::Disconnected => {
                        if let Some(progress) = state.host_connection_progress.get_mut(&host_id)
                            && (progress.reveal_animation_active || !progress.has_ever_connected)
                        {
                            progress.mark_failed(frame.now_secs);
                            progress.push_log(frame.now_secs, "连接已中断");
                        }
                    }
                    TransportSessionState::Reconnecting { .. } => {}
                }
            }
            SshEvent::Error { host_id, message } => {
                if vault_unlocked {
                    let localized = ssh_core::localize_ssh_error_message(&message);
                    if let Some(progress) = state.host_connection_progress.get_mut(&host_id)
                        && (progress.reveal_animation_active || !progress.has_ever_connected)
                    {
                        progress.mark_failed(frame.now_secs);
                        progress.push_log(frame.now_secs, format!("错误：{localized}"));
                    }
                    state.host_transport_errors.insert(host_id, message);
                }
            }
            SshEvent::ChannelOpened { host_id, pane_id } => {
                state
                    .host_transport_states
                    .insert(host_id, TransportSessionState::Connected);
                state.host_transport_errors.remove(&host_id);
                if let Some(progress) = state.host_connection_progress.get_mut(&host_id) {
                    progress.mark_backend_connected(frame.now_secs);
                }
                if let Some(pid) = pane_id {
                    host.set_pane_connected(pid, true);
                    if vault_unlocked {
                        state.post_connect_bastion_panes.insert(pid);
                    }
                } else {
                    host.set_host_connected(host_id, ssh_target_pane, true);
                    if vault_unlocked {
                        arm_post_connect_bastion_for_host(state, host, host_id, ssh_target_pane);
                    }
                }
            }
            SshEvent::ChannelClosed {
                host_id, pane_id, ..
            } => {
                if let Some(pid) = pane_id {
                    host.set_pane_connected(pid, false);
                    state.post_connect_bastion_panes.remove(&pid);
                } else {
                    host.set_host_connected(host_id, ssh_target_pane, false);
                    disarm_post_connect_bastion_for_host(state, host, host_id, ssh_target_pane);
                }
            }
            SshEvent::TransportReconnected {
                host_id,
                transport_key,
                session_id: _,
                attempts,
            } => {
                state
                    .host_transport_states
                    .insert(host_id, TransportSessionState::Connected);
                state.host_transport_errors.remove(&host_id);
                if let Some(progress) = state.host_connection_progress.get_mut(&host_id) {
                    progress.mark_backend_connected(frame.now_secs);
                }
                host.set_host_connected(host_id, ssh_target_pane, true);
                if vault_unlocked {
                    arm_post_connect_bastion_for_host(state, host, host_id, ssh_target_pane);
                    host.on_transport_reconnected(host_id, &transport_key);
                    TerminalHost::emit_event(host, AppEvent::HostReconnected { host_id, attempts });
                }
            }
        }
    }
    // OS sleep/wake and network/VPN route changes: only probe/reconnect active pooled Transport
    // Sessions while the Vault is unlocked (prevents locked-state reconnect probes from auto-denying
    // auth challenges and exhausting retry budgets).
    if vault_unlocked && !host.drain_network_recovery_events().is_empty() {
        changed = true;
    }

    // Native Tab/Pane sync from remote `tmux -CC` control-mode notifications: only mutate host
    // layout/panes while the Vault is unlocked; unlock transition sets `tmux_sync_pending = true`
    // so `React` reconciles workspace state cleanly.
    if vault_unlocked && host.ingest_tmux_control() {
        state.tmux_sync_pending = true;
        changed = true;
    }
    for (pane_id, dropped_chunks) in host.drain_tmux_backpressure_drops() {
        if !vault_unlocked || dropped_chunks == 0 {
            continue;
        }
        if let Some(surface) = state.terminals.get_mut(&pane_id) {
            surface.record_backpressure_drops(dropped_chunks);
        }
        state.terminal_notice = Some(TerminalErgonomicsNotice {
            pane_id,
            tone: TerminalNoticeTone::Warning,
            badge: "输出背压".to_owned(),
            message: "该窗格输出速率超过渲染上限，已省略部分积压输出以保持界面流畅".to_owned(),
            created_at_secs: frame.now_secs,
        });
        changed = true;
    }

    for progress in state.host_connection_progress.values_mut() {
        if progress.advance_animation(frame.now_secs) {
            changed = true;
        }
    }

    changed |= sync_focused_transport_status(state, host, frame.now_secs);

    if let Some(reply) = host.poll_vault_sync()
        && vault_unlocked
    {
        state.shell_ui.vault_security.sync.complete(reply);
        if let Some(err) = state.shell_ui.vault_security.sync.error.clone() {
            state.upsert_async_toast(
                ASYNC_TOAST_VAULT_SYNC_SLOT,
                ASYNC_TOAST_VAULT_SYNC_KEY,
                ToastTone::Error,
                "凭据库同步",
                err,
                frame.now_secs,
            );
        } else {
            let ok_msg = state
                .shell_ui
                .vault_security
                .sync
                .notice
                .clone()
                .unwrap_or_else(|| "凭据库同步完成".to_owned());
            state.upsert_async_toast(
                ASYNC_TOAST_VAULT_SYNC_SLOT,
                ASYNC_TOAST_VAULT_SYNC_KEY,
                ToastTone::Success,
                "凭据库同步",
                ok_msg,
                frame.now_secs,
            );
        }
        changed = true;
    }
    if vault_unlocked {
        state.shell_ui.vault_security.sync.last = host.last_vault_sync();
    }
    if vault_unlocked
        && !state.shell_ui.vault_security.sync.target_hydrated
        && let Some(saved_target) = host.sync_target_settings()
    {
        state
            .shell_ui
            .vault_security
            .sync
            .hydrate_target(&saved_target);
        changed = true;
    }
    let editor = state.host_explorer.editor_mut();
    let (identity, explicit) = if editor.open
        && matches!(
            editor.auth_mode,
            app_kernel::HostAuthMode::PrivateKey | app_kernel::HostAuthMode::Fido2
        ) {
        (
            editor.identity_file.as_str(),
            editor.certificate_file.as_str(),
        )
    } else {
        ("", "")
    };
    let preview = host.certificate_preview(identity, explicit, frame.now_secs);
    if editor.certificate_preview != preview {
        editor.certificate_preview = preview;
        changed = true;
    }
    // Drain Fleet and background container/serial open results gated on Vault lock state so an
    // auto-lock immediately discards pending backend handles without creating orphaned Tabs,
    // PaneRuntimes, or `.cast` recordings.
    for result in host.drain_fleet_results() {
        if vault_unlocked {
            state.fleet_results.apply_result(result.clone());
            TerminalHost::emit_event(host, AppEvent::FleetResultReady { result });
            changed = true;
        }
    }
    let adjacent_opens = host.drain_adjacent_open_results();
    if !adjacent_opens.is_empty() && vault_unlocked {
        state.pending_adjacent_opens.extend(adjacent_opens);
        changed = true;
    }
    let unlock_in_flight = host.vault_unlock_in_flight();
    if state.vault_unlock_in_flight != unlock_in_flight {
        state.vault_unlock_in_flight = unlock_in_flight;
        changed = true;
    }
    if state.shell_ui.vault_security.in_flight && !host.vault_envelope_switch_in_flight() {
        state.shell_ui.vault_security.in_flight = false;
        let completed = state.shell_ui.vault_security.pending_op.take();
        state.shell_ui.vault_security.clear_sensitive_inputs();
        if let Some(err) = state.vault_status.last_error.clone() {
            state.shell_ui.vault_security.validation_error = Some(err.clone());
            state.shell_ui.vault_security.status_notice = None;
            state.upsert_async_toast(
                ASYNC_TOAST_VAULT_SECURITY_SLOT,
                ASYNC_TOAST_VAULT_SECURITY_KEY,
                ToastTone::Error,
                "安全设置",
                err,
                frame.now_secs,
            );
        } else {
            state.shell_ui.vault_security.validation_error = None;
            let notice = completed.map(|op| {
                match op {
                    crate::ui_overlays::VaultSecurityPendingOp::EnablePassword => {
                        "已启用主密码保护"
                    }
                    crate::ui_overlays::VaultSecurityPendingOp::ChangePassword => "主密码已更新",
                    crate::ui_overlays::VaultSecurityPendingOp::DisablePassword => {
                        "已停用主密码并切换回系统钥匙串"
                    }
                }
                .to_owned()
            });
            if let Some(msg) = notice.clone() {
                state.upsert_async_toast(
                    ASYNC_TOAST_VAULT_SECURITY_SLOT,
                    ASYNC_TOAST_VAULT_SECURITY_KEY,
                    ToastTone::Success,
                    "安全设置",
                    msg,
                    frame.now_secs,
                );
            }
            state.shell_ui.vault_security.status_notice = notice;
        }
        changed = true;
    }
    if state.shell_ui.vault_backup.in_flight && !host.vault_backup_in_flight() {
        state.shell_ui.vault_backup.in_flight = false;
        let completed = state.shell_ui.vault_backup.pending_op.take();
        state.shell_ui.vault_backup.clear_sensitive_inputs();
        if let Some(err) = host.vault_last_backup_error() {
            state.shell_ui.vault_backup.error = Some(err.clone());
            state.upsert_async_toast(
                ASYNC_TOAST_VAULT_BACKUP_SLOT,
                ASYNC_TOAST_VAULT_BACKUP_KEY,
                ToastTone::Error,
                "凭据库备份",
                err,
                frame.now_secs,
            );
        } else if let Some(op) = completed {
            let notice = match op {
                crate::ui_overlays::VaultBackupPendingOp::Export { path } => {
                    format!("已导出加密备份：{path}")
                }
                crate::ui_overlays::VaultBackupPendingOp::Import { mode } => {
                    let count = state.vault_status.host_count;
                    match mode {
                        app_kernel::BackupImportMode::Merge => {
                            format!("已合并备份记录，当前凭据库共 {count} 台主机。")
                        }
                        app_kernel::BackupImportMode::Replace => {
                            format!("已替换并恢复凭据库，当前共 {count} 台主机。")
                        }
                    }
                }
            };
            state.upsert_async_toast(
                ASYNC_TOAST_VAULT_BACKUP_SLOT,
                ASYNC_TOAST_VAULT_BACKUP_KEY,
                ToastTone::Success,
                "凭据库备份",
                notice.clone(),
                frame.now_secs,
            );
            state.shell_ui.vault_backup.close();
            state.shell_ui.vault_security.backup_error = None;
            state.shell_ui.vault_security.backup_notice = Some(notice);
        }
        changed = true;
    }

    // Sync non-blocking SSH Key Manager, known_hosts, metrics, and port-forward projections only
    // while the Vault is unlocked; while locked, drain and discard backend queues so locked UI
    // state is never repopulated.
    if vault_unlocked {
        let host_keys = host.ssh_keys();
        if state.shell_ui.ssh_key_manager.keys != host_keys {
            state.shell_ui.ssh_key_manager.keys = host_keys;
            changed = true;
        }
        let host_known_hosts = host.known_hosts();
        if state.shell_ui.ssh_key_manager.known_hosts != host_known_hosts {
            state.shell_ui.ssh_key_manager.known_hosts = host_known_hosts;
            changed = true;
        }
        let keygen_in_flight = host.ssh_keygen_in_flight();
        if state.shell_ui.ssh_key_manager.keygen_in_flight != keygen_in_flight {
            state.shell_ui.ssh_key_manager.keygen_in_flight = keygen_in_flight;
            if keygen_in_flight {
                state.upsert_async_toast(
                    ASYNC_TOAST_SSH_KEYGEN_SLOT,
                    ASYNC_TOAST_SSH_KEYGEN_KEY,
                    ToastTone::Loading,
                    "生成密钥",
                    "正在生成 Ed25519 SSH 密钥对...",
                    frame.now_secs,
                );
            } else {
                state.shell_ui.ssh_key_manager.clear_sensitive_inputs();
                if let Some(err) = host.last_ssh_key_error() {
                    state.upsert_async_toast(
                        ASYNC_TOAST_SSH_KEYGEN_SLOT,
                        ASYNC_TOAST_SSH_KEYGEN_KEY,
                        ToastTone::Error,
                        "生成密钥",
                        err,
                        frame.now_secs,
                    );
                } else {
                    let msg = host
                        .last_ssh_key_notice()
                        .unwrap_or_else(|| "SSH 密钥对已生成".to_owned());
                    state.upsert_async_toast(
                        ASYNC_TOAST_SSH_KEYGEN_SLOT,
                        ASYNC_TOAST_SSH_KEYGEN_KEY,
                        ToastTone::Success,
                        "生成密钥",
                        msg,
                        frame.now_secs,
                    );
                }
            }
            changed = true;
        }
        let deploy_in_flight = host.ssh_key_deploy_in_flight();
        if state.shell_ui.ssh_key_manager.deploy_in_flight != deploy_in_flight {
            state.shell_ui.ssh_key_manager.deploy_in_flight = deploy_in_flight;
            if deploy_in_flight {
                state.upsert_async_toast(
                    ASYNC_TOAST_SSH_DEPLOY_SLOT,
                    ASYNC_TOAST_SSH_DEPLOY_KEY,
                    ToastTone::Loading,
                    "部署公钥",
                    "正在向远端主机部署 SSH 公钥...",
                    frame.now_secs,
                );
            } else if let Some(err) = host.last_ssh_key_error() {
                state.upsert_async_toast(
                    ASYNC_TOAST_SSH_DEPLOY_SLOT,
                    ASYNC_TOAST_SSH_DEPLOY_KEY,
                    ToastTone::Error,
                    "部署公钥",
                    err,
                    frame.now_secs,
                );
            } else {
                let msg = host
                    .last_ssh_key_notice()
                    .unwrap_or_else(|| "SSH 公钥已部署至远端主机".to_owned());
                state.upsert_async_toast(
                    ASYNC_TOAST_SSH_DEPLOY_SLOT,
                    ASYNC_TOAST_SSH_DEPLOY_KEY,
                    ToastTone::Success,
                    "部署公钥",
                    msg,
                    frame.now_secs,
                );
            }
            changed = true;
        }
        let known_hosts_in_flight = host.ssh_known_hosts_in_flight();
        if state.shell_ui.ssh_key_manager.known_hosts_in_flight != known_hosts_in_flight {
            state.shell_ui.ssh_key_manager.known_hosts_in_flight = known_hosts_in_flight;
            if known_hosts_in_flight {
                state.upsert_async_toast(
                    ASYNC_TOAST_KNOWN_HOSTS_SLOT,
                    ASYNC_TOAST_KNOWN_HOSTS_KEY,
                    ToastTone::Loading,
                    "信任主机",
                    "正在更新 known_hosts 记录...",
                    frame.now_secs,
                );
            } else if let Some(err) = host.last_known_hosts_error() {
                state.upsert_async_toast(
                    ASYNC_TOAST_KNOWN_HOSTS_SLOT,
                    ASYNC_TOAST_KNOWN_HOSTS_KEY,
                    ToastTone::Error,
                    "信任主机",
                    err,
                    frame.now_secs,
                );
            } else {
                let msg = host
                    .last_known_hosts_notice()
                    .unwrap_or_else(|| "known_hosts 记录已更新".to_owned());
                state.upsert_async_toast(
                    ASYNC_TOAST_KNOWN_HOSTS_SLOT,
                    ASYNC_TOAST_KNOWN_HOSTS_KEY,
                    ToastTone::Success,
                    "信任主机",
                    msg,
                    frame.now_secs,
                );
            }
            changed = true;
        }
        let host_key_notice = host.last_ssh_key_notice();
        if host_key_notice.is_some() && state.shell_ui.ssh_key_manager.key_notice != host_key_notice
        {
            state.shell_ui.ssh_key_manager.key_notice = host_key_notice;
            changed = true;
        }
        let host_key_error = host.last_ssh_key_error();
        if state.shell_ui.ssh_key_manager.key_error != host_key_error {
            state.shell_ui.ssh_key_manager.key_error = host_key_error;
            changed = true;
        }
        let host_kh_notice = host.last_known_hosts_notice();
        if host_kh_notice.is_some()
            && state.shell_ui.ssh_key_manager.known_hosts_notice != host_kh_notice
        {
            state.shell_ui.ssh_key_manager.known_hosts_notice = host_kh_notice;
            changed = true;
        }
        let host_kh_error = host.last_known_hosts_error();
        if state.shell_ui.ssh_key_manager.known_hosts_error != host_kh_error {
            state.shell_ui.ssh_key_manager.known_hosts_error = host_kh_error;
            changed = true;
        }

        changed |= state.metrics_bar.ingest(host);
        changed |= state.port_forward.ingest(host);
    } else {
        let _ = host.drain_metrics_samples();
        let _ = host.drain_tunnel_events();
    }
    // Sync persisted Vault plugin & terminal appearance settings whenever the unlocked host
    // snapshot changes (initial bootstrap, Vault unlock, or backup restore) without clobbering
    // FakeHost local mutations or performing side effects during Ingest.
    if state.vault_status.lock_state.is_unlocked() {
        let host_plugin_settings = host.plugin_settings();
        if state.last_host_plugin_settings.as_ref() != Some(&host_plugin_settings) {
            state.last_host_plugin_settings = Some(host_plugin_settings.clone());
            state.plugin_runtime.apply_settings(host_plugin_settings);
            state.host_providers_sync_needed = true;
            changed = true;
        }
        let host_appearance = host.terminal_appearance().normalized();
        if state.last_host_terminal_appearance.as_ref() != Some(&host_appearance) {
            state.last_host_terminal_appearance = Some(host_appearance.clone());
            if state.terminal_appearance != host_appearance {
                state.terminal_appearance = host_appearance.clone();
                state.shell_ui.term_font_size = f32::from(host_appearance.font_size);
                state
                    .shell_ui
                    .terminal_font_family_edit
                    .replace_text(&host_appearance.font_family);
                state.pending_terminal_appearance_sync = true;
                changed = true;
            }
        }
        let host_keybinds = host.keybind_overrides();
        if state.last_host_keybind_overrides.as_ref() != Some(&host_keybinds) {
            state.last_host_keybind_overrides = Some(host_keybinds.clone());
            if state.keybind_overrides != host_keybinds {
                state.keybind_overrides = host_keybinds;
                state.effective_binds = effective_binds(&state.keybind_overrides);
                changed = true;
            }
        }
        let host_update_settings = host.update_settings();
        if state.last_host_update_settings.as_ref() != Some(&host_update_settings) {
            state.last_host_update_settings = Some(host_update_settings.clone());
            if state.update_settings != host_update_settings {
                state.update_settings = host_update_settings.clone();
                state.update_status.channel = host_update_settings.channel;
                changed = true;
            }
        }
        let host_osc52_policy = host.osc52_clipboard_policy();
        if state.last_host_osc52_policy != Some(host_osc52_policy) {
            state.last_host_osc52_policy = Some(host_osc52_policy);
            if state.osc52_clipboard_policy != host_osc52_policy {
                state.osc52_clipboard_policy = host_osc52_policy;
                changed = true;
            }
        }
        let host_desktop_notify = host.desktop_notify_on_command_finish();
        if state.last_host_desktop_notify != Some(host_desktop_notify) {
            state.last_host_desktop_notify = Some(host_desktop_notify);
            if state.desktop_notify_on_command_finish != host_desktop_notify {
                state.desktop_notify_on_command_finish = host_desktop_notify;
                changed = true;
            }
        }
        let host_prod_read_only_default = host.prod_read_only_default();
        if state.last_host_prod_read_only_default != Some(host_prod_read_only_default) {
            state.last_host_prod_read_only_default = Some(host_prod_read_only_default);
            if state.prod_read_only_default != host_prod_read_only_default {
                state.prod_read_only_default = host_prod_read_only_default;
                changed = true;
            }
        }
        let host_ai_provider = host.ai_provider_projection();
        if state.ai_provider != host_ai_provider {
            state.ai_provider = host_ai_provider;
            changed = true;
        }
        if !state.shell_ui.ai_settings.hydrated {
            state.shell_ui.ai_settings.hydrate(&state.ai_provider);
            changed = true;
        }
    }
    let launcher_version = host.updater_launcher_version();
    if state.update_status.launcher_version != launcher_version {
        state.update_status.launcher_version = launcher_version;
        changed = true;
    }
    for update_ev in host.drain_update_events() {
        state.update_status.apply_event(&update_ev);
        match &update_ev {
            UpdateEvent::CheckStarted => {
                state.upsert_async_toast(
                    ASYNC_TOAST_UPDATER_SLOT,
                    crate::ASYNC_LOADING_TOAST_KEY,
                    ToastTone::Loading,
                    "检查更新",
                    "正在检查最新版本...",
                    frame.now_secs,
                );
            }
            UpdateEvent::DownloadProgress {
                downloaded_bytes,
                total_bytes,
                ..
            } => {
                let msg = match total_bytes {
                    Some(total) if *total > 0 => {
                        let pct = ((*downloaded_bytes as f64 / *total as f64) * 100.0)
                            .clamp(0.0, 100.0)
                            .round() as u32;
                        format!("正在下载更新包（{pct}%）...")
                    }
                    _ => "正在下载更新包...".to_owned(),
                };
                state.upsert_async_toast(
                    ASYNC_TOAST_UPDATER_SLOT,
                    crate::ASYNC_LOADING_TOAST_KEY,
                    ToastTone::Loading,
                    "下载更新",
                    msg,
                    frame.now_secs,
                );
            }
            UpdateEvent::Verifying { .. } => {
                state.upsert_async_toast(
                    ASYNC_TOAST_UPDATER_SLOT,
                    crate::ASYNC_LOADING_TOAST_KEY,
                    ToastTone::Loading,
                    "校验更新",
                    "正在校验更新包完整性...",
                    frame.now_secs,
                );
            }
            UpdateEvent::UpToDate { .. } => {
                if state
                    .async_toasts
                    .iter()
                    .any(|t| t.slot == ASYNC_TOAST_UPDATER_SLOT)
                {
                    state.upsert_async_toast(
                        ASYNC_TOAST_UPDATER_SLOT,
                        crate::ASYNC_LOADING_TOAST_KEY,
                        ToastTone::Success,
                        "检查更新",
                        "当前已是最新版本",
                        frame.now_secs,
                    );
                }
            }
            UpdateEvent::UpdateAvailable {
                version,
                requires_launcher_upgrade,
                ..
            } => {
                let (tone, badge, msg) = if *requires_launcher_upgrade {
                    (
                        ToastTone::Warning,
                        "需要安装包更新",
                        format!("发现新版本 v{version}，请前往设置使用安装包升级"),
                    )
                } else {
                    (
                        ToastTone::Success,
                        "发现新版本",
                        format!("发现新版本 v{version}，可在设置中下载更新"),
                    )
                };
                state.upsert_async_toast(
                    ASYNC_TOAST_UPDATER_SLOT,
                    crate::ASYNC_LOADING_TOAST_KEY,
                    tone,
                    badge,
                    msg,
                    frame.now_secs,
                );
            }
            UpdateEvent::StagedReady { version } => {
                state.upsert_async_toast(
                    ASYNC_TOAST_UPDATER_SLOT,
                    crate::ASYNC_LOADING_TOAST_KEY,
                    ToastTone::Success,
                    "更新就绪",
                    format!("版本 v{version} 已准备就绪，重启应用后生效"),
                    frame.now_secs,
                );
            }
            UpdateEvent::Failed { message } => {
                state.upsert_async_toast(
                    ASYNC_TOAST_UPDATER_SLOT,
                    crate::ASYNC_LOADING_TOAST_KEY,
                    ToastTone::Error,
                    "更新失败",
                    message.clone(),
                    frame.now_secs,
                );
            }
            UpdateEvent::RollbackDetected { .. } => {}
        }
        TerminalHost::emit_event(host, AppEvent::UpdateEvent(update_ev));
        changed = true;
    }
    // Non-blocking drain of off-UI-thread plugin install/uninstall worker outcomes.
    for outcome in host.drain_plugin_installer_outcomes() {
        if !vault_unlocked {
            continue;
        }
        match outcome {
            PluginInstallerOutcome::Installed(info) => {
                state.shell_ui.plugin_settings_ui.install_in_flight = false;
                state.shell_ui.plugin_settings_ui.manager_error = None;
                let msg = format!(
                    "已安装扩展插件「{}」，请确认权限与 SHA-256 指纹后启用。",
                    info.name
                );
                state.shell_ui.plugin_settings_ui.manager_notice = Some(msg.clone());
                state.upsert_async_toast(
                    ASYNC_TOAST_PLUGIN_INSTALLER_SLOT,
                    ASYNC_TOAST_PLUGIN_INSTALLER_KEY,
                    ToastTone::Success,
                    "扩展插件",
                    msg,
                    frame.now_secs,
                );
                state
                    .shell_ui
                    .plugin_settings_ui
                    .pending_trust_dialog_target =
                    Some((info.plugin_id.clone(), info.sha256.clone()));
                let _ = state.plugin_runtime.trigger_manual_reload();
                TerminalHost::emit_event(
                    host,
                    AppEvent::PluginInstalled {
                        plugin_id: info.plugin_id,
                        name: info.name,
                        sha256: info.sha256,
                    },
                );
            }
            PluginInstallerOutcome::Uninstalled { plugin_id } => {
                state.shell_ui.plugin_settings_ui.uninstall_in_flight = false;
                state.shell_ui.plugin_settings_ui.manager_error = None;
                let msg = format!("已卸载扩展插件「{plugin_id}」。");
                state.shell_ui.plugin_settings_ui.manager_notice = Some(msg.clone());
                state.upsert_async_toast(
                    ASYNC_TOAST_PLUGIN_INSTALLER_SLOT,
                    ASYNC_TOAST_PLUGIN_INSTALLER_KEY,
                    ToastTone::Success,
                    "扩展插件",
                    msg,
                    frame.now_secs,
                );
                if state
                    .shell_ui
                    .plugin_trust_dialog
                    .as_ref()
                    .is_some_and(|d| d.plugin_id == plugin_id)
                {
                    state.shell_ui.plugin_trust_dialog = None;
                }
                if state
                    .shell_ui
                    .plugin_settings_ui
                    .pending_trust_dialog_target
                    .as_ref()
                    .is_some_and(|(id, _)| id == &plugin_id)
                {
                    state
                        .shell_ui
                        .plugin_settings_ui
                        .pending_trust_dialog_target = None;
                }
                TerminalHost::push_command(
                    host,
                    AppCommand::RevokePluginTrust {
                        plugin_id: plugin_id.clone(),
                    },
                );
                let _ = state.plugin_runtime.trigger_manual_reload();
                TerminalHost::emit_event(host, AppEvent::PluginUninstalled { plugin_id });
            }
            PluginInstallerOutcome::Failed { plugin_id, reason } => {
                state.shell_ui.plugin_settings_ui.install_in_flight = false;
                state.shell_ui.plugin_settings_ui.uninstall_in_flight = false;
                state.shell_ui.plugin_settings_ui.manager_notice = None;
                state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                state.upsert_async_toast(
                    ASYNC_TOAST_PLUGIN_INSTALLER_SLOT,
                    ASYNC_TOAST_PLUGIN_INSTALLER_KEY,
                    ToastTone::Error,
                    "扩展插件",
                    reason.clone(),
                    frame.now_secs,
                );
                TerminalHost::emit_event(
                    host,
                    AppEvent::PluginOperationFailed { plugin_id, reason },
                );
            }
        }
        changed = true;
    }

    // Non-blocking drain of background `--plugin-hot` / manual reloaded JS sources (zero UI disk I/O),
    // gated on Vault unlocked so locked state never mutates plugin runtime or surfaces trust dialogs.
    if vault_unlocked && state.plugin_runtime.ingest_hot_reloads() {
        state.host_providers_sync_needed = true;
        state.shell_ui.plugin_settings_ui.reload_notice = None;
        if let Some(reason) = state.plugin_runtime.last_reload_error() {
            TerminalHost::emit_event(
                host,
                AppEvent::PluginReloadFailed {
                    reason: reason.to_owned(),
                },
            );
        } else {
            let generation = state.plugin_runtime.reload_generation();
            if generation > 0 {
                state.shell_ui.plugin_settings_ui.reload_notice =
                    Some(format!("已完成第 {generation} 次插件重载。"));
            }
            TerminalHost::emit_event(host, AppEvent::PluginReloaded { generation });
        }
        changed = true;
    }

    // Automatically open the Capability & SHA-256 Trust Approval Dialog once a newly installed or
    // upgraded plugin matching the exact installed SHA-256 has been scanned into `PendingTrust`
    // or `ModifiedNeedsReapproval` (only while Vault is unlocked).
    if vault_unlocked
        && let Some((target_id, expected_sha256)) = state
            .shell_ui
            .plugin_settings_ui
            .pending_trust_dialog_target
            .clone()
    {
        let status = state.plugin_runtime.status_projection();
        if let Some(summary) = status.discovered_plugins.iter().find(|p| {
            p.id == target_id
                && p.sha256
                    .as_deref()
                    .is_some_and(|sha| sha.eq_ignore_ascii_case(&expected_sha256))
        }) {
            if matches!(
                summary.trust_state,
                PluginTrustState::PendingTrust | PluginTrustState::ModifiedNeedsReapproval
            ) {
                let prev_sha = state
                    .plugin_runtime
                    .settings()
                    .trusted_plugins
                    .get(&target_id)
                    .map(|r| r.approved_sha256.clone());
                if let Some(dialog) = PluginTrustDialogState::from_summary(summary, prev_sha) {
                    state.shell_ui.plugin_trust_dialog = Some(dialog);
                    state
                        .shell_ui
                        .plugin_settings_ui
                        .pending_trust_dialog_target = None;
                    changed = true;
                }
            } else {
                state
                    .shell_ui
                    .plugin_settings_ui
                    .pending_trust_dialog_target = None;
            }
        }
    }
    if vault_unlocked {
        if state.host_providers_sync_needed {
            state.host_providers_sync_needed = false;
            let providers = state.plugin_runtime.trusted_host_provider_inputs();
            let limits = state.plugin_runtime.vm_limits();
            changed |= host.sync_host_providers(providers, limits);
        }
        if host.ingest_host_providers() {
            changed = true;
            if state
                .async_toasts
                .iter()
                .any(|t| t.slot == ASYNC_TOAST_HOST_PROVIDERS_SLOT && t.tone == ToastTone::Loading)
            {
                let statuses = host.host_provider_statuses();
                let failed_msg = statuses.iter().find_map(|s| s.last_error.clone());
                let any_ok = statuses.iter().any(|s| s.last_error.is_none());
                if let Some(err) = failed_msg
                    && !any_ok
                {
                    state.upsert_async_toast(
                        ASYNC_TOAST_HOST_PROVIDERS_SLOT,
                        ASYNC_TOAST_HOST_PROVIDERS_KEY,
                        ToastTone::Error,
                        "主机同步",
                        err,
                        frame.now_secs,
                    );
                } else {
                    state.upsert_async_toast(
                        ASYNC_TOAST_HOST_PROVIDERS_SLOT,
                        ASYNC_TOAST_HOST_PROVIDERS_KEY,
                        ToastTone::Success,
                        "主机同步",
                        "外部主机来源已刷新",
                        frame.now_secs,
                    );
                }
            }
        }
    }
    changed
}

fn sync_focused_transport_status(state: &mut AppState, host: &dyn TickHost, now_secs: f64) -> bool {
    let Some(focused_pane) = state.focused_pane_id.or_else(|| host.focused_pane()) else {
        return false;
    };
    let Some(summary) = host.pane_summary(focused_pane) else {
        return false;
    };
    let next_state = match state.host_transport_states.get(&summary.host_id).copied() {
        Some(st) => st,
        None if summary.connected => TransportSessionState::Connected,
        None => state.transport_state,
    };
    let next_err = state.host_transport_errors.get(&summary.host_id).cloned();
    let prev_state = state.transport_state;
    let prev_err = state.last_transport_error.clone();
    let changed = prev_state != next_state || prev_err != next_err;
    if changed {
        match next_state {
            TransportSessionState::Connecting | TransportSessionState::Reconnecting { .. } => {
                state.status_toast_dismissed = false;
                state.status_toast_non_loading_since = None;
                state.status_toast_resolved = None;
            }
            TransportSessionState::Connected => {
                state.status_toast_non_loading_since = None;
                if matches!(prev_state, TransportSessionState::Reconnecting { .. }) {
                    state.status_toast_dismissed = false;
                    state.status_toast_resolved = Some(StatusToastResolved {
                        tone: ToastTone::Success,
                        badge: "已重连".to_owned(),
                        message: "SSH 连接已恢复".to_owned(),
                        created_at_secs: now_secs,
                    });
                }
            }
            TransportSessionState::Disconnected => {
                state.status_toast_resolved = None;
                state.status_toast_dismissed = false;
                state.status_toast_non_loading_since = Some(now_secs);
            }
        }
        if next_err.is_some()
            && !matches!(
                next_state,
                TransportSessionState::Connecting | TransportSessionState::Reconnecting { .. }
            )
        {
            state.status_toast_dismissed = false;
            state.status_toast_non_loading_since = Some(now_secs);
        }
    }
    state.transport_state = next_state;
    state.last_transport_error = next_err;
    changed
}

/// Phase 2 (`Derive`): pure computation of UI projections and focused-Pane environment tokens.
pub fn phase_derive(state: &mut AppState, host: &mut dyn TickHost, frame: &FrameCtx) -> bool {
    let mut changed = false;

    let latest_layout = host.workspace_layout();
    if state.workspace_layout != latest_layout {
        state.workspace_layout = latest_layout;
        state.active_tab_id = state.workspace_layout.active_tab_id;
        state.tab_command_alerts.remove(&state.active_tab_id);
        state.prune_broadcast_state();
        let live: HashSet<PaneId> = state.workspace_layout.all_pane_ids().into_iter().collect();
        let stale: Vec<PaneId> = state
            .terminals
            .keys()
            .copied()
            .filter(|pane_id| !live.contains(pane_id))
            .collect();
        for pane_id in stale {
            state.terminals.remove(&pane_id);
            cleanup_closed_pane_ui_state(state, pane_id);
            state.pending_pane_plugin_cleanup.push(pane_id);
            state
                .pending_pty_outbound
                .retain(|(queued_pane, _)| *queued_pane != pane_id);
        }
        changed = true;
    }
    let host_focused = host.focused_pane();
    if state.focused_pane_id != host_focused {
        sync_focus_flags(state, host_focused);
        changed = true;
    }
    changed |= sync_pane_read_only_locks(state, host, frame.now_secs);

    let effective_dark = state.shell_ui.theme_mode.resolve(frame.dark);
    changed |= derive_active_environment_tokens(state, host, effective_dark);

    for progress in state.host_connection_progress.values_mut() {
        if progress.advance_animation(frame.now_secs) {
            changed = true;
        }
    }

    changed |= sync_focused_transport_status(state, host, frame.now_secs);

    if state.vault_status.lock_state.is_unlocked() {
        changed |= sync_plugin_commands(state, host);
        changed |= state.host_explorer.derive(host);
        let available_sftp_hosts: Vec<(HostId, String)> = host
            .host_summaries()
            .into_iter()
            .map(|h| (h.host_id, h.alias))
            .collect();
        changed |= state.sftp.set_available_hosts(available_sftp_hosts);
        changed |= derive_focused_sftp_target(state, &*host);
    } else {
        changed |= state.sftp.set_available_hosts(Vec::new());
    }

    let any_drawer_open = state.shell_ui.right_drawer_tab.is_some()
        || state.sftp.panel_open()
        || state.port_forward.is_panel_open()
        || state.snippets.panel_open();
    if state.shell_ui.right_drawer_tab.is_none() && any_drawer_open {
        let inferred = if state.sftp.panel_open() {
            Some(RightDrawerTab::Sftp)
        } else if state.port_forward.is_panel_open() {
            Some(RightDrawerTab::Tunnels)
        } else {
            Some(RightDrawerTab::Snippets)
        };
        state.shell_ui.right_drawer_tab = inferred;
        if !state.vault_status.sync_right_drawer_across_tabs
            && !state.workspace_layout.tabs.is_empty()
        {
            state
                .shell_ui
                .per_tab_right_drawer
                .insert(state.active_tab_id, inferred);
        }
    }
    if state.sftp_inspector.is_open() != any_drawer_open {
        state.sftp_inspector.set_open(any_drawer_open);
        changed = true;
    }

    if state.vault_status.lock_state.is_unlocked() {
        changed |= derive_metrics_target(state, host);
        changed |= state.port_forward.derive(host);
        changed |= state.snippets.derive(host);
        changed |= derive_pane_log_highlights(state);
        changed |= sync_visible_plugin_hover_cards(state, host);
    }
    if let Some(notice) = state.terminal_notice.as_ref()
        && notice.tone != TerminalNoticeTone::Loading
        && frame.now_secs - notice.created_at_secs >= TERMINAL_NOTICE_LIFETIME_SECS
    {
        state.terminal_notice = None;
        changed = true;
    }
    let before_async_toasts = state.async_toasts.len();
    state.async_toasts.retain(|entry| {
        entry.tone == ToastTone::Loading
            || entry
                .settled_at_secs
                .is_none_or(|t| frame.now_secs - t < TERMINAL_NOTICE_LIFETIME_SECS)
    });
    if state.async_toasts.len() != before_async_toasts {
        changed = true;
    }
    if let Some(rec) = state.shell_ui.recording_toast.as_ref()
        && frame.now_secs - rec.created_at_secs() >= TERMINAL_NOTICE_LIFETIME_SECS
    {
        state.shell_ui.recording_toast = None;
        changed = true;
    }
    if let Some(ae) = state.auto_expect_notice.as_ref()
        && frame.now_secs - ae.triggered_at_secs >= TERMINAL_NOTICE_LIFETIME_SECS
    {
        state.auto_expect_notice = None;
        changed = true;
    }
    if let Some(resolved) = state.status_toast_resolved.as_ref()
        && frame.now_secs - resolved.created_at_secs >= TERMINAL_NOTICE_LIFETIME_SECS
    {
        state.status_toast_resolved = None;
        changed = true;
    }
    if let Some(since) = state.status_toast_non_loading_since
        && !state.status_toast_dismissed
        && frame.now_secs - since >= TERMINAL_NOTICE_LIFETIME_SECS
    {
        state.status_toast_dismissed = true;
        state.status_toast_non_loading_since = None;
        changed = true;
    }
    state.plugin_derive_dirty = false;

    changed
}

/// Phase 3 (`React`): process inputs, emit `VtControl` / non-blocking `try_send` PTY traffic,
/// and route queued `AppCommand`s deterministically.
pub fn phase_react(state: &mut AppState, host: &mut dyn TickHost, frame: &FrameCtx) -> bool {
    let mut changed = if state.vault_status.lock_state.is_unlocked() {
        flush_pending_pty_outbound(state, host, frame.now_secs)
    } else {
        let had_pending = !state.pending_pty_outbound.is_empty();
        state.pending_pty_outbound.clear();
        had_pending
    };
    changed |= state.expire_pane_write_unlocks(frame.now_secs);
    for pane_id in std::mem::take(&mut state.pending_pane_plugin_cleanup) {
        state.plugin_runtime.clear_auto_expect_pane(pane_id);
        changed = true;
    }
    if state.pending_vault_lock_cleanup {
        state.pending_vault_lock_cleanup = false;
        host.cancel_all_ai_chat();
        host.cancel_fleet_runs();
        host.close_all_sftp_edit_sessions();
        changed = true;
    }
    for (host_id, kind) in std::mem::take(&mut state.pending_auth_audits) {
        host.audit_event(host_id, kind);
        changed = true;
    }
    let pending_adjacent = std::mem::take(&mut state.pending_adjacent_opens);
    if state.vault_status.lock_state.is_unlocked() {
        for opened in pending_adjacent {
            let (badge, ok_msg) = match opened.kind {
                AdjacentTransportKind::Container => ("容器终端", "容器终端已连接"),
                AdjacentTransportKind::Serial => ("串口终端", "串口终端已连接"),
            };
            match opened.outcome {
                Ok(out) => {
                    changed |= apply_adjacent_terminal_tab_opened(state, host, out);
                    state.upsert_async_toast(
                        ASYNC_TOAST_ADJACENT_SLOT,
                        ASYNC_TOAST_ADJACENT_KEY,
                        ToastTone::Success,
                        badge,
                        ok_msg,
                        frame.now_secs,
                    );
                }
                Err(err) => {
                    let mode = match opened.kind {
                        AdjacentTransportKind::Container => {
                            crate::adjacent_session::AdjacentSessionMode::Container
                        }
                        AdjacentTransportKind::Serial => {
                            crate::adjacent_session::AdjacentSessionMode::Serial
                        }
                    };
                    if state.shell_ui.adjacent_session.is_none() {
                        state.shell_ui.adjacent_session = Some(
                            crate::adjacent_session::AdjacentSessionModalState::new(mode),
                        );
                    }
                    if let Some(modal) = state.shell_ui.adjacent_session.as_mut() {
                        modal.error = Some(err.clone());
                    }
                    state.upsert_async_toast(
                        ASYNC_TOAST_ADJACENT_SLOT,
                        ASYNC_TOAST_ADJACENT_KEY,
                        ToastTone::Error,
                        badge,
                        err,
                        frame.now_secs,
                    );
                    changed = true;
                }
            }
        }
    }
    if state.tmux_sync_pending {
        state.tmux_sync_pending = false;
        if state.vault_status.lock_state.is_unlocked() {
            changed |= sync_tmux_workspace_state(state, host);
        }
    }

    // Phase 3 (`React`): dispatch effects queued by pure Phase 2 (`Derive`) projections.
    changed |= react_feature_syncs(state, host);
    changed |= reconcile_sftp_cwd_sync_probes(state, host, frame.now_secs);
    changed |= reconcile_auto_expect_output_streaming(state, host);
    changed |= reconcile_ai_context(state, host);
    changed |= reconcile_osc52_read_gates(state, host);
    if state.pending_terminal_appearance_sync {
        state.pending_terminal_appearance_sync = false;
        let current = state.terminal_appearance.clone();
        fan_out_terminal_appearance(state, host, &current);
        changed = true;
    }

    state.validate_consent(host, frame.now_secs);
    // First drain any commands produced during Phase 1 (`Ingest`), e.g. title/CWD/bell updates.
    changed |= drain_commands(state, host, frame);

    while let Some(input) = state.pending_inputs.pop_front() {
        let vault_unlocked = state.vault_status.lock_state.is_unlocked();
        match input {
            TickInput::PaneFind { pane_id, action } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    host.record_vault_activity(frame.now_secs);
                    changed |= match action {
                        TerminalFindAction::Open => surface.react_open_find(host),
                        TerminalFindAction::Toggle => {
                            if surface.find_open() {
                                surface.react_close_find(host)
                            } else {
                                surface.react_open_find(host)
                            }
                        }
                        TerminalFindAction::Close => surface.react_close_find(host),
                        TerminalFindAction::SyncFromEdit => surface.react_sync_find_from_edit(host),
                        TerminalFindAction::SetQuery(query) => {
                            surface.react_set_find_query(query, host)
                        }
                        TerminalFindAction::SearchText(raw) => {
                            let cleaned = raw.trim_end_matches(['\r', '\n']).to_owned();
                            let opened = surface.react_open_find(host);
                            let updated = if cleaned.is_empty() {
                                false
                            } else {
                                surface.react_set_find_query(cleaned, host)
                            };
                            opened || updated
                        }
                        TerminalFindAction::ToggleCaseSensitive => {
                            surface.react_toggle_find_case_sensitive(host)
                        }
                        TerminalFindAction::ToggleRegex => surface.react_toggle_find_regex(host),
                        TerminalFindAction::Step(delta) => surface.react_find_step(delta, host),
                    };
                }
            }
            TickInput::Key { key, mods } => {
                // Keep modal key routing strictly aligned with the reverse visual z-order in
                // `apps/desktop/src/lib.rs` (11 -> 10b -> 10 -> 9 -> 8 -> 7c -> 7b -> 7a -> 6e
                // -> 6d -> 6b3 -> 6b2 -> 6b1 -> 6 -> 5) so an obscured modal can never intercept
                // Escape, Enter, or text keys from the top-most visible overlay.
                let handled = if !vault_unlocked {
                    react_vault_lock_key(state, host, &key, mods)
                } else if state.shell_ui.update_restart_confirm.is_some() {
                    // Overlay 11: Safe Restart Confirmation: Esc cancels; Enter NEVER auto-confirms.
                    if key == TerminalKey::Escape {
                        state.shell_ui.update_restart_confirm = None;
                    }
                    true
                } else if state.sftp.is_sync_delete_confirm_open() {
                    // Overlay 10b: Strong prod sync delete confirmation: Esc cancels, Enter NEVER
                    // confirms, and every key is consumed so nothing leaks to lower modals or PTY.
                    host.record_vault_activity(frame.now_secs);
                    if key == TerminalKey::Escape {
                        state.sftp.cancel_sync_delete();
                    }
                    true
                } else if state.shell_ui.delete_confirm.is_some() {
                    // Overlay 10: Universal Secondary Delete Confirmation: Esc cancels; Enter NEVER confirms.
                    if key == TerminalKey::Escape {
                        state.shell_ui.delete_confirm = None;
                    }
                    true
                } else if state.shell_ui.context_menu.is_some() {
                    // Overlay 9: Pointer-anchored context menu traps all keys while open;
                    // Escape dismisses safely without leaking keys to lower modals or PTY.
                    if key == TerminalKey::Escape {
                        state.shell_ui.context_menu = None;
                        state.shell_ui.context_menu_tab = None;
                    }
                    true
                } else if state.danger_dialog.is_open() {
                    // Overlay 8: Danger Guard Dialog.
                    host.record_vault_activity(frame.now_secs);
                    if let Some(action) = state.danger_dialog.handle_key(&key, mods) {
                        apply_danger_dialog_action(state, host, action, frame.now_secs);
                    }
                    // Always consume keys while Danger Guard modal is open so nothing leaks to PTY.
                    true
                } else if state.fleet_ui.pending_request.is_some() {
                    // Overlay 7c: Fleet Danger Guard pre-flight confirmation traps all keys;
                    // Escape cancels, Enter never auto-confirms.
                    host.record_vault_activity(frame.now_secs);
                    if key == TerminalKey::Escape {
                        state.fleet_ui.pending_request = None;
                        state.fleet_ui.notice = Some("已取消批量执行。".to_owned());
                    }
                    true
                } else if state.auth_dialog.is_open() {
                    // Overlay 7b: Auth Dialog (TOFU / Mismatch / Passphrase / ForwardAgent).
                    host.record_vault_activity(frame.now_secs);
                    let handled = state.auth_dialog.handle_key(&key, mods);
                    if let Some((host_id, kind)) = state.auth_dialog.approval.take() {
                        host.audit_event(host_id, kind);
                    }
                    handled
                } else if state.shell_ui.plugin_trust_dialog.is_some() {
                    // Overlay 7a: Capability & SHA-256 Trust Approval: Esc cancels; Enter NEVER auto-trusts.
                    if key == TerminalKey::Escape {
                        state.shell_ui.plugin_trust_dialog = None;
                    }
                    true
                } else if state.audit_view.open {
                    // Overlay 6e: Audit Log & .cast Session Replay viewer.
                    host.record_vault_activity(frame.now_secs);
                    match key {
                        TerminalKey::Escape => {
                            state.audit_view.close();
                        }
                        TerminalKey::Text(ref s)
                            if s == " "
                                && !mods.ctrl
                                && !mods.alt
                                && !mods.super_key
                                && state.audit_view.tab
                                    == crate::audit_view::AuditViewTab::Replay =>
                        {
                            state.audit_view.replay_toggle();
                        }
                        TerminalKey::Left
                            if state.audit_view.tab == crate::audit_view::AuditViewTab::Replay =>
                        {
                            state.audit_view.replay_jump_prev_marker();
                        }
                        TerminalKey::Right
                            if state.audit_view.tab == crate::audit_view::AuditViewTab::Replay =>
                        {
                            state.audit_view.replay_jump_next_marker();
                        }
                        _ => {}
                    }
                    true
                } else if state.shell_ui.ssh_diag_open {
                    // Overlay 6d: ~/.ssh/config Diagnostics modal.
                    if key == TerminalKey::Escape {
                        state.shell_ui.ssh_diag_open = false;
                    }
                    true
                } else if state.shell_ui.adjacent_session.is_some() {
                    // Overlay 6b3: Adjacent transport creation modal traps all keys; Escape closes safely.
                    host.record_vault_activity(frame.now_secs);
                    if key == TerminalKey::Escape {
                        state.shell_ui.adjacent_session = None;
                    }
                    true
                } else if state.shell_ui.vault_backup.is_open() {
                    // Overlay 6b2: Encrypted Vault Backup modal.
                    if key == TerminalKey::Escape && !state.shell_ui.vault_backup.in_flight {
                        state.shell_ui.vault_backup.close();
                    }
                    true
                } else if state.shell_ui.client_import.is_open() {
                    // Overlay 6b1: Client import preview modal traps all keys; Escape closes safely.
                    if key == TerminalKey::Escape {
                        state.shell_ui.client_import.close();
                    }
                    true
                } else if state.shell_ui.settings_open {
                    // Overlay 6: Settings modal (including keybind override recorder).
                    if state.shell_ui.settings_tab == crate::ui_overlays::SettingsTab::Binds
                        && let Some(action) = state.shell_ui.keybinds_ui.recording_action
                    {
                        host.record_vault_activity(frame.now_secs);
                        if key == TerminalKey::Escape {
                            state.shell_ui.keybinds_ui.recording_action = None;
                            state.shell_ui.keybinds_ui.error = None;
                        } else if let Some(chord) = KeyChord::from_terminal_key(&key, mods) {
                            match validate_keybind_override(action, chord, &state.keybind_overrides)
                            {
                                Ok(validated) => {
                                    state.shell_ui.keybinds_ui.recording_action = None;
                                    state.shell_ui.keybinds_ui.error = None;
                                    state.shell_ui.keybinds_ui.confirm_reset_all = false;
                                    state.shell_ui.keybinds_ui.notice = Some(format!(
                                        "已将「{}」快捷键更新为 {}。",
                                        action.display_label(),
                                        validated.display_label()
                                    ));
                                    TerminalHost::push_command(
                                        host,
                                        AppCommand::SetKeybindOverride {
                                            action,
                                            chord: validated,
                                        },
                                    );
                                }
                                Err(reason) => {
                                    state.shell_ui.keybinds_ui.error = Some(reason);
                                    state.shell_ui.keybinds_ui.notice = None;
                                }
                            }
                        } else {
                            state.shell_ui.keybinds_ui.error = Some(
                                "暂不支持该按键，请使用 字母/数字/符号 或 PageUp/PageDown/Home/End 组合键（Esc 取消）。"
                                    .to_owned(),
                            );
                            state.shell_ui.keybinds_ui.notice = None;
                        }
                    } else if key == TerminalKey::Escape {
                        state.shell_ui.close_settings();
                    }
                    true
                } else if state.shell_ui.workspace_preset_modal.is_some() {
                    // Overlay 5g: Workspace Preset Save Modal.
                    if key == TerminalKey::Escape {
                        state.shell_ui.workspace_preset_modal = None;
                    }
                    true
                } else if state.sftp.is_sync_preview_open() {
                    // Overlay 5f: SFTP Sync Preview modal.
                    host.record_vault_activity(frame.now_secs);
                    if key == TerminalKey::Escape {
                        state.sftp.close_sync_preview();
                    }
                    true
                } else if state.sftp.is_preview_modal_open() {
                    // Overlay 5e: SFTP Quick File Preview modal.
                    host.record_vault_activity(frame.now_secs);
                    if key == TerminalKey::Escape {
                        state.sftp.close_preview();
                    }
                    true
                } else if state.sftp.is_chmod_modal_open() {
                    // Overlay 5d: SFTP Chmod modal.
                    host.record_vault_activity(frame.now_secs);
                    state.sftp.react_key(&key, mods, host)
                } else if state.sftp.is_diff_modal_open() {
                    // Overlay 5c: SFTP Diff modal.
                    host.record_vault_activity(frame.now_secs);
                    if key == TerminalKey::Escape {
                        state.sftp.react_cancel_diff_preview()
                    } else {
                        true
                    }
                } else if state.host_explorer.is_modal_open() {
                    host.record_vault_activity(frame.now_secs);
                    state.host_explorer.react_key(&key, mods, host)
                } else if state.sftp.is_inline_input_capturing() {
                    host.record_vault_activity(frame.now_secs);
                    state.sftp.react_key(&key, mods, host)
                } else if state.port_forward.captures_input() {
                    host.record_vault_activity(frame.now_secs);
                    state.port_forward.react_key(&key, mods, host)
                } else if state.snippets.captures_input() {
                    host.record_vault_activity(frame.now_secs);
                    state.snippets.react_key(&key, mods, host)
                } else if state.ai_assistant.composer_focused {
                    // AI drawer composer owns text focus: consume keys here so they never leak to PTY.
                    host.record_vault_activity(frame.now_secs);
                    true
                } else if state.fleet_ui.captures_input() {
                    // Fleet drawer input owns text focus: consume keys here so they never leak to PTY.
                    host.record_vault_activity(frame.now_secs);
                    true
                } else if key == TerminalKey::Escape && state.shell_ui.close_topmost_overlay() {
                    true
                } else {
                    react_terminal_or_find_key(state, host, &key, mods, frame.now_secs)
                };
                state.last_key_handled = handled;
                changed |= handled;
            }
            TickInput::DetachedKey { key, mods } => {
                // Detached secondary windows render ONLY Vault lock, `context_menu`,
                // `danger_dialog`, and `auth_dialog`. Keys from a detached window must NEVER
                // silently dismiss or mutate invisible main-window modals, nor leak to PTY
                // while any blocking modal is active.
                let handled = if !vault_unlocked {
                    react_vault_lock_key(state, host, &key, mods)
                } else if state.shell_ui.context_menu.is_some() {
                    if key == TerminalKey::Escape {
                        state.shell_ui.context_menu = None;
                        state.shell_ui.context_menu_tab = None;
                    }
                    true
                } else if state.danger_dialog.is_open() {
                    host.record_vault_activity(frame.now_secs);
                    if let Some(action) = state.danger_dialog.handle_key(&key, mods) {
                        apply_danger_dialog_action(state, host, action, frame.now_secs);
                    }
                    true
                } else if state.auth_dialog.is_open() {
                    host.record_vault_activity(frame.now_secs);
                    let _ = state.auth_dialog.handle_key(&key, mods);
                    if let Some((host_id, kind)) = state.auth_dialog.approval.take() {
                        host.audit_event(host_id, kind);
                    }
                    true
                } else if state.has_blocking_modal() {
                    // An invisible main-window modal is open: trap keys safely without
                    // dismissing it or leaking input to any background PTY.
                    true
                } else {
                    react_terminal_or_find_key(state, host, &key, mods, frame.now_secs)
                };
                state.last_key_handled = handled;
                changed |= handled;
            }
            TickInput::ScrollLines(delta) => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.focused_terminal_mut()
                {
                    host.record_vault_activity(frame.now_secs);
                    changed |= surface.react_scroll_lines(delta, host);
                }
            }
            TickInput::ViewportOrigin { x_pt, y_pt } => {
                if let Some(surface) = state.focused_terminal_mut() {
                    surface.set_viewport_origin(x_pt, y_pt);
                }
            }
            TickInput::ViewportResized {
                width_pt,
                height_pt,
            } => {
                if let Some(surface) = state.focused_terminal_mut() {
                    changed |= surface.react_viewport_resize(width_pt, height_pt, host);
                }
            }
            TickInput::PaneViewportOrigin {
                pane_id,
                x_pt,
                y_pt,
            } => {
                if let Some(surface) = state.terminal_mut(pane_id) {
                    surface.set_viewport_origin(x_pt, y_pt);
                }
            }
            TickInput::PaneViewportResized {
                pane_id,
                width_pt,
                height_pt,
            } => {
                if let Some(surface) = state.terminal_mut(pane_id) {
                    changed |= surface.react_viewport_resize(width_pt, height_pt, host);
                }
            }
            TickInput::SetVisible(visible) => {
                if let Some(surface) = state.focused_terminal_mut() {
                    changed |= surface.react_set_visible(visible, host);
                }
            }
            TickInput::Osc52Result { request_id, text } => {
                if let Some(r) = state
                    .pending_osc52_clipboard_read
                    .filter(|r| r.id == request_id && r.approved)
                {
                    state.cancel_consent();
                    if let Some(text) = text
                        .filter(|value| value.expose().len() <= vt_core::MAX_OSC52_CLIPBOARD_BYTES)
                    {
                        use base64::Engine;
                        let base64 =
                            base64::engine::general_purpose::STANDARD.encode(text.expose());
                        host.send_vt_control(
                            r.pane,
                            VtControl::ReplyOsc52(vt_core::Osc52Response { request_id, base64 }),
                        );
                    }
                    changed = true;
                }
            }
            TickInput::Paste(text) => {
                if !vault_unlocked {
                    if !matches!(
                        state.vault_status.lock_state,
                        VaultLockState::Locked {
                            mode: VaultUnlockMode::Keyring
                        }
                    ) {
                        changed |= append_vault_password_text(state, &text);
                    }
                } else if state.shell_ui.context_menu.is_some() {
                    // Overlay 9: Trap paste while context menu is open so text never leaks to
                    // obscured modals, drawer inputs, or background PTYs.
                    host.record_vault_activity(frame.now_secs);
                } else if state.auth_dialog.is_open() && !state.has_modal_above_auth_dialog() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.auth_dialog.handle_paste(&text);
                } else if state.has_security_modal() || state.has_shell_blocking_modal() {
                    // Trap paste while security or shell modals (Danger Guard, Fleet confirm,
                    // plugin trust, SFTP prod delete confirm, backup/import/adjacent modals) are
                    // open so text never leaks to a background PTY.
                    host.record_vault_activity(frame.now_secs);
                } else if state.has_sftp_blocking_modal() {
                    host.record_vault_activity(frame.now_secs);
                    if state.sftp.is_chmod_modal_open() {
                        changed |= state.sftp.react_paste(&text);
                    }
                } else if state.host_explorer.is_modal_open() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.host_explorer.react_paste(&text, host);
                } else if state.sftp.is_inline_input_capturing() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.sftp.react_paste(&text);
                } else if state.port_forward.captures_input() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.port_forward.react_paste(&text);
                } else if state.snippets.captures_input() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.snippets.react_paste(&text, host);
                } else if state.ai_assistant.composer_focused {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.ai_assistant.append_composer_text(&text);
                } else if state.fleet_ui.captures_input() {
                    // Fleet drawer native TextInput handles clipboard paste itself; trap here so
                    // text never leaks to a background PTY.
                    host.record_vault_activity(frame.now_secs);
                } else if state
                    .focused_terminal()
                    .is_some_and(TerminalSurfaceState::is_find_capturing)
                {
                    // Trap paste when the in-terminal find bar owns input so text never leaks to PTY.
                    host.record_vault_activity(frame.now_secs);
                } else {
                    host.record_vault_activity(frame.now_secs);
                    changed |= react_focused_terminal_paste(state, host, &text, frame.now_secs);
                }
            }
            TickInput::TerminalPanePaste { pane_id, text } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && state.shell_ui.context_menu.is_none()
                    && state.focused_pane_id == Some(pane_id)
                {
                    host.record_vault_activity(frame.now_secs);
                    changed |= react_focused_terminal_paste(state, host, &text, frame.now_secs);
                }
            }
            TickInput::ImePreedit { text, cursor_range } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && state.shell_ui.context_menu.is_none()
                    && !state.sftp.captures_input()
                    && !state.port_forward.captures_input()
                    && !state.snippets.captures_input()
                    && !state.ai_assistant.composer_focused
                    && !state.fleet_ui.captures_input()
                    && !state
                        .focused_terminal()
                        .is_some_and(TerminalSurfaceState::is_find_capturing)
                    && let Some(surface) = state.focused_terminal_mut()
                {
                    changed |= surface.react_ime_preedit(text, cursor_range);
                }
            }
            TickInput::ImeCommit(text) => {
                if !vault_unlocked {
                    if !matches!(
                        state.vault_status.lock_state,
                        VaultLockState::Locked {
                            mode: VaultUnlockMode::Keyring
                        }
                    ) {
                        changed |= append_vault_password_text(state, &text);
                    }
                } else if state.shell_ui.context_menu.is_some() {
                    // Overlay 9: Trap IME commits while context menu is open so text never leaks
                    // to obscured modals, drawer inputs, or background PTYs.
                    host.record_vault_activity(frame.now_secs);
                } else if state.auth_dialog.is_open() && !state.has_modal_above_auth_dialog() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.auth_dialog.handle_ime_commit(&text);
                } else if state.has_security_modal() || state.has_shell_blocking_modal() {
                    // Trap IME commits while security or shell modals (Danger Guard, Fleet
                    // confirm, plugin trust, SFTP prod delete confirm, backup/import/adjacent
                    // modals) are open so text never leaks to a background PTY.
                    host.record_vault_activity(frame.now_secs);
                } else if state.has_sftp_blocking_modal() {
                    host.record_vault_activity(frame.now_secs);
                    if state.sftp.is_chmod_modal_open() {
                        changed |= state.sftp.react_ime_commit(&text);
                    }
                } else if state.host_explorer.is_modal_open() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.host_explorer.react_ime_commit(&text, host);
                } else if state.sftp.is_inline_input_capturing() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.sftp.react_ime_commit(&text);
                } else if state.port_forward.captures_input() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.port_forward.react_ime_commit(&text);
                } else if state.snippets.captures_input() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.snippets.react_ime_commit(&text, host);
                } else if state.ai_assistant.composer_focused {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.ai_assistant.append_composer_text(&text);
                } else if state.fleet_ui.captures_input() {
                    // Fleet drawer native TextInput owns IME input; trap here so text never leaks
                    // to a background PTY.
                    host.record_vault_activity(frame.now_secs);
                } else if state
                    .focused_terminal()
                    .is_some_and(TerminalSurfaceState::is_find_capturing)
                {
                    host.record_vault_activity(frame.now_secs);
                } else {
                    host.record_vault_activity(frame.now_secs);
                    changed |=
                        react_focused_terminal_ime_commit(state, host, &text, frame.now_secs);
                }
            }
            TickInput::ImeCancel => {
                if let Some(surface) = state.focused_terminal_mut() {
                    changed |= surface.react_ime_cancel();
                }
            }
            TickInput::PointerDown {
                x_pt,
                y_pt,
                button,
                mods,
            } => {
                if vault_unlocked && !state.has_blocking_modal() {
                    state.snippets.set_input_focused(false);
                    state.port_forward.blur_form();
                    state.ai_assistant.composer_focused = false;
                    state.fleet_ui.focused_input = None;
                    state.sftp.blur_inline_inputs();
                    if let Some(surface) = state.focused_terminal_mut() {
                        host.record_vault_activity(frame.now_secs);
                        changed |= surface.react_pointer_down(x_pt, y_pt, button, mods, host);
                    }
                }
            }
            TickInput::PointerDrag {
                x_pt,
                y_pt,
                button,
                mods,
            } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.focused_terminal_mut()
                {
                    changed |= surface.react_pointer_drag(x_pt, y_pt, button, mods, host);
                }
            }
            TickInput::PointerUp {
                x_pt,
                y_pt,
                button,
                mods,
                cancelled,
            } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.focused_terminal_mut()
                {
                    changed |= surface.react_pointer_up(x_pt, y_pt, button, mods, cancelled, host);
                }
            }
            TickInput::PointerMove { x_pt, y_pt, mods } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(pane_id) = state.focused_pane_id
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    changed |= surface.react_pointer_move(x_pt, y_pt, mods, host);
                    changed |= sync_plugin_hover_for_pane(state, host, pane_id);
                }
            }
            TickInput::Wheel {
                x_pt,
                y_pt,
                delta_lines,
                mods,
            } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.focused_terminal_mut()
                {
                    host.record_vault_activity(frame.now_secs);
                    changed |= surface.react_wheel(x_pt, y_pt, delta_lines, mods, host);
                }
            }
            TickInput::PanePointerDown {
                pane_id,
                x_pt,
                y_pt,
                button,
                mods,
                clicks,
            } => {
                if vault_unlocked && !state.has_blocking_modal() {
                    state.snippets.set_input_focused(false);
                    state.port_forward.blur_form();
                    state.ai_assistant.composer_focused = false;
                    state.fleet_ui.focused_input = None;
                    state.sftp.blur_inline_inputs();
                    host.record_vault_activity(frame.now_secs);
                    if state.focused_pane_id != Some(pane_id) {
                        TerminalHost::push_command(host, AppCommand::FocusPane(pane_id));
                        changed |= drain_commands(state, host, frame);
                    }
                    if let Some(surface) = state.terminal_mut(pane_id) {
                        changed |= surface
                            .react_pointer_down_clicks(x_pt, y_pt, button, mods, clicks, host);
                    }
                }
            }
            TickInput::PanePointerDrag {
                pane_id,
                x_pt,
                y_pt,
                button,
                mods,
            } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    changed |= surface.react_pointer_drag(x_pt, y_pt, button, mods, host);
                }
            }
            TickInput::PanePointerUp {
                pane_id,
                x_pt,
                y_pt,
                button,
                mods,
                cancelled,
            } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    changed |= surface.react_pointer_up(x_pt, y_pt, button, mods, cancelled, host);
                }
            }
            TickInput::PanePointerMove {
                pane_id,
                x_pt,
                y_pt,
                mods,
            } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    changed |= surface.react_pointer_move(x_pt, y_pt, mods, host);
                    changed |= sync_plugin_hover_for_pane(state, host, pane_id);
                }
            }
            TickInput::PanePointerLeave { pane_id } => {
                if let Some(surface) = state.terminal_mut(pane_id) {
                    changed |= surface.react_pointer_leave();
                    changed |= sync_plugin_hover_for_pane(state, host, pane_id);
                }
            }
            TickInput::PaneWheel {
                pane_id,
                x_pt,
                y_pt,
                delta_lines,
                mods,
            } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    host.record_vault_activity(frame.now_secs);
                    changed |= surface.react_wheel(x_pt, y_pt, delta_lines, mods, host);
                }
            }
            TickInput::PaneHoverCardHovered { pane_id, hovered } => {
                if let Some(surface) = state.terminal_mut(pane_id) {
                    surface.set_hover_card_hovered(hovered);
                    if !hovered {
                        changed |= surface.react_pointer_leave();
                        changed |= sync_plugin_hover_for_pane(state, host, pane_id);
                    }
                }
            }
            TickInput::PaneHoverLinkAction { pane_id, action } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    host.record_vault_activity(frame.now_secs);
                    changed |= surface.react_hover_card_action(action, host);
                }
            }
            TickInput::PanePluginHoverAction { pane_id, action_id } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    host.record_vault_activity(frame.now_secs);
                    changed |= surface.react_plugin_hover_action(&action_id, host);
                }
            }
            TickInput::PointerSelectStart { x_pt, y_pt } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.focused_terminal_mut()
                {
                    changed |= surface.react_pointer_select_start(x_pt, y_pt);
                }
            }
            TickInput::PointerSelectMove { x_pt, y_pt } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.focused_terminal_mut()
                {
                    changed |= surface.react_pointer_select_move(x_pt, y_pt);
                }
            }
            TickInput::PointerSelectEnd {
                x_pt,
                y_pt,
                cancelled,
            } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.focused_terminal_mut()
                {
                    changed |= surface.react_pointer_select_end(x_pt, y_pt, cancelled);
                }
            }
            TickInput::PointerHover { x_pt, y_pt } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(pane_id) = state.focused_pane_id
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    changed |= surface.react_pointer_hover(x_pt, y_pt);
                    changed |= sync_plugin_hover_for_pane(state, host, pane_id);
                }
            }
            TickInput::PointerLeave => {
                if let Some(pane_id) = state.focused_pane_id
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    changed |= surface.react_pointer_leave();
                    changed |= sync_plugin_hover_for_pane(state, host, pane_id);
                }
            }
            TickInput::HoverCardHovered(hovered) => {
                if let Some(pane_id) = state.focused_pane_id
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    surface.set_hover_card_hovered(hovered);
                    if !hovered {
                        changed |= surface.react_pointer_leave();
                        changed |= sync_plugin_hover_for_pane(state, host, pane_id);
                    }
                }
            }
            TickInput::HoverLinkAction(action) => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.focused_terminal_mut()
                {
                    host.record_vault_activity(frame.now_secs);
                    changed |= surface.react_hover_card_action(action, host);
                }
            }
            TickInput::AuthDialog(action) => {
                if vault_unlocked {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.auth_dialog.apply_action(action);
                    if let Some((host_id, kind)) = state.auth_dialog.approval.take() {
                        host.audit_event(host_id, kind);
                    }
                }
            }
            TickInput::DangerDialog(action) => {
                if vault_unlocked {
                    host.record_vault_activity(frame.now_secs);
                    changed |= apply_danger_dialog_action(state, host, action, frame.now_secs);
                }
            }
            TickInput::ClientImport(input) => {
                if vault_unlocked && !state.has_security_modal() {
                    host.record_vault_activity(frame.now_secs);
                    match input {
                        ClientImportInput::StartParse { source, root_dir } => {
                            let aliases: HashSet<String> = host
                                .host_summaries()
                                .into_iter()
                                .map(|summary| summary.alias.to_ascii_lowercase())
                                .collect();
                            state
                                .shell_ui
                                .client_import
                                .open_scanning(source, &root_dir);
                            state.shell_ui.client_import.set_existing_aliases(aliases);
                            match host.start_client_import_parse(source, root_dir) {
                                Ok(()) => {
                                    changed = true;
                                }
                                Err(err) => {
                                    state.shell_ui.client_import.busy = false;
                                    state.shell_ui.client_import.error = Some(err);
                                    changed = true;
                                }
                            }
                        }
                        ClientImportInput::SetPolicy(policy) => {
                            changed |= state.shell_ui.client_import.set_policy(policy);
                        }
                        ClientImportInput::ConfirmApply => {
                            if let Some(report) = state.shell_ui.client_import.report.clone() {
                                let policy = state.shell_ui.client_import.policy;
                                let source = state
                                    .shell_ui
                                    .client_import
                                    .source
                                    .unwrap_or(vault_core::ClientImportSource::Xshell);
                                match host.apply_client_import(&report, policy, frame.now_secs) {
                                    Ok(summary) => {
                                        let notice = crate::client_import::format_import_summary(
                                            source, summary,
                                        );
                                        state.shell_ui.client_import.close();
                                        state.shell_ui.vault_security.status_notice = Some(notice);
                                        changed = true;
                                    }
                                    Err(err) => {
                                        state.shell_ui.client_import.error = Some(err);
                                        changed = true;
                                    }
                                }
                            }
                        }
                        ClientImportInput::Cancel => {
                            state.shell_ui.client_import.close();
                            changed = true;
                        }
                    }
                }
            }
            TickInput::HostExplorer(action) => {
                if vault_unlocked && !state.has_security_modal() {
                    host.record_vault_activity(frame.now_secs);
                    let is_save = matches!(
                        action,
                        HostExplorerAction::SaveHostEditor | HostExplorerAction::SaveHostDraft(_)
                    );
                    let reacted = state.host_explorer.react_action(action, host);
                    changed |= reacted;
                    if is_save && reacted {
                        if let Some(saved_id) = state.host_explorer.selected_host_id() {
                            state.strict_danger_guard_hosts.remove(&saved_id);
                            state.auto_expect_hosts.remove(&saved_id);
                        }
                        changed |= reconcile_auto_expect_output_streaming(state, host);
                    }
                }
            }
            TickInput::PortForward(action) => {
                if vault_unlocked && !state.has_security_modal() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.port_forward.react_action(action, host);
                }
            }
            TickInput::Snippets(action) => {
                if vault_unlocked && !state.has_security_modal() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.snippets.react_action(action, host);
                }
            }
            TickInput::AiAssistant(action) => {
                if vault_unlocked && !state.has_security_modal() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= handle_ai_assistant_action(state, host, action, frame.now_secs);
                }
            }
            TickInput::AiSelectionAction { pane_id, action } => {
                if vault_unlocked
                    && !state.has_blocking_modal()
                    && let Some(surface) = state.terminal_mut(pane_id)
                {
                    host.record_vault_activity(frame.now_secs);
                    changed |= surface.react_ai_selection_action(action, host);
                }
            }
            TickInput::AiSelectionExtracted {
                pane_id,
                purpose,
                text,
            } => {
                if vault_unlocked && !state.has_blocking_modal() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= handle_ai_selection_extracted(state, host, pane_id, purpose, text);
                }
            }
            TickInput::SaveSelectionAsSnippet { text } => {
                if vault_unlocked && !state.has_security_modal() {
                    host.record_vault_activity(frame.now_secs);
                    set_active_right_drawer_tab(state, host, Some(RightDrawerTab::Snippets));
                    let _ = state
                        .snippets
                        .react_action(SnippetsAction::OpenNewEditorWithBody(text), host);
                    changed = true;
                }
            }
            TickInput::ConfirmUpdateRestart => {
                if let Some(confirm) = state.shell_ui.update_restart_confirm.take() {
                    changed |= execute_staged_update_restart(state, host, confirm.staged_version);
                }
            }
            TickInput::CancelUpdateRestart => {
                if state.shell_ui.update_restart_confirm.take().is_some() {
                    changed = true;
                }
            }
            TickInput::WindowFocusChanged(focused) => {
                if state.window_focused != focused {
                    state.window_focused = focused;
                    changed = true;
                }
            }
            TickInput::OpenContainerExec(config) => {
                if vault_unlocked {
                    host.record_vault_activity(frame.now_secs);
                    match host.open_container_exec_tab(config) {
                        Ok(()) => {
                            state.upsert_async_toast(
                                ASYNC_TOAST_ADJACENT_SLOT,
                                ASYNC_TOAST_ADJACENT_KEY,
                                ToastTone::Loading,
                                "容器终端",
                                "正在连接容器终端...",
                                frame.now_secs,
                            );
                            changed = true;
                        }
                        Err(err) => {
                            if let Some(modal) = state.shell_ui.adjacent_session.as_mut() {
                                modal.error = Some(err.clone());
                            }
                            state.upsert_async_toast(
                                ASYNC_TOAST_ADJACENT_SLOT,
                                ASYNC_TOAST_ADJACENT_KEY,
                                ToastTone::Error,
                                "容器终端",
                                err,
                                frame.now_secs,
                            );
                            changed = true;
                        }
                    }
                }
            }
            TickInput::OpenSerial(config) => {
                if vault_unlocked {
                    host.record_vault_activity(frame.now_secs);
                    match host.open_serial_tab(config) {
                        Ok(()) => {
                            state.upsert_async_toast(
                                ASYNC_TOAST_ADJACENT_SLOT,
                                ASYNC_TOAST_ADJACENT_KEY,
                                ToastTone::Loading,
                                "串口终端",
                                "正在打开串口连接...",
                                frame.now_secs,
                            );
                            changed = true;
                        }
                        Err(err) => {
                            if let Some(modal) = state.shell_ui.adjacent_session.as_mut() {
                                modal.error = Some(err.clone());
                            }
                            state.upsert_async_toast(
                                ASYNC_TOAST_ADJACENT_SLOT,
                                ASYNC_TOAST_ADJACENT_KEY,
                                ToastTone::Error,
                                "串口终端",
                                err,
                                frame.now_secs,
                            );
                            changed = true;
                        }
                    }
                }
            }
            TickInput::SyncVault { test } => {
                let form = &mut state.shell_ui.vault_security.sync;
                if !form.busy && state.vault_status.lock_state.is_unlocked() {
                    let persisted = form.persisted_target();
                    let sync_res = match form.request(test) {
                        Ok(request) => {
                            // Persist non-secret sync target BEFORE starting the sync worker so
                            // `current_data_mut()` never cancels the newly spawned sync job.
                            if host.set_sync_target_settings(Some(persisted)).is_ok() {
                                host.mark_vault_dirty();
                            }
                            match host.start_vault_sync(request) {
                                Ok(()) => {
                                    form.busy = true;
                                    form.error = None;
                                    form.notice = None;
                                    Ok(())
                                }
                                Err(e) => {
                                    form.error = Some(e.clone());
                                    Err(e)
                                }
                            }
                        }
                        Err(e) => {
                            form.error = Some(e.clone());
                            Err(e)
                        }
                    };
                    match sync_res {
                        Ok(()) => {
                            let msg = if test {
                                "正在测试凭据库同步连接..."
                            } else {
                                "正在同步加密凭据库..."
                            };
                            state.upsert_async_toast(
                                ASYNC_TOAST_VAULT_SYNC_SLOT,
                                ASYNC_TOAST_VAULT_SYNC_KEY,
                                ToastTone::Loading,
                                "凭据库同步",
                                msg,
                                frame.now_secs,
                            );
                        }
                        Err(err) => {
                            state.upsert_async_toast(
                                ASYNC_TOAST_VAULT_SYNC_SLOT,
                                ASYNC_TOAST_VAULT_SYNC_KEY,
                                ToastTone::Error,
                                "凭据库同步",
                                err,
                                frame.now_secs,
                            );
                        }
                    }
                    changed = true;
                }
            }
            TickInput::Command(cmd) => {
                TerminalHost::push_command(host, cmd);
                changed = true;
            }
        }

        state.validate_consent(host, frame.now_secs);
        // Drain commands causally after each input so focus/tab/split transitions apply before
        // subsequent inputs queued in the same frame.
        changed |= drain_commands(state, host, frame);
    }

    changed
}

fn derive_active_environment_tokens(state: &mut AppState, host: &dyn TickHost, dark: bool) -> bool {
    let host_focused = host.focused_pane();
    // Main-window environment isolation stays anchored to the main window's focused Pane even
    // while keyboard focus is inside a detached secondary OS window (Red Line / #49).
    let main_window_pane = if host_focused
        .is_some_and(|p| state.workspace_layout.detached_window_for_pane(p).is_some())
    {
        state
            .workspace_layout
            .main_focused_pane_id()
            .or(host_focused)
    } else {
        host_focused
    };
    let focused_environment = main_window_pane
        .and_then(|id| host.pane_summary(id))
        .map(|s| s.environment)
        .unwrap_or(Environment::Dev);

    if state.active_tokens.environment != focused_environment || state.active_tokens.dark != dark {
        state.active_tokens = EnvironmentTokens::for_environment(focused_environment, dark);
        true
    } else {
        false
    }
}

fn drain_commands(state: &mut AppState, host: &mut dyn TickHost, frame: &FrameCtx) -> bool {
    let mut changed = false;
    loop {
        let mut batch_changed = false;
        while let Some(cmd) = host.pop_command() {
            if matches!(
                cmd,
                AppCommand::ReconnectHost { .. }
                    | AppCommand::SetOsc52ClipboardPolicy(_)
                    | AppCommand::LockVault
            ) {
                state.cancel_consent();
            }
            batch_changed |= route_command(state, host, cmd, frame.now_secs);
            state.validate_consent(host, frame.now_secs);
        }
        if !batch_changed {
            break;
        }
        changed = true;
        changed |= sync_post_command_dependents(state, host, frame);
    }
    changed
}

/// Phase 3 (`React`): applies app-level command side effects that must settle within the same
/// frame. Feature projections (`SFTP`, `Metrics`) are intentionally NOT derived here; the next
/// frame's `phase_derive` computes them exactly once (`CODING_STANDARDS.md` §1).
fn sync_post_command_dependents(
    state: &mut AppState,
    host: &mut dyn TickHost,
    frame: &FrameCtx,
) -> bool {
    let mut changed = false;
    let effective_dark = state.shell_ui.theme_mode.resolve(frame.dark);
    changed |= derive_active_environment_tokens(state, host, effective_dark);
    for progress in state.host_connection_progress.values_mut() {
        if progress.advance_animation(frame.now_secs) {
            changed = true;
        }
    }

    changed |= sync_focused_transport_status(state, host, frame.now_secs);
    changed |= reconcile_auto_expect_output_streaming(state, host);
    changed
}

/// Phase 2 (`Derive`) entry point: projects the focused **Pane**'s **Host**/CWD into the SFTP
/// feature. Pure; navigation commands/events are emitted later by `react_feature_syncs`.
fn derive_focused_sftp_target(state: &mut AppState, host: &dyn TickHost) -> bool {
    let sftp_ctx = host.focused_pane().and_then(|id| {
        host.pane_summary(id)
            .filter(|s| !s.is_local_transport())
            .map(|s| SftpTargetContext {
                pane_id: s.pane_id,
                host_id: s.host_id,
                host_label: s.host_label,
                cwd: s.cwd,
                connected: s.connected,
            })
    });
    state.sftp.derive_focused_pane(sftp_ctx.as_ref())
}

/// Phase 2 (`Derive`) entry point for the Metrics feature projection.
fn derive_metrics_target(state: &mut AppState, host: &dyn MetricsHost) -> bool {
    state.metrics_bar.sync_target(host)
}

/// Phase 3 (`React`) entry point: drains SFTP/Metrics effects queued by Phase 2 and synchronizes
/// the metrics poller target. Never runs feature `derive()`.
fn react_feature_syncs(state: &mut AppState, host: &mut dyn TickHost) -> bool {
    let mut changed = state.sftp.react_pending(host);
    changed |= state.metrics_bar.react_sync_target(host);
    changed |= reconcile_metrics_collection(state, host);
    changed
}

fn derive_pane_log_highlights(state: &mut AppState) -> bool {
    let mut changed = false;
    if !state.plugin_runtime.has_active_log_highlighter() {
        for (&pane_id, surface) in &mut state.terminals {
            if !surface.row_highlights().is_empty() {
                surface.clear_row_highlights();
                changed = true;
            }
            if let Some(cache) = state.highlight_caches.get_mut(&pane_id) {
                cache.invalidate();
            }
        }
        return changed;
    }
    for (&pane_id, surface) in &mut state.terminals {
        if !surface.visible() || surface.snapshot().grid.rows.is_empty() {
            continue;
        }
        let cache = state.highlight_caches.entry(pane_id).or_default();
        if cache.update_for_surface(
            &mut state.plugin_runtime,
            surface.snapshot(),
            surface.snapshot_revision(),
        ) {
            surface.set_row_highlights(cache.rows_cloned());
            changed = true;
        }
    }
    changed
}

fn sync_plugin_commands(state: &mut AppState, host: &dyn TickHost) -> bool {
    let focused_summary = state
        .focused_pane_id
        .and_then(|pane_id| host.pane_summary(pane_id));
    let ctx = PluginCommandContext {
        host_label: focused_summary.as_ref().map(|s| s.host_label.clone()),
        environment: focused_summary.as_ref().map(|s| s.environment),
        cwd: focused_summary.as_ref().and_then(|s| s.cwd.clone()),
        connected: focused_summary.as_ref().is_some_and(|s| s.connected),
    };
    let generation = state.plugin_runtime.commands_generation();
    let key = (generation, ctx);
    if state.last_plugin_commands_key.as_ref() == Some(&key) {
        return false;
    }
    let commands = if state.plugin_runtime.has_active_commands_plugins() {
        state.plugin_runtime.collect_commands(&key.1)
    } else {
        Vec::new()
    };
    state.last_plugin_commands_key = Some(key);
    state.host_explorer.set_plugin_commands(commands)
}

fn sync_visible_plugin_hover_cards(state: &mut AppState, host: &dyn TickHost) -> bool {
    let pane_ids: Vec<PaneId> = state
        .terminals
        .iter()
        .filter(|(_, surface)| {
            surface.visible()
                && (surface.hovered_cell().is_some() || surface.plugin_hover_card().is_some())
        })
        .map(|(&pane_id, _)| pane_id)
        .collect();
    let mut changed = false;
    for pane_id in pane_ids {
        changed |= sync_plugin_hover_for_pane(state, host, pane_id);
    }
    changed
}

fn sync_plugin_hover_for_pane(state: &mut AppState, host: &dyn TickHost, pane_id: PaneId) -> bool {
    let Some(surface) = state.terminals.get_mut(&pane_id) else {
        state.plugin_hover_eval_cache.remove(&pane_id);
        return false;
    };
    if !state.plugin_runtime.has_active_terminal_hover_plugins() {
        state.plugin_hover_eval_cache.remove(&pane_id);
        return surface.clear_plugin_hover_card();
    }
    if surface.hover_card_hovered() && surface.plugin_hover_card().is_some() {
        return false;
    }
    let Some((row, col)) = surface.hovered_cell() else {
        state.plugin_hover_eval_cache.remove(&pane_id);
        return surface.clear_plugin_hover_card();
    };
    let eval_key = PluginHoverEvalKey {
        pane_id,
        snapshot_revision: surface.snapshot_revision(),
        hover_generation: state.plugin_runtime.terminal_hover_generation(),
        row,
        col,
    };
    if state.plugin_hover_eval_cache.get(&pane_id) == Some(&eval_key) {
        return false;
    }
    state.plugin_hover_eval_cache.insert(pane_id, eval_key);

    let extracted = surface
        .snapshot()
        .grid
        .rows
        .get(row)
        .and_then(|vrow| extract_hover_token_from_row(vrow, col));
    let Some((line, token, token_start_col, token_end_col)) = extracted else {
        return surface.clear_plugin_hover_card();
    };
    let summary = host.pane_summary(pane_id);
    let hover_ctx = TerminalHoverContext {
        line,
        token,
        col,
        token_start_col,
        token_end_col,
        host_label: summary.as_ref().map(|s| s.host_label.clone()),
        environment: summary.map(|s| s.environment).unwrap_or(Environment::Dev),
    };
    let card = state.plugin_runtime.recognize_terminal_hover(&hover_ctx);
    surface.set_plugin_hover_card(Some(row), card)
}

fn execute_plugin_safe_action(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: Option<PaneId>,
    action: PluginSafeAction,
    now_secs: f64,
) -> bool {
    let Ok(safe_action) = action.validate_and_sanitize() else {
        return false;
    };
    match safe_action {
        PluginSafeAction::CopyText { text } => {
            let target_pane = pane_id.or(state.focused_pane_id).unwrap_or(PaneId(1));
            TerminalHost::emit_event(
                host,
                AppEvent::ClipboardCopyReady {
                    pane_id: target_pane,
                    text,
                },
            );
            true
        }
        PluginSafeAction::OpenUrl { url } => {
            TerminalHost::emit_event(host, AppEvent::OpenExternalUrlRequested { url });
            true
        }
        PluginSafeAction::InsertSnippetDraft { text } => {
            // Defense in depth: guarantee zero CR/LF bytes so a plugin can NEVER auto-execute
            // remote commands without explicit human confirmation / Danger Guard (Red Line #6).
            debug_assert!(!text.contains('\r') && !text.contains('\n'));
            let target_pane = pane_id.or(state.focused_pane_id);
            if let Some(pid) = target_pane
                && let Some(surface) = state.terminals.get(&pid)
                && (pane_id.is_some() || (!state.shell_ui.launch_mode && surface.visible()))
                && !surface.snapshot().is_alt_screen
                && host.pane_summary(pid).is_some_and(|s| s.connected)
                && !state.is_pane_write_locked(pid, now_secs)
            {
                send_pty_bytes_nonblocking(
                    state,
                    host,
                    pid,
                    Bytes::from(text.into_bytes()),
                    now_secs,
                );
                return true;
            }
            // Alternate screen (vim/less/top) or no open Pane: prefill the Snippet draft editor
            // without sending any bytes to the PTY.
            set_active_right_drawer_tab(state, host, Some(RightDrawerTab::Snippets));
            let _ = state
                .snippets
                .react_action(SnippetsAction::OpenNewEditorWithBody(text), host);
            true
        }
    }
}

fn resolve_auto_expect_stage(
    state: &AppState,
    host: &dyn TickHost,
    pane_id: PaneId,
) -> AutoExpectStage {
    if !state.plugin_runtime.has_active_auto_expect() {
        return AutoExpectStage::Inactive;
    }
    let Some(summary) = host.pane_summary(pane_id) else {
        return AutoExpectStage::Inactive;
    };
    if state.is_pane_bastion_interaction(pane_id)
        || host.is_pane_bastion_interaction(pane_id)
        || matches!(
            state.host_transport_states.get(&summary.host_id).copied(),
            Some(TransportSessionState::Connecting | TransportSessionState::Reconnecting { .. })
        )
    {
        return AutoExpectStage::BastionInteraction;
    }
    let bound_auto_expect = state
        .auto_expect_override(summary.host_id)
        .unwrap_or_else(|| host.is_host_auto_expect(summary.host_id));
    if bound_auto_expect {
        return AutoExpectStage::BoundHost;
    }
    AutoExpectStage::Inactive
}

fn arm_post_connect_bastion_for_host(
    state: &mut AppState,
    host: &dyn TickHost,
    host_id: HostId,
    fallback_pane: PaneId,
) {
    let mut matched = false;
    let pane_ids: Vec<PaneId> = state.terminals.keys().copied().collect();
    for pid in pane_ids {
        if host.pane_summary(pid).is_some_and(|s| s.host_id == host_id) {
            state.post_connect_bastion_panes.insert(pid);
            matched = true;
        }
    }
    if !matched {
        state.post_connect_bastion_panes.insert(fallback_pane);
    }
}

fn disarm_post_connect_bastion_for_host(
    state: &mut AppState,
    host: &dyn TickHost,
    host_id: HostId,
    fallback_pane: PaneId,
) {
    let mut matched = false;
    let pane_ids: Vec<PaneId> = state.terminals.keys().copied().collect();
    for pid in pane_ids {
        if host.pane_summary(pid).is_some_and(|s| s.host_id == host_id) {
            state.post_connect_bastion_panes.remove(&pid);
            matched = true;
        }
    }
    if !matched {
        state.post_connect_bastion_panes.remove(&fallback_pane);
    }
}

fn disarm_post_connect_bastion(state: &mut AppState, host: &mut dyn TickHost, pane_id: PaneId) {
    if state.post_connect_bastion_panes.remove(&pane_id) {
        let _ = reconcile_auto_expect_output_streaming(state, host);
    }
}

fn reconcile_auto_expect_output_streaming(state: &mut AppState, host: &mut dyn TickHost) -> bool {
    let pane_ids: Vec<PaneId> = state.terminals.keys().copied().collect();
    let mut changed = false;
    for pane_id in pane_ids {
        let desired = resolve_auto_expect_stage(state, host, pane_id) != AutoExpectStage::Inactive;
        let current = state
            .synced_output_line_enabled
            .get(&pane_id)
            .copied()
            .unwrap_or(false);
        if current != desired {
            state.synced_output_line_enabled.insert(pane_id, desired);
            let _ = host.send_vt_control(pane_id, VtControl::SetOutputLineEnabled(desired));
            changed = true;
        }
    }
    changed
}

fn reconcile_osc52_read_gates(state: &mut AppState, host: &mut dyn TickHost) -> bool {
    let policy = host.osc52_clipboard_policy();
    let pane_ids: Vec<PaneId> = state.terminals.keys().copied().collect();
    let mut changed = false;
    for pane_id in pane_ids {
        let desired = state.vault_status.lock_state.is_unlocked()
            && host
                .pane_summary(pane_id)
                .is_some_and(|s| s.connected && policy.allows_read(s.environment));
        let current = state.synced_osc52_read_allowed.get(&pane_id).copied();
        if current != Some(desired) {
            if host.send_vt_control(pane_id, VtControl::SetOsc52ReadAllowed(desired)) {
                state.synced_osc52_read_allowed.insert(pane_id, desired);
                changed = true;
            } else {
                state.synced_osc52_read_allowed.remove(&pane_id);
            }
        }
    }
    changed
}

fn cleanup_closed_pane_ui_state(state: &mut AppState, pane_id: PaneId) {
    state.highlight_caches.remove(&pane_id);
    state.plugin_hover_eval_cache.remove(&pane_id);
    state.bastion_interaction_panes.remove(&pane_id);
    state.post_connect_bastion_panes.remove(&pane_id);
    state.synced_output_line_enabled.remove(&pane_id);
    state.synced_osc52_read_allowed.remove(&pane_id);
    state.pane_locks.remove(&pane_id);
    state.pane_unlock_countdowns.remove(&pane_id);
    state.ai_assistant.last_command_outputs.remove(&pane_id);
    state.ai_assistant.last_output_request.remove(&pane_id);
    state.osc7_capable_panes.remove(&pane_id);
    if state
        .pending_cwd_probe
        .is_some_and(|probe| probe.pane_id == pane_id)
    {
        state.pending_cwd_probe = None;
    }
    if state.last_sftp_sync_pane == Some(pane_id) {
        state.last_sftp_sync_pane = None;
    }
}

fn cleanup_closed_pane_plugin_state(state: &mut AppState, pane_id: PaneId) {
    cleanup_closed_pane_ui_state(state, pane_id);
    state.plugin_runtime.clear_auto_expect_pane(pane_id);
}

fn remove_closed_pane_state(state: &mut AppState, pane_id: PaneId) {
    state.terminals.remove(&pane_id);
    cleanup_closed_pane_plugin_state(state, pane_id);
    state
        .pending_pty_outbound
        .retain(|(queued_pane, _)| *queued_pane != pane_id);
}

fn clear_orphaned_host_connection_progress(
    state: &mut AppState,
    host: &dyn TickHost,
    host_id: HostId,
) {
    let still_open = state
        .workspace_layout
        .all_pane_ids()
        .into_iter()
        .any(|pid| host.pane_summary(pid).is_some_and(|s| s.host_id == host_id));
    if !still_open && let Some(progress) = state.host_connection_progress.get_mut(&host_id) {
        progress.reveal_animation_active = false;
        progress.showing_failed_card = false;
    }
}

/// Initializes default read-only locks for newly observed **Panes** (default-on for `prod`
/// **Environments** when enabled) and derives live timed-unlock countdowns purely from `now_secs`.
fn sync_pane_read_only_locks(state: &mut AppState, host: &dyn TickHost, now_secs: f64) -> bool {
    let mut changed = false;
    let mut live: HashSet<PaneId> = state.workspace_layout.all_pane_ids().into_iter().collect();
    for summary in host.snippet_pane_summaries() {
        live.insert(summary.pane_id);
    }
    let before_locks = state.pane_locks.len();
    state.pane_locks.retain(|pid, _| live.contains(pid));
    state
        .pane_unlock_countdowns
        .retain(|pid, _| live.contains(pid));
    if state.pane_locks.len() != before_locks {
        changed = true;
    }
    for pane_id in live {
        changed |= ensure_pane_read_only_lock(state, host, pane_id);
    }
    let mut next_countdowns = HashMap::new();
    for (&pane_id, lock) in &state.pane_locks {
        if let Some(remaining) = lock.unlock_remaining_secs(now_secs) {
            next_countdowns.insert(pane_id, remaining);
        }
    }
    if state.pane_unlock_countdowns != next_countdowns {
        state.pane_unlock_countdowns = next_countdowns;
        changed = true;
    }
    changed
}

/// Inserts the default read-only lock state for `pane_id` if it has not been initialized yet.
///
/// Only the plain local workstation shell (`LOCAL_SHELL_HOST_ID`) is exempt; `prod` SSH,
/// `prod` Container Exec (`kubectl`/`docker`), and `prod` Serial sessions all receive the
/// default read-only lock when `prod_read_only_default` is enabled.
fn ensure_pane_read_only_lock(state: &mut AppState, host: &dyn TickHost, pane_id: PaneId) -> bool {
    if state.pane_locks.contains_key(&pane_id) {
        return false;
    }
    let Some(summary) = host.pane_summary(pane_id) else {
        return false;
    };
    let locked = state.prod_read_only_default
        && summary.environment == Environment::Prod
        && summary.host_id != app_kernel::LOCAL_SHELL_HOST_ID;
    state.pane_locks.insert(
        pane_id,
        PaneReadOnlyLock {
            locked,
            timed_unlock_until_secs: None,
        },
    );
    true
}

/// Initializes default read-only lock entries for all panes already present in `workspace_layout`
/// during desktop startup so the very first rendered frame displays the lock icon and cue before
/// any user input arrives.
pub fn sync_initial_pane_locks(state: &mut AppState, host: &dyn TickHost) {
    state.prod_read_only_default = host.prod_read_only_default();
    for pane_id in state.workspace_layout.all_pane_ids() {
        let _ = ensure_pane_read_only_lock(state, host, pane_id);
    }
}

fn sync_focus_flags(state: &mut AppState, focused: Option<PaneId>) {
    state.focused_pane_id = focused;
    for (pid, surface) in &mut state.terminals {
        surface.set_focused(Some(*pid) == focused);
    }
}

fn flush_ingested_cwd_updates(state: &mut AppState, host: &mut dyn TickHost) -> bool {
    let mut deferred = Vec::new();
    let mut title_candidates: Vec<(PaneId, String)> = Vec::new();
    let mut updated = false;
    while let Some(cmd) = host.pop_command() {
        match cmd {
            AppCommand::UpdatePaneCwd { pane_id, cwd } => {
                state.osc7_capable_panes.insert(pane_id);
                host.update_pane_cwd(pane_id, cwd.clone());
                TerminalHost::emit_event(host, AppEvent::PaneCwdChanged { pane_id, cwd });
                updated = true;
            }
            AppCommand::UpdatePaneTitle { pane_id, title } => {
                title_candidates.push((pane_id, title.clone()));
                deferred.push(AppCommand::UpdatePaneTitle { pane_id, title });
            }
            other => deferred.push(other),
        }
    }
    for (pane_id, title) in title_candidates {
        if !state.osc7_capable_panes.contains(&pane_id)
            && let Some(cwd) = app_kernel::extract_cwd_from_terminal_title(&title)
            && host
                .pane_summary(pane_id)
                .is_some_and(|summary| summary.cwd.as_deref() != Some(cwd.as_str()))
        {
            host.update_pane_cwd(pane_id, cwd.clone());
            TerminalHost::emit_event(host, AppEvent::PaneCwdChanged { pane_id, cwd });
            updated = true;
        }
    }
    for cmd in deferred {
        TerminalHost::push_command(host, cmd);
    }
    updated
}

fn flush_probed_cwd_updates(host: &mut dyn TickHost) -> bool {
    let mut deferred = Vec::new();
    let mut updated = false;
    while let Some(cmd) = host.pop_command() {
        match cmd {
            AppCommand::UpdatePaneCwd { pane_id, cwd } => {
                host.update_pane_cwd(pane_id, cwd.clone());
                TerminalHost::emit_event(host, AppEvent::PaneCwdChanged { pane_id, cwd });
                updated = true;
            }
            other => deferred.push(other),
        }
    }
    for cmd in deferred {
        TerminalHost::push_command(host, cmd);
    }
    updated
}

/// Extracts an unambiguous POSIX directory (`/…`, `~`, or `~/…`) from the cursor row of a
/// primary-screen terminal snapshot (Layer 3 zero-RTT fallback when OSC 7 and OSC 0/2 are absent).
fn infer_pane_cwd_from_snapshot(state: &AppState, pane_id: PaneId) -> Option<String> {
    let surface = state.terminal(pane_id)?;
    let snap = surface.snapshot();
    if snap.is_alt_screen || !snap.grid.cursor.in_viewport {
        return None;
    }
    let row_text = snap.grid.row_text(usize::from(snap.grid.cursor.row))?;
    app_kernel::extract_cwd_from_prompt_line(&row_text)
}

fn can_probe_pane_cwd(state: &AppState, host: &dyn TickHost, pane_id: PaneId) -> Option<HostId> {
    if !state.vault_status.lock_state.is_unlocked()
        || !state.sftp.follow_cwd()
        || state.osc7_capable_panes.contains(&pane_id)
    {
        return None;
    }
    let summary = host.pane_summary(pane_id)?;
    if !summary.connected || summary.is_local_transport() {
        return None;
    }
    Some(summary.host_id)
}

fn trigger_cwd_sync_probe(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: PaneId,
    now_secs: f64,
    delay_secs: Option<f64>,
) -> bool {
    let Some(host_id) = can_probe_pane_cwd(state, host, pane_id) else {
        return false;
    };
    if let Some(delay) = delay_secs {
        state.pending_cwd_probe = Some(PendingCwdProbe {
            host_id,
            pane_id,
            due_secs: now_secs + delay,
        });
        return true;
    }
    if state
        .pending_cwd_probe
        .is_some_and(|probe| probe.pane_id == pane_id)
    {
        state.pending_cwd_probe = None;
    }
    if let Some(cwd) = infer_pane_cwd_from_snapshot(state, pane_id)
        && host
            .pane_summary(pane_id)
            .is_some_and(|summary| summary.cwd.as_deref() != Some(cwd.as_str()))
    {
        host.update_pane_cwd(pane_id, cwd.clone());
        TerminalHost::emit_event(host, AppEvent::PaneCwdChanged { pane_id, cwd });
        let _ = derive_focused_sftp_target(state, &*host);
        let _ = state.sftp.react_pending(host);
    }
    TerminalHost::push_command(host, AppCommand::SftpProbeTerminalCwd { host_id, pane_id });
    true
}

fn reconcile_sftp_cwd_sync_probes(
    state: &mut AppState,
    host: &mut dyn TickHost,
    now_secs: f64,
) -> bool {
    let mut changed = false;
    if !state.vault_status.lock_state.is_unlocked() || !state.sftp.follow_cwd() {
        state.pending_cwd_probe = None;
        state.last_sftp_sync_pane = state.focused_pane_id;
        return false;
    }

    if state.sftp.panel_open() {
        if state.last_sftp_sync_pane != state.focused_pane_id {
            state.last_sftp_sync_pane = state.focused_pane_id;
            if let Some(pane_id) = state.focused_pane_id {
                changed |= trigger_cwd_sync_probe(state, host, pane_id, now_secs, None);
            }
        }
        if let Some(probe) = state.pending_cwd_probe
            && now_secs >= probe.due_secs
        {
            state.pending_cwd_probe = None;
            if state.focused_pane_id == Some(probe.pane_id) {
                changed |= trigger_cwd_sync_probe(state, host, probe.pane_id, now_secs, None);
            }
        }
    } else {
        state.last_sftp_sync_pane = state.focused_pane_id;
        state.pending_cwd_probe = None;
    }

    changed
}

fn reconcile_metrics_collection(state: &mut AppState, host: &mut dyn TickHost) -> bool {
    let enabled = state.metrics_bar.is_enabled();
    let target_pane = if enabled {
        state.metrics_bar.target().map(|t| t.pane_id)
    } else {
        None
    };
    let desired = (enabled, target_pane);
    if state.last_synced_metrics_collection == Some(desired) {
        return false;
    }
    state.last_synced_metrics_collection = Some(desired);
    host.sync_metrics_collection(enabled, target_pane);
    true
}

fn sync_layout_projection(state: &mut AppState, host: &dyn TickHost) {
    state.workspace_layout = host.workspace_layout();
    state.active_tab_id = state.workspace_layout.active_tab_id;
    state.tab_command_alerts.remove(&state.active_tab_id);
}

/// Reconciles `AppState.terminals` with layout/Pane changes produced by `tmux -CC` native Tab/Pane
/// mapping (creates VT surfaces for new mapped Panes, drops closed ones, updates visibility/focus).
fn sync_tmux_workspace_state(state: &mut AppState, host: &mut dyn TickHost) -> bool {
    let layout = host.workspace_layout();
    let live: HashSet<PaneId> = layout.all_pane_ids().into_iter().collect();
    let stale: Vec<PaneId> = state
        .terminals
        .keys()
        .copied()
        .filter(|pane_id| !live.contains(pane_id))
        .collect();
    for pane_id in stale {
        remove_closed_pane_state(state, pane_id);
    }
    let visible: HashSet<PaneId> = layout.visible_pane_ids().into_iter().collect();
    let focused = host.focused_pane().or(layout.focused_pane_id);
    let appearance = state.terminal_appearance.clone();
    let mut added = false;
    for pane_id in layout.all_pane_ids() {
        if let std::collections::btree_map::Entry::Vacant(entry) = state.terminals.entry(pane_id) {
            let is_visible = visible.contains(&pane_id);
            entry.insert(TerminalSurfaceState::with_initial_state_and_appearance(
                pane_id,
                is_visible,
                focused == Some(pane_id),
                appearance.clone(),
            ));
            let _ = host.send_vt_control(
                pane_id,
                VtControl::ApplyAppearance(Box::new(vt_appearance_config_from(&appearance))),
            );
            let _ = ensure_pane_read_only_lock(state, host, pane_id);
            added = true;
        }
    }
    for (&pane_id, surface) in state.terminals.iter_mut() {
        let should_be_visible = visible.contains(&pane_id);
        if surface.visible() != should_be_visible {
            let _ = surface.react_set_visible(should_be_visible, host);
        }
    }
    state.workspace_layout = layout;
    state.active_tab_id = state.workspace_layout.active_tab_id;
    state.tab_command_alerts.remove(&state.active_tab_id);
    state.prune_broadcast_state();
    sync_focus_flags(state, focused);
    host.mark_layout_dirty();
    added
}

fn apply_visibility_diff(
    state: &mut AppState,
    host: &mut dyn TickHost,
    diff: &WorkspaceVisibilityDiff,
) {
    for &pane_id in &diff.hidden {
        if let Some(surface) = state.terminals.get_mut(&pane_id) {
            surface.set_focused(false);
            let _ = surface.react_set_visible(false, host);
        } else {
            TerminalHost::push_command(
                host,
                AppCommand::SetPaneVisibility {
                    pane_id,
                    visible: false,
                },
            );
        }
    }
    for &pane_id in &diff.shown {
        if let Some(surface) = state.terminals.get_mut(&pane_id) {
            let _ = surface.react_set_visible(true, host);
        } else {
            TerminalHost::push_command(
                host,
                AppCommand::SetPaneVisibility {
                    pane_id,
                    visible: true,
                },
            );
        }
    }
}

fn flush_pending_pty_outbound(
    state: &mut AppState,
    host: &mut dyn TickHost,
    now_secs: f64,
) -> bool {
    let mut changed = false;
    let mut remaining = VecDeque::with_capacity(state.pending_pty_outbound.len());
    let mut full_panes: HashSet<PaneId> = HashSet::new();
    let mut disconnected_panes: HashSet<PaneId> = HashSet::new();

    while let Some((pane_id, outbound)) = state.pending_pty_outbound.pop_front() {
        if matches!(&outbound, PtyOutbound::Bytes(_) | PtyOutbound::Signal(_))
            && state.is_pane_write_locked(pane_id, now_secs)
        {
            // A Pane locked while bytes or signals were queued behind backpressure must never leak them.
            changed = true;
            continue;
        }
        if disconnected_panes.contains(&pane_id) {
            continue;
        }
        if full_panes.contains(&pane_id) {
            remaining.push_back((pane_id, outbound));
            continue;
        }
        match host.try_send_pty(pane_id, outbound.clone()) {
            PtySendResult::Sent => {
                changed = true;
            }
            PtySendResult::Full => {
                full_panes.insert(pane_id);
                remaining.push_back((pane_id, outbound));
            }
            PtySendResult::Disconnected => {
                disconnected_panes.insert(pane_id);
                remaining.retain(|(queued_pane, _)| *queued_pane != pane_id);
                TerminalHost::emit_event(host, AppEvent::PtyDisconnected { pane_id });
                changed = true;
            }
        }
    }
    state.pending_pty_outbound = remaining;
    changed
}

fn clear_vault_password_inputs(state: &mut AppState) {
    state.vault_password_input.clear();
    state.vault_password_edit.text.zeroize();
    state.vault_password_edit.replace_text("");
}

fn append_vault_password_text(state: &mut AppState, text_input: &str) -> bool {
    let mut pushed = false;
    for ch in text_input.chars() {
        if !ch.is_control() {
            let mut buf = [0u8; 4];
            state
                .vault_password_input
                .push_str(ch.encode_utf8(&mut buf));
            pushed = true;
        }
    }
    if pushed {
        state.vault_password_edit.text.zeroize();
        state
            .vault_password_edit
            .replace_text(state.vault_password_input.expose());
    }
    pushed
}

fn reset_ui_on_vault_lock(state: &mut AppState) {
    state.vault_unlock_in_flight = false;
    clear_vault_password_inputs(state);
    state.vault_dirty_since = None;
    state.last_host_plugin_settings = None;
    state.last_host_terminal_appearance = None;
    state.last_host_keybind_overrides = None;
    state.last_host_osc52_policy = None;
    state.last_host_desktop_notify = None;
    state.last_host_prod_read_only_default = None;
    state.pending_terminal_appearance_sync = false;
    state.audit_view.reset_on_lock();
    state.shell_ui.close_all_popovers();
    state.shell_ui.close_settings();
    state.shell_ui.ssh_diag_open = false;
    state.shell_ui.plugin_trust_dialog = None;
    state.shell_ui.delete_confirm = None;
    state.shell_ui.workspace_preset_modal = None;
    state.shell_ui.adjacent_session = None;
    state.pending_adjacent_opens.clear();
    state.pending_pty_outbound.clear();
    state.host_transport_errors.clear();
    state.host_connection_progress.clear();
    state.last_transport_error = None;
    state.tmux_sync_pending = false;
    state.shell_ui.client_import.reset_on_vault_lock();
    state.auth_dialog.clear_on_vault_lock();
    let _ = state.danger_dialog.take_active();
    state.sftp.reset_on_vault_lock();
    state.host_explorer.close_quick_connect();
    state.host_explorer.editor_mut().close();
    state.host_explorer.group_editor_mut().close();
    for surface in state.terminals.values_mut() {
        surface.reset_ai_popover();
    }
    state.fleet_results.clear();
    state.fleet_ui.reset_on_vault_lock();
    state.shell_ui.vault_security.reset_all();
    state.shell_ui.vault_backup.reset_all();
    state.shell_ui.ssh_key_manager.clear_transient();
    state.shell_ui.plugin_settings_ui.clear_transient();
    state
        .shell_ui
        .plugin_settings_ui
        .pending_trust_dialog_target = None;
    state.shell_ui.keybinds_ui.clear_transient();
    state.shell_ui.ai_settings.reset_all();
    state.ai_assistant.reset_on_vault_lock();
    state.shell_ui.recording_toast = None;
    state.shell_ui.update_restart_confirm = None;
    state.async_toasts.clear();
    state.status_toast_resolved = None;
    state.status_toast_non_loading_since = None;
    state.status_toast_dismissed = false;
    state.auto_opened_transfer_ids.clear();
    state.osc7_capable_panes.clear();
    state.pending_cwd_probe = None;
    state.last_sftp_sync_pane = None;
}

/// Extracts the appropriate Vault unlock/initialization command for the current lock state,
/// clearing both lock-screen password buffers immediately.
pub fn take_vault_unlock_command(state: &mut AppState) -> Option<AppCommand> {
    if state.vault_unlock_in_flight {
        return None;
    }
    let take_password = |state: &mut AppState| -> RedactedString {
        let raw = if !state.vault_password_edit.text.is_empty() {
            state.vault_password_edit.text.clone()
        } else {
            state.vault_password_input.expose().to_owned()
        };
        let password = RedactedString::new(raw);
        clear_vault_password_inputs(state);
        password
    };
    match state.vault_status.lock_state {
        VaultLockState::Locked {
            mode: VaultUnlockMode::Keyring,
        } => {
            clear_vault_password_inputs(state);
            Some(AppCommand::UnlockVaultWithKeyring)
        }
        VaultLockState::Locked {
            mode: VaultUnlockMode::Argon2id,
        } => Some(AppCommand::UnlockVaultWithPassword {
            password: take_password(state),
        }),
        VaultLockState::KeyringUnavailableFallbackRequired { .. } => {
            Some(AppCommand::InitializeVaultArgon2 {
                password: take_password(state),
            })
        }
        VaultLockState::Unlocked { .. } => None,
    }
}

fn react_vault_lock_key(
    state: &mut AppState,
    host: &mut dyn TickHost,
    key: &TerminalKey,
    mods: TerminalModifiers,
) -> bool {
    if state.vault_unlock_in_flight {
        return true;
    }
    if mods.ctrl || mods.alt || mods.super_key {
        return false;
    }
    if matches!(
        state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Keyring
        }
    ) {
        if *key == TerminalKey::Enter {
            if let Some(cmd) = take_vault_unlock_command(state) {
                TerminalHost::push_command(host, cmd);
            }
            return true;
        }
        return false;
    }
    match key {
        TerminalKey::Text(text) => append_vault_password_text(state, text),
        TerminalKey::Backspace => {
            let popped = state.vault_password_input.pop().is_some();
            if popped {
                state.vault_password_edit.text.zeroize();
                state
                    .vault_password_edit
                    .replace_text(state.vault_password_input.expose());
            }
            popped
        }
        TerminalKey::Escape => {
            let had_input = !state.vault_password_input.is_empty()
                || !state.vault_password_edit.text.is_empty();
            clear_vault_password_inputs(state);
            had_input
        }
        TerminalKey::Enter => {
            if let Some(cmd) = take_vault_unlock_command(state) {
                TerminalHost::push_command(host, cmd);
                return true;
            }
            false
        }
        _ => false,
    }
}

fn send_pty_nonblocking(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: PaneId,
    outbound: PtyOutbound,
) {
    // Preserve FIFO ordering if this Pane already has buffered outbound messages waiting for space.
    if state
        .pending_pty_outbound
        .iter()
        .any(|(queued_pane, _)| *queued_pane == pane_id)
    {
        enqueue_pending_pty_outbound(state, host, pane_id, outbound);
        return;
    }

    match host.try_send_pty(pane_id, outbound.clone()) {
        PtySendResult::Sent => {}
        PtySendResult::Full => {
            enqueue_pending_pty_outbound(state, host, pane_id, outbound);
        }
        PtySendResult::Disconnected => {
            state
                .pending_pty_outbound
                .retain(|(queued_pane, _)| *queued_pane != pane_id);
            TerminalHost::emit_event(host, AppEvent::PtyDisconnected { pane_id });
        }
    }
}

/// Sends PTY bytes only when `pane_id` is not read-only write-locked at `now_secs`.
/// Single defense-in-depth sink for all keyboard / paste / **Snippet** / plugin byte writes.
fn send_pty_bytes_nonblocking(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: PaneId,
    bytes: Bytes,
    now_secs: f64,
) {
    if state.is_pane_write_locked(pane_id, now_secs) {
        return;
    }
    send_pty_nonblocking(state, host, pane_id, PtyOutbound::Bytes(bytes));
}

fn writable_targets(state: &AppState, targets: Vec<PaneId>, now_secs: f64) -> Vec<PaneId> {
    targets
        .into_iter()
        .filter(|pane_id| !state.is_pane_write_locked(*pane_id, now_secs))
        .collect()
}

fn enqueue_pending_pty_outbound(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: PaneId,
    outbound: PtyOutbound,
) {
    if state.pending_pty_outbound.len() < PENDING_PTY_OUTBOUND_CAPACITY {
        state.pending_pty_outbound.push_back((pane_id, outbound));
    } else {
        if let Some(surface) = state.terminals.get_mut(&pane_id) {
            surface.record_backpressure_drop();
        }
        TerminalHost::emit_event(host, AppEvent::PtyBackpressure { pane_id });
    }
}

/// Focuses `pane_id`, reconciles Tab/Pane visibility diffs, marks layout dirty when needed,
/// and syncs the per-Tab right drawer if the active Tab changed. Returns `true` when
/// `state.active_tab_id` changed.
fn focus_pane_and_sync_visibility(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: PaneId,
) -> bool {
    let prev_focused = state.focused_pane_id;
    let prev_active_tab = state.active_tab_id;
    let prev_visible = state.workspace_layout.visible_pane_ids();
    host.set_focused_pane(pane_id);
    sync_layout_projection(state, host);
    let next_visible = state.workspace_layout.visible_pane_ids();
    if prev_visible != next_visible {
        let next_set: HashSet<PaneId> = next_visible.iter().copied().collect();
        let prev_set: HashSet<PaneId> = prev_visible.iter().copied().collect();
        let diff = WorkspaceVisibilityDiff {
            hidden: prev_visible
                .into_iter()
                .filter(|p| !next_set.contains(p))
                .collect(),
            shown: next_visible
                .into_iter()
                .filter(|p| !prev_set.contains(p))
                .collect(),
        };
        apply_visibility_diff(state, host, &diff);
        host.mark_layout_dirty();
    } else if prev_focused != Some(pane_id) {
        host.mark_layout_dirty();
    }
    sync_focus_flags(state, Some(pane_id));
    let tab_changed = prev_active_tab != state.active_tab_id;
    if tab_changed {
        sync_right_drawer_for_active_tab(state, host);
    }
    tab_changed
}

/// Applies the shared Pane/Tab wiring after opening a Container Exec or Serial **Pane**.
fn apply_adjacent_terminal_tab_opened(
    state: &mut AppState,
    host: &mut dyn TickHost,
    out: OpenHostPaneOutcome,
) -> bool {
    let appearance = state.terminal_appearance.clone();
    state.terminals.insert(
        out.pane_id,
        TerminalSurfaceState::with_initial_state_and_appearance(
            out.pane_id,
            true,
            true,
            appearance.clone(),
        ),
    );
    let _ = host.send_vt_control(
        out.pane_id,
        VtControl::ApplyAppearance(Box::new(vt_appearance_config_from(&appearance))),
    );
    apply_visibility_diff(state, host, &out.visibility);
    sync_layout_projection(state, host);
    sync_focus_flags(state, Some(out.pane_id));
    let _ = ensure_pane_read_only_lock(state, host, out.pane_id);
    host.mark_layout_dirty();
    state.shell_ui.launch_mode = false;
    state.shell_ui.connection_stage = None;
    state.shell_ui.adjacent_session = None;
    init_new_tab_right_drawer(state, host, out.tab_id);
    TerminalHost::emit_event(
        host,
        AppEvent::TabCreated {
            tab_id: out.tab_id,
            pane_id: out.pane_id,
        },
    );
    TerminalHost::emit_event(
        host,
        AppEvent::HostPaneOpened {
            host_id: out.host_id,
            tab_id: out.tab_id,
            pane_id: out.pane_id,
        },
    );
    true
}

fn begin_host_progress_from_host(
    state: &mut AppState,
    host: &dyn TickHost,
    host_id: HostId,
    now_secs: f64,
) {
    let summary = host
        .host_summaries()
        .into_iter()
        .find(|h| h.host_id == host_id);
    let (endpoint, jump_label, auth_hint) = match summary {
        Some(h) => {
            let user = h
                .user
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .unwrap_or("root");
            let ep = format!("{user}@{}:{}", h.hostname, h.port);
            let jump = if !h.jump_chain.is_empty() {
                Some(h.jump_chain.join(" → "))
            } else if h.proxy.mode != app_kernel::HostProxyMode::Direct {
                Some(h.proxy.display_label())
            } else {
                None
            };
            let auth = match h.auth_mode {
                app_kernel::HostAuthMode::Password => "密码认证",
                app_kernel::HostAuthMode::PrivateKey => "私钥认证",
                app_kernel::HostAuthMode::PasswordPrompt => "询问密码",
                app_kernel::HostAuthMode::Fido2 => "硬件安全密钥",
                app_kernel::HostAuthMode::Agent => "SSH Agent",
            }
            .to_owned();
            (ep, jump, auth)
        }
        None => (format!("Host #{}", host_id.0), None, "SSH 认证".to_owned()),
    };
    state.begin_host_connection_progress(host_id, endpoint, jump_label, auth_hint, now_secs);
}

fn apply_opened_host_pane(
    state: &mut AppState,
    host: &mut dyn TickHost,
    out: OpenHostPaneOutcome,
    now_secs: f64,
) -> bool {
    let visible = host.workspace_summary().active_tab_id == out.tab_id;
    let appearance = state.terminal_appearance.clone();
    state.terminals.insert(
        out.pane_id,
        TerminalSurfaceState::with_initial_state_and_appearance(
            out.pane_id,
            visible,
            visible,
            appearance.clone(),
        ),
    );
    let _ = host.send_vt_control(
        out.pane_id,
        VtControl::ApplyAppearance(Box::new(vt_appearance_config_from(&appearance))),
    );
    apply_visibility_diff(state, host, &out.visibility);
    sync_layout_projection(state, host);
    sync_focus_flags(state, Some(out.pane_id));
    let _ = ensure_pane_read_only_lock(state, host, out.pane_id);
    host.mark_layout_dirty();
    state.shell_ui.launch_mode = false;
    state.shell_ui.connection_stage = None;
    state.host_transport_errors.remove(&out.host_id);
    state
        .host_transport_states
        .entry(out.host_id)
        .or_insert(TransportSessionState::Connecting);
    if !host
        .pane_summary(out.pane_id)
        .is_some_and(|s| s.connected || s.is_local_transport())
    {
        begin_host_progress_from_host(state, host, out.host_id, now_secs);
    }
    if out.created_tab {
        init_new_tab_right_drawer(state, host, out.tab_id);
        TerminalHost::emit_event(
            host,
            AppEvent::TabCreated {
                tab_id: out.tab_id,
                pane_id: out.pane_id,
            },
        );
    } else if let (Some(split_id), Some(parent_pane_id), Some(axis)) =
        (out.split_id, out.parent_pane_id, out.split_axis)
    {
        TerminalHost::emit_event(
            host,
            AppEvent::PaneSplit {
                tab_id: out.tab_id,
                split_id,
                parent_pane_id,
                new_pane_id: out.pane_id,
                axis,
            },
        );
    }
    if let Some(path) = host.pane_recording_path(out.pane_id) {
        state.shell_ui.recording_toast = Some(crate::ui_overlays::RecordingToastState::Started {
            pane_id: out.pane_id,
            path,
            copied: false,
            created_at_secs: now_secs,
        });
    }
    TerminalHost::emit_event(
        host,
        AppEvent::HostPaneOpened {
            host_id: out.host_id,
            tab_id: out.tab_id,
            pane_id: out.pane_id,
        },
    );
    true
}

/// Opens or focuses a terminal **Pane** on `host_id`, then dispatches
/// `tail -f <shell-escaped-path>` through the central **Danger Guard** / read-only lock path.
fn handle_sftp_tail_follow(
    state: &mut AppState,
    host: &mut dyn TickHost,
    host_id: HostId,
    remote_path: &str,
    now_secs: f64,
) -> bool {
    let mut candidate: Option<PaneId> = None;
    for tab in &state.workspace_layout.tabs {
        for pane_id in tab.pane_ids() {
            if host
                .pane_summary(pane_id)
                .is_some_and(|summary| summary.host_id == host_id)
            {
                candidate = Some(pane_id);
                break;
            }
        }
        if candidate.is_some() {
            break;
        }
    }
    if let Some(focused) = state.focused_pane_id
        && host
            .pane_summary(focused)
            .is_some_and(|summary| summary.host_id == host_id)
    {
        candidate = Some(focused);
    }

    let pane_id = match candidate {
        Some(pane_id) => pane_id,
        None => match host.open_host_pane(host_id, OpenHostTarget::NewTab) {
            Ok(out) => {
                let new_pane_id = out.pane_id;
                apply_opened_host_pane(state, host, out, now_secs);
                new_pane_id
            }
            Err(reason) => {
                TerminalHost::emit_event(host, AppEvent::HostPaneOpenFailed { host_id, reason });
                return true;
            }
        },
    };

    if state.focused_pane_id != Some(pane_id) {
        state.shell_ui.launch_mode = false;
        state.shell_ui.zoomed_pane = None;
        focus_pane_and_sync_visibility(state, host, pane_id);
    }
    // Initialize the newly opened Pane's default read-only lock before dispatching so a fresh
    // prod Pane cannot bypass the lock during its first React tick.
    let _ = ensure_pane_read_only_lock(state, host, pane_id);

    if state.is_pane_write_locked(pane_id, now_secs) {
        state.terminal_notice = Some(TerminalErgonomicsNotice {
            pane_id,
            tone: TerminalNoticeTone::Warning,
            badge: "只读锁定".to_owned(),
            message: "当前窗格已只读锁定，未自动执行 tail -f；请先临时解锁写入后再重试。"
                .to_owned(),
            created_at_secs: now_secs,
        });
        return true;
    }

    if state
        .terminal(pane_id)
        .is_some_and(|surface| surface.snapshot().is_alt_screen)
    {
        state.terminal_notice = Some(TerminalErgonomicsNotice {
            pane_id,
            tone: TerminalNoticeTone::Warning,
            badge: "全屏程序".to_owned(),
            message:
                "当前窗格正在运行全屏程序，未自动执行 tail -f；请先退出全屏程序或新建终端后再试。"
                    .to_owned(),
            created_at_secs: now_secs,
        });
        return true;
    }

    let command = format!("{}\n", app_kernel::build_tail_follow_command(remote_path));
    dispatch_command_batch(
        state,
        host,
        vec![pane_id],
        Bytes::from(command),
        CommandBatchSource::SftpTailFollow,
        now_secs,
    )
}

/// Switches a remote SSH terminal **Pane** to the specified SFTP directory by dispatching a
/// POSIX-escaped `cd <path>` command through the central read-only lock, alt-screen guard, and
/// **Danger Guard** pipeline.
fn handle_sftp_cd_in_terminal(
    state: &mut AppState,
    host: &mut dyn TickHost,
    host_id: HostId,
    remote_path: &str,
    now_secs: f64,
) -> bool {
    let mut candidate: Option<PaneId> = None;
    for tab in &state.workspace_layout.tabs {
        for pane_id in tab.pane_ids() {
            if host
                .pane_summary(pane_id)
                .is_some_and(|summary| summary.host_id == host_id)
            {
                candidate = Some(pane_id);
                break;
            }
        }
        if candidate.is_some() {
            break;
        }
    }
    if let Some(focused) = state.focused_pane_id
        && host
            .pane_summary(focused)
            .is_some_and(|summary| summary.host_id == host_id)
    {
        candidate = Some(focused);
    }

    let pane_id = match candidate {
        Some(pane_id) => pane_id,
        None => match host.open_host_pane(host_id, OpenHostTarget::NewTab) {
            Ok(out) => {
                let new_pane_id = out.pane_id;
                apply_opened_host_pane(state, host, out, now_secs);
                new_pane_id
            }
            Err(reason) => {
                TerminalHost::emit_event(host, AppEvent::HostPaneOpenFailed { host_id, reason });
                return true;
            }
        },
    };

    if state.focused_pane_id != Some(pane_id) {
        state.shell_ui.launch_mode = false;
        state.shell_ui.zoomed_pane = None;
        focus_pane_and_sync_visibility(state, host, pane_id);
    }
    let _ = ensure_pane_read_only_lock(state, host, pane_id);

    if state.is_pane_write_locked(pane_id, now_secs) {
        state.terminal_notice = Some(TerminalErgonomicsNotice {
            pane_id,
            tone: TerminalNoticeTone::Warning,
            badge: "只读锁定".to_owned(),
            message: "当前窗格已只读锁定，未自动切换终端目录；请先临时解锁写入后再重试。"
                .to_owned(),
            created_at_secs: now_secs,
        });
        return true;
    }

    if state
        .terminal(pane_id)
        .is_some_and(|surface| surface.snapshot().is_alt_screen)
    {
        state.terminal_notice = Some(TerminalErgonomicsNotice {
            pane_id,
            tone: TerminalNoticeTone::Warning,
            badge: "全屏程序".to_owned(),
            message:
                "当前窗格正在运行全屏程序，未自动切换终端目录；请先退出全屏程序或新建终端后再试。"
                    .to_owned(),
            created_at_secs: now_secs,
        });
        return true;
    }

    let command = format!("{}\n", app_kernel::build_cd_command(remote_path));
    dispatch_command_batch(
        state,
        host,
        vec![pane_id],
        Bytes::from(command),
        CommandBatchSource::SftpCd,
        now_secs,
    )
}

/// Runs the full **Danger Guard** pipeline over every selected Fleet target before any remote
/// exec **Channel** is opened. A dangerous command or any `prod`/protected target requires explicit
/// human confirmation for the entire batch.
fn evaluate_fleet_danger_preflight(
    state: &mut AppState,
    command: &str,
    targets: &[FleetTarget],
) -> FleetDangerPreflight {
    let mut danger_reasons: Vec<String> = Vec::new();
    for target in targets {
        let ctx = DangerCheckContext {
            command_line: command.to_owned(),
            source: CommandBatchSource::FleetBatch,
            environment: target.environment,
            is_alt_screen: true,
            osc133_passthrough: true,
            strict_prod_mode: target.protected || target.environment == Environment::Prod,
        };
        let blocked = match state.plugin_runtime.check_danger(&ctx) {
            Ok(DangerGuardVerdict::Allow) => None,
            Ok(DangerGuardVerdict::Block {
                rule_id, reason, ..
            }) => Some(format!("{rule_id}：{reason}")),
            Err(err) => Some(format!(
                "规则检查失败：{}",
                crate::plugin_installer::format_plugin_error_zh(&err.to_string())
            )),
        };
        if let Some(reason) = blocked
            && !danger_reasons.contains(&reason)
        {
            danger_reasons.push(reason);
        }
    }
    let dangerous = !danger_reasons.is_empty();
    let mut affected_hosts: Vec<String> = Vec::new();
    for target in targets {
        if (dangerous || target.environment == Environment::Prod || target.protected)
            && !affected_hosts.contains(&target.host_label)
        {
            affected_hosts.push(target.host_label.clone());
        }
    }
    let requires_confirmation = dangerous || !affected_hosts.is_empty();
    let reason = if dangerous {
        Some(format!("命令命中高危规则：{}", danger_reasons.join("；")))
    } else if requires_confirmation {
        Some("批次包含生产或受保护主机".to_owned())
    } else {
        None
    };
    FleetDangerPreflight {
        requires_confirmation,
        confirmed: false,
        affected_hosts,
        reason,
    }
}

#[inline(never)]
fn command_allowed_while_locked(cmd: &AppCommand) -> bool {
    matches!(
        cmd,
        AppCommand::UnlockVaultWithPassword { .. }
            | AppCommand::UnlockVaultWithKeyring
            | AppCommand::InitializeVaultArgon2 { .. }
            | AppCommand::LockVault
            | AppCommand::SetPaneVisibility { .. }
            | AppCommand::ResizePane { .. }
            | AppCommand::UpdatePaneTitle { .. }
            | AppCommand::UpdatePaneCwd { .. }
            | AppCommand::RingBell { .. }
            | AppCommand::SftpCancelTransfer { .. }
            | AppCommand::SftpCloseEditSession { .. }
            | AppCommand::SftpCancelSync { .. }
            | AppCommand::SftpRevokeSyncDelete { .. }
            | AppCommand::SftpCancelArchiveDownload { .. }
            | AppCommand::TunnelStop { .. }
            | AppCommand::CancelFleetBatch
            | AppCommand::CancelFleetRun
            | AppCommand::CancelFleetHost { .. }
            | AppCommand::CloseRightDrawer
            | AppCommand::DismissTerminalErgonomicsNotice
            | AppCommand::DismissAutoExpectNotice
    )
}

fn route_command(
    state: &mut AppState,
    host: &mut dyn TickHost,
    cmd: AppCommand,
    now_secs: f64,
) -> bool {
    if !state.vault_status.lock_state.is_unlocked() && !command_allowed_while_locked(&cmd) {
        if let AppCommand::ApprovePluginTrust { plugin_id, .. }
        | AppCommand::RevokePluginTrust { plugin_id }
        | AppCommand::SetExternalPluginEnabled { plugin_id, .. } = cmd
        {
            let reason = "凭据库已锁定，请先解锁后再修改插件信任设置。".to_owned();
            state.shell_ui.plugin_settings_ui.manager_notice = None;
            state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
            TerminalHost::emit_event(
                host,
                AppEvent::PluginOperationFailed {
                    plugin_id: Some(plugin_id),
                    reason,
                },
            );
            return true;
        }
        return false;
    }
    match cmd {
        AppCommand::FocusPane(pane_id) => {
            focus_pane_and_sync_visibility(state, host, pane_id);
            true
        }
        AppCommand::CreateTab { title } => {
            let Some(out) = host.create_tab(title) else {
                return false;
            };
            let appearance = state.terminal_appearance.clone();
            state.terminals.insert(
                out.pane_id,
                TerminalSurfaceState::with_initial_state_and_appearance(
                    out.pane_id,
                    true,
                    true,
                    appearance.clone(),
                ),
            );
            let _ = host.send_vt_control(
                out.pane_id,
                VtControl::ApplyAppearance(Box::new(vt_appearance_config_from(&appearance))),
            );
            apply_visibility_diff(state, host, &out.visibility);
            sync_layout_projection(state, host);
            sync_focus_flags(state, Some(out.pane_id));
            let _ = ensure_pane_read_only_lock(state, host, out.pane_id);
            init_new_tab_right_drawer(state, host, out.tab_id);
            host.mark_layout_dirty();
            TerminalHost::emit_event(
                host,
                AppEvent::TabCreated {
                    tab_id: out.tab_id,
                    pane_id: out.pane_id,
                },
            );
            true
        }
        AppCommand::SwitchTab(tab_id) => {
            let Some(diff) = host.switch_tab(tab_id) else {
                return false;
            };
            apply_visibility_diff(state, host, &diff);
            sync_layout_projection(state, host);
            let focused = host.focused_pane();
            sync_focus_flags(state, focused);
            sync_right_drawer_for_active_tab(state, host);
            host.mark_layout_dirty();
            if let Some(focused_pane_id) = focused {
                TerminalHost::emit_event(
                    host,
                    AppEvent::TabSwitched {
                        tab_id,
                        focused_pane_id,
                    },
                );
            }
            true
        }
        AppCommand::CloseTab(tab_id) => {
            let closed_hosts: Vec<HostId> = state
                .workspace_layout
                .tabs
                .iter()
                .find(|t| t.id == tab_id)
                .map(|t| {
                    t.pane_ids()
                        .into_iter()
                        .filter_map(|pid| host.pane_summary(pid).map(|s| s.host_id))
                        .collect()
                })
                .unwrap_or_default();
            let Some(out) = host.close_tab(tab_id) else {
                return false;
            };
            state.shell_ui.per_tab_right_drawer.remove(&tab_id);
            state.tab_command_alerts.remove(&tab_id);
            for closed_pid in &out.closed_pane_ids {
                remove_closed_pane_state(state, *closed_pid);
            }
            for hid in closed_hosts {
                clear_orphaned_host_connection_progress(state, host, hid);
            }
            apply_visibility_diff(state, host, &out.visibility);
            sync_layout_projection(state, host);
            sync_focus_flags(state, host.focused_pane());
            if state.workspace_layout.tabs.is_empty() {
                state.shell_ui.launch_mode = true;
                state.transport_state = TransportSessionState::Disconnected;
                state.last_transport_error = None;
            }
            sync_right_drawer_for_active_tab(state, host);
            host.mark_layout_dirty();
            TerminalHost::emit_event(host, AppEvent::TabClosed { tab_id });
            true
        }
        AppCommand::ReorderTab {
            from_index,
            to_index,
        } => {
            if !host.reorder_tab(from_index, to_index) {
                return false;
            }
            sync_layout_projection(state, host);
            host.mark_layout_dirty();
            TerminalHost::emit_event(
                host,
                AppEvent::TabReordered {
                    from_index,
                    to_index,
                },
            );
            true
        }
        AppCommand::TearOffTab {
            tab_id,
            drop_position_tenths,
        } => {
            let drop_pos = drop_position_tenths.map(|[x, y]| [x as f32 / 10.0, y as f32 / 10.0]);
            let Some(out) = host.tear_off_tab(tab_id, drop_pos) else {
                return false;
            };
            apply_visibility_diff(state, host, &out.visibility);
            sync_layout_projection(state, host);
            sync_focus_flags(state, host.focused_pane());
            if state.workspace_layout.tabs.is_empty() {
                state.shell_ui.launch_mode = true;
                state.transport_state = TransportSessionState::Disconnected;
                state.last_transport_error = None;
            }
            sync_right_drawer_for_active_tab(state, host);
            host.mark_layout_dirty();
            TerminalHost::emit_event(
                host,
                AppEvent::TabTornOff {
                    window_id: out.window_id,
                    tab_id: out.tab_id,
                },
            );
            true
        }
        AppCommand::ReattachTab { window_id, tab_id } => {
            let Some(out) = host.reattach_tab(window_id, tab_id) else {
                return false;
            };
            apply_visibility_diff(state, host, &out.visibility);
            sync_layout_projection(state, host);
            sync_focus_flags(state, Some(out.focused_pane_id));
            sync_right_drawer_for_active_tab(state, host);
            host.mark_layout_dirty();
            TerminalHost::emit_event(host, AppEvent::TabReattached { window_id, tab_id });
            true
        }
        AppCommand::SplitPane { pane_id, axis } => {
            let Some(out) = host.split_pane(pane_id, axis) else {
                return false;
            };
            let visible = host.workspace_summary().active_tab_id == out.tab_id
                || host
                    .workspace_layout()
                    .detached_window_for_pane(out.new_pane_id)
                    .is_some();
            let appearance = state.terminal_appearance.clone();
            state.terminals.insert(
                out.new_pane_id,
                TerminalSurfaceState::with_initial_state_and_appearance(
                    out.new_pane_id,
                    visible,
                    visible,
                    appearance.clone(),
                ),
            );
            let _ = host.send_vt_control(
                out.new_pane_id,
                VtControl::ApplyAppearance(Box::new(vt_appearance_config_from(&appearance))),
            );
            sync_layout_projection(state, host);
            sync_focus_flags(state, host.focused_pane());
            let _ = ensure_pane_read_only_lock(state, host, out.new_pane_id);
            state.shell_ui.zoomed_pane = None;
            host.mark_layout_dirty();
            TerminalHost::emit_event(
                host,
                AppEvent::PaneSplit {
                    tab_id: out.tab_id,
                    split_id: out.split_id,
                    parent_pane_id: pane_id,
                    new_pane_id: out.new_pane_id,
                    axis,
                },
            );
            true
        }
        AppCommand::ClosePane(pane_id) => {
            let owning_tab = state
                .workspace_layout
                .tab_for_pane(pane_id)
                .unwrap_or(state.active_tab_id);
            let closed_host_id = host.pane_summary(pane_id).map(|s| s.host_id);
            let Some(out) = host.close_pane(pane_id) else {
                return false;
            };
            remove_closed_pane_state(state, pane_id);
            if let Some(hid) = closed_host_id {
                clear_orphaned_host_connection_progress(state, host, hid);
            }
            apply_visibility_diff(state, host, &out.visibility);
            sync_layout_projection(state, host);
            sync_focus_flags(state, out.new_focused_pane_id);
            if state.workspace_layout.tabs.is_empty() {
                state.shell_ui.launch_mode = true;
                state.transport_state = TransportSessionState::Disconnected;
                state.last_transport_error = None;
            }
            host.mark_layout_dirty();
            TerminalHost::emit_event(
                host,
                AppEvent::PaneClosed {
                    pane_id,
                    tab_id: owning_tab,
                },
            );
            if let Some(closed_tab) = out.closed_tab_id {
                state.shell_ui.per_tab_right_drawer.remove(&closed_tab);
                state.tab_command_alerts.remove(&closed_tab);
                sync_right_drawer_for_active_tab(state, host);
                TerminalHost::emit_event(host, AppEvent::TabClosed { tab_id: closed_tab });
            }
            true
        }
        AppCommand::SetSplitRatio {
            split_id,
            ratio_bps,
        } => {
            let ratio = f32::from(ratio_bps) / 10_000.0;
            if host.set_split_ratio(split_id, ratio).is_none() {
                return false;
            }
            sync_layout_projection(state, host);
            host.mark_layout_dirty();
            true
        }
        AppCommand::FocusNextPane { reverse } => {
            let Some(next_pane) = host.focus_next_pane(reverse) else {
                return false;
            };
            sync_layout_projection(state, host);
            sync_focus_flags(state, Some(next_pane));
            host.mark_layout_dirty();
            true
        }
        AppCommand::ResizePane {
            pane_id,
            cols,
            rows,
            pixel_w,
            pixel_h,
        } => {
            let _ = host.send_vt_control(
                pane_id,
                VtControl::Resize {
                    cols,
                    rows,
                    pixel_w,
                    pixel_h,
                },
            );
            send_pty_nonblocking(
                state,
                host,
                pane_id,
                PtyOutbound::Resize {
                    cols,
                    rows,
                    pixel_w,
                    pixel_h,
                },
            );
            host.mark_layout_dirty();
            true
        }
        AppCommand::ScrollPane {
            pane_id,
            offset_from_bottom,
        } => {
            let _ = host.send_vt_control(pane_id, VtControl::SetScrollOffset(offset_from_bottom));
            true
        }
        AppCommand::SearchPaneScrollback {
            pane_id,
            query,
            case_sensitive,
            regex,
        } => {
            let _ = host.send_vt_control(
                pane_id,
                VtControl::SearchScrollback {
                    query,
                    case_sensitive,
                    regex,
                },
            );
            true
        }
        AppCommand::NavigatePaneSearch { pane_id, delta } => {
            let _ = host.send_vt_control(pane_id, VtControl::SearchStep { delta });
            true
        }
        AppCommand::ClearPaneSearch { pane_id } => {
            let _ = host.send_vt_control(pane_id, VtControl::ClearSearch);
            true
        }
        AppCommand::SetPaneVisibility { pane_id, visible } => {
            let _ = host.send_vt_control(pane_id, VtControl::SetVisible(visible));
            true
        }
        AppCommand::SendPtyBytes { pane_id, bytes } => {
            send_pty_bytes_nonblocking(state, host, pane_id, bytes, now_secs);
            true
        }
        AppCommand::TogglePaneReadOnlyLock { pane_id } => {
            state.toggle_pane_read_only_lock(pane_id, now_secs)
        }
        AppCommand::TimedUnlockPaneWrites {
            pane_id,
            duration_secs,
        } => state.timed_unlock_pane_writes(pane_id, now_secs, duration_secs),
        AppCommand::SendPtySignal { pane_id, signal } => {
            if state.is_pane_write_locked(pane_id, now_secs) {
                return false;
            }
            send_pty_nonblocking(state, host, pane_id, PtyOutbound::Signal(signal));
            true
        }
        AppCommand::UpdatePaneTitle { pane_id, title } => {
            host.update_pane_title(pane_id, title.clone());
            TerminalHost::emit_event(
                host,
                AppEvent::PaneTitleChanged {
                    pane_id,
                    title: title.clone(),
                },
            );
            if !state.osc7_capable_panes.contains(&pane_id)
                && let Some(cwd) = app_kernel::extract_cwd_from_terminal_title(&title)
                && host
                    .pane_summary(pane_id)
                    .is_some_and(|summary| summary.cwd.as_deref() != Some(cwd.as_str()))
            {
                host.update_pane_cwd(pane_id, cwd.clone());
                TerminalHost::emit_event(host, AppEvent::PaneCwdChanged { pane_id, cwd });
                if state.focused_pane_id == Some(pane_id) && state.sftp.follow_cwd() {
                    let _ = derive_focused_sftp_target(state, &*host);
                    let _ = state.sftp.react_pending(host);
                }
            }
            true
        }
        AppCommand::UpdatePaneCwd { pane_id, cwd } => {
            host.update_pane_cwd(pane_id, cwd.clone());
            TerminalHost::emit_event(host, AppEvent::PaneCwdChanged { pane_id, cwd });
            true
        }
        AppCommand::RingBell { pane_id } => {
            if let Some(surface) = state.terminals.get_mut(&pane_id) {
                surface.record_bell();
            }
            TerminalHost::emit_event(host, AppEvent::PaneBell { pane_id });
            true
        }
        AppCommand::CopySelection {
            pane_id,
            start,
            end,
        } => host.request_copy_selection(pane_id, start, end),
        AppCommand::ExtractSelection {
            pane_id,
            start,
            end,
            purpose,
        } => host.request_extract_selection(pane_id, start, end, purpose),
        AppCommand::ClearPaneBuffer { pane_id } => {
            if let Some(surface) = state.terminals.get_mut(&pane_id) {
                surface.clear_selection();
            }
            host.send_vt_control(pane_id, VtControl::ClearBuffer)
        }
        AppCommand::JumpPanePrompt { pane_id, delta } => {
            host.send_vt_control(pane_id, VtControl::ScrollByPrompt { delta })
        }
        AppCommand::CopyLastCommandOutput { pane_id } => {
            host.request_copy_last_command_output(pane_id)
        }
        AppCommand::ToggleLastCommandFold { pane_id } => {
            host.send_vt_control(pane_id, VtControl::ToggleLastCommandFold)
        }
        AppCommand::HandleOsc52ClipboardWrite {
            pane_id,
            text,
            truncated,
        } => {
            let policy = host.osc52_clipboard_policy();
            if policy.write_enabled
                && state.vault_status.lock_state.is_unlocked()
                && !text.is_empty()
            {
                let bytes = text.len();
                TerminalHost::emit_event(host, AppEvent::ClipboardCopyReady { pane_id, text });
                TerminalHost::emit_event(
                    host,
                    AppEvent::Osc52ClipboardWriteCopied {
                        pane_id,
                        bytes,
                        truncated,
                    },
                );
                let message = if truncated {
                    "已通过 OSC 52 复制到剪贴板（超长内容已截断）".to_owned()
                } else {
                    "已通过 OSC 52 复制到剪贴板".to_owned()
                };
                state.terminal_notice = Some(TerminalErgonomicsNotice {
                    pane_id,
                    tone: TerminalNoticeTone::Info,
                    badge: "OSC 52".to_owned(),
                    message,
                    created_at_secs: now_secs,
                });
            } else {
                TerminalHost::emit_event(host, AppEvent::Osc52ClipboardWriteIgnored { pane_id });
            }
            true
        }
        AppCommand::ApproveOsc52ClipboardRead { request_id } => {
            state.validate_consent(host, now_secs);
            if let Some(r) = state.pending_osc52_clipboard_read.as_mut()
                && r.id == request_id
                && !r.approved
            {
                r.approved = true;
                TerminalHost::emit_event(host, AppEvent::ReadOsc52Once { request_id });
                return true;
            }
            false
        }
        AppCommand::HandleOsc52ClipboardRead {
            pane_id,
            request_id,
        } => {
            state.cancel_consent();
            let summary = host.pane_summary(pane_id);
            let env = summary
                .as_ref()
                .map_or(Environment::Prod, |s| s.environment);
            if let (Some(id), Some(summary)) = (request_id, summary) {
                state.pending_osc52_clipboard_read = Some(ClipboardConsent {
                    id,
                    pane: pane_id,
                    host: summary.host_id,
                    env,
                    approved: false,
                    received_at: std::time::Instant::now(),
                });
                state.terminal_notice = Some(TerminalErgonomicsNotice {
                    pane_id,
                    tone: TerminalNoticeTone::Consent,
                    badge: "剪贴板授权".into(),
                    message: format!(
                        "{} 请求读取本地剪贴板，内容将发送到该主机",
                        summary.host_label
                    ),
                    created_at_secs: now_secs,
                });
                state.validate_consent(host, now_secs);
            }
            if state.pending_osc52_clipboard_read.is_none() {
                TerminalHost::emit_event(
                    host,
                    AppEvent::Osc52ClipboardReadBlocked {
                        pane_id,
                        environment: env,
                    },
                );
                let message = if env == Environment::Prod {
                    "已拦截生产主机读取本地剪贴板请求".to_owned()
                } else {
                    "已拦截远程主机读取本地剪贴板请求".to_owned()
                };
                state.terminal_notice = Some(TerminalErgonomicsNotice {
                    pane_id,
                    tone: TerminalNoticeTone::Warning,
                    badge: "安全拦截".to_owned(),
                    message,
                    created_at_secs: now_secs,
                });
            } else {
                TerminalHost::emit_event(
                    host,
                    AppEvent::Osc52ClipboardReadRequested {
                        pane_id,
                        environment: env,
                    },
                );
            }
            true
        }
        AppCommand::SetOsc52ClipboardPolicy(policy) => {
            let updated =
                host.handle_vault_command(AppCommand::SetOsc52ClipboardPolicy(policy), now_secs);
            let effective = host.osc52_clipboard_policy();
            state.osc52_clipboard_policy = effective;
            state.last_host_osc52_policy = Some(effective);
            let _ = reconcile_osc52_read_gates(state, host);
            updated
        }
        AppCommand::SetDesktopNotifyOnCommandFinish { enabled } => {
            let updated = host.handle_vault_command(
                AppCommand::SetDesktopNotifyOnCommandFinish { enabled },
                now_secs,
            );
            let effective = host.desktop_notify_on_command_finish();
            state.desktop_notify_on_command_finish = effective;
            state.last_host_desktop_notify = Some(effective);
            updated
        }
        AppCommand::DismissTerminalErgonomicsNotice => state.terminal_notice.take().is_some(),
        AppCommand::NotifyPaneCommandFinished {
            pane_id,
            exit_code,
            duration_ms,
            command_line,
        } => {
            if state
                .terminals
                .get(&pane_id)
                .and_then(|surface| surface.snapshot().last_command_block.as_ref())
                .is_some_and(|block| block.output_lines == 0)
            {
                state.ai_assistant.last_command_outputs.remove(&pane_id);
                state.ai_assistant.last_output_request.remove(&pane_id);
            }
            let owning_tab = state.workspace_layout.tab_for_pane(pane_id);
            let threshold_ms = host.command_alert_threshold_secs().saturating_mul(1_000);
            let failed = exit_code.is_some_and(|code| code != 0);
            let long_running = duration_ms >= threshold_ms;
            let mut alerted = false;
            if let Some(tab_id) = owning_tab
                && tab_id != state.active_tab_id
                && (failed || long_running)
            {
                state.tab_alert_pulse_seq = state.tab_alert_pulse_seq.wrapping_add(1).max(1);
                state.tab_command_alerts.insert(
                    tab_id,
                    TabCommandAlert {
                        pane_id,
                        exit_code,
                        duration_ms,
                        command_line: command_line.clone(),
                        pulse_seq: state.tab_alert_pulse_seq,
                    },
                );
                alerted = true;
            }

            // Stay quiet for all Panes on the active foreground Tab.
            let is_focused_foreground =
                state.window_focused && owning_tab == Some(state.active_tab_id);
            if host.desktop_notify_on_command_finish()
                && !is_focused_foreground
                && owning_tab.is_some()
                && long_running
            {
                let title = "Vard".to_owned();
                let body = if failed {
                    "命令已结束，但返回了错误状态".to_owned()
                } else {
                    "后台命令已完成".to_owned()
                };
                host.send_desktop_notification(pane_id, title.clone(), body.clone());
                TerminalHost::emit_event(
                    host,
                    AppEvent::DesktopNotificationDispatched {
                        pane_id,
                        title,
                        body,
                    },
                );
                alerted = true;
            }
            TerminalHost::emit_event(
                host,
                AppEvent::PaneCommandFinished {
                    pane_id,
                    tab_id: owning_tab,
                    exit_code,
                    duration_ms,
                    command_line,
                    alerted,
                },
            );
            true
        }
        AppCommand::SetCommandAlertThreshold { threshold_secs } => host.handle_vault_command(
            AppCommand::SetCommandAlertThreshold { threshold_secs },
            now_secs,
        ),
        AppCommand::CopyText { pane_id, text } => {
            TerminalHost::emit_event(host, AppEvent::ClipboardCopyReady { pane_id, text });
            true
        }
        AppCommand::RequestClipboardPaste { pane_id } => {
            TerminalHost::emit_event(host, AppEvent::ClipboardPasteRequested { pane_id });
            true
        }
        AppCommand::OpenExternalUrl { url } => {
            TerminalHost::emit_event(host, AppEvent::OpenExternalUrlRequested { url });
            true
        }
        AppCommand::RequestQuickConnect => {
            state.host_explorer.open_quick_connect();
            TerminalHost::emit_event(host, AppEvent::QuickConnectRequested);
            true
        }
        AppCommand::FocusHostPane { host_id } => {
            let matching_panes: Vec<PaneId> = state
                .workspace_layout
                .tabs
                .iter()
                .flat_map(|tab| tab.pane_ids())
                .filter(|pane_id| {
                    host.pane_summary(*pane_id)
                        .is_some_and(|summary| summary.host_id == host_id)
                })
                .collect();
            if matching_panes.is_empty() {
                return false;
            }

            let was_launch_mode = state.shell_ui.launch_mode;
            let target_pane = if was_launch_mode {
                matching_panes[0]
            } else if let Some(pos) = state
                .focused_pane_id
                .and_then(|focused| matching_panes.iter().position(|&pid| pid == focused))
            {
                matching_panes[(pos + 1) % matching_panes.len()]
            } else {
                matching_panes[0]
            };

            let prev_tab_id = state.active_tab_id;
            let prev_focused = state.focused_pane_id;

            if !was_launch_mode
                && prev_focused == Some(target_pane)
                && state.workspace_layout.tab_for_pane(target_pane) == Some(prev_tab_id)
            {
                return false;
            }

            state.shell_ui.launch_mode = false;
            if prev_focused != Some(target_pane) {
                state.shell_ui.zoomed_pane = None;
            }
            if focus_pane_and_sync_visibility(state, host, target_pane) {
                TerminalHost::emit_event(
                    host,
                    AppEvent::TabSwitched {
                        tab_id: state.active_tab_id,
                        focused_pane_id: target_pane,
                    },
                );
            }
            true
        }
        AppCommand::OpenHostPane { host_id, target } => {
            match host.open_host_pane(host_id, target) {
                Ok(out) => apply_opened_host_pane(state, host, out, now_secs),
                Err(reason) => {
                    TerminalHost::emit_event(
                        host,
                        AppEvent::HostPaneOpenFailed { host_id, reason },
                    );
                    true
                }
            }
        }
        AppCommand::SftpTailFollow {
            host_id,
            remote_path,
        } => {
            if !state.vault_status.lock_state.is_unlocked() {
                return false;
            }
            handle_sftp_tail_follow(state, host, host_id, &remote_path, now_secs)
        }
        AppCommand::SftpCdInTerminal {
            host_id,
            remote_path,
        } => {
            if !state.vault_status.lock_state.is_unlocked() {
                return false;
            }
            handle_sftp_cd_in_terminal(state, host, host_id, &remote_path, now_secs)
        }
        AppCommand::SftpCopyPath { path } => {
            if !state.vault_status.lock_state.is_unlocked() {
                return false;
            }
            let target_pane = state.focused_pane_id.unwrap_or(PaneId(0));
            TerminalHost::emit_event(
                host,
                AppEvent::ClipboardCopyReady {
                    pane_id: target_pane,
                    text: path.clone(),
                },
            );
            if let Some(pane_id) = state.focused_pane_id {
                state.terminal_notice = Some(TerminalErgonomicsNotice {
                    pane_id,
                    tone: TerminalNoticeTone::Info,
                    badge: "SFTP".to_owned(),
                    message: format!("已复制路径：{path}"),
                    created_at_secs: now_secs,
                });
            }
            true
        }
        AppCommand::SftpClearTransfers { host_id } => {
            if !state.vault_status.lock_state.is_unlocked() {
                return false;
            }
            let removed = state.sftp.clear_transfers_for_host(host_id);
            let handled = host.handle_sftp_command(AppCommand::SftpClearTransfers { host_id });
            removed > 0 || handled
        }
        AppCommand::OpenLocalShellTab => match host.open_local_shell_tab() {
            Ok(out) => {
                let appearance = state.terminal_appearance.clone();
                state.terminals.insert(
                    out.pane_id,
                    TerminalSurfaceState::with_initial_state_and_appearance(
                        out.pane_id,
                        true,
                        true,
                        appearance.clone(),
                    ),
                );
                let _ = host.send_vt_control(
                    out.pane_id,
                    VtControl::ApplyAppearance(Box::new(vt_appearance_config_from(&appearance))),
                );
                apply_visibility_diff(state, host, &out.visibility);
                sync_layout_projection(state, host);
                sync_focus_flags(state, Some(out.pane_id));
                host.mark_layout_dirty();
                state.shell_ui.launch_mode = false;
                state.shell_ui.connection_stage = None;
                init_new_tab_right_drawer(state, host, out.tab_id);
                TerminalHost::emit_event(
                    host,
                    AppEvent::TabCreated {
                        tab_id: out.tab_id,
                        pane_id: out.pane_id,
                    },
                );
                TerminalHost::emit_event(
                    host,
                    AppEvent::LocalShellTabOpened {
                        tab_id: out.tab_id,
                        pane_id: out.pane_id,
                    },
                );
                true
            }
            Err(reason) => {
                TerminalHost::emit_event(
                    host,
                    AppEvent::HostPaneOpenFailed {
                        host_id: app_kernel::LOCAL_SHELL_HOST_ID,
                        reason,
                    },
                );
                true
            }
        },
        AppCommand::ToggleTabBroadcast => {
            let tab_id = state.active_tab_id;
            let (enabled, target_count) = state.toggle_active_tab_broadcast();
            TerminalHost::emit_event(
                host,
                AppEvent::BroadcastStateChanged {
                    tab_id,
                    enabled,
                    target_count,
                },
            );
            true
        }
        AppCommand::SetBroadcastPaneTarget { pane_id, enabled } => {
            let tab_id = state.active_tab_id;
            let (active, target_count) = state.set_broadcast_pane_target(pane_id, enabled);
            TerminalHost::emit_event(
                host,
                AppEvent::BroadcastStateChanged {
                    tab_id,
                    enabled: active,
                    target_count,
                },
            );
            true
        }
        AppCommand::SetBroadcastAllPanesInTab { enabled } => {
            let tab_id = state.active_tab_id;
            let (active, target_count) = state.set_broadcast_all_panes_in_active_tab(enabled);
            TerminalHost::emit_event(
                host,
                AppEvent::BroadcastStateChanged {
                    tab_id,
                    enabled: active,
                    target_count,
                },
            );
            true
        }
        AppCommand::TogglePaneRecording { pane_id } => {
            let prev_path = host.pane_recording_path(pane_id);
            let toggled = host.toggle_pane_recording(pane_id);
            if toggled {
                if let Some(next_path) = host.pane_recording_path(pane_id) {
                    state.shell_ui.recording_toast =
                        Some(crate::ui_overlays::RecordingToastState::Started {
                            pane_id,
                            path: next_path,
                            copied: false,
                            created_at_secs: now_secs,
                        });
                } else if let Some(saved_path) = prev_path {
                    state.shell_ui.recording_toast =
                        Some(crate::ui_overlays::RecordingToastState::Stopped {
                            pane_id,
                            path: saved_path,
                            copied: false,
                            created_at_secs: now_secs,
                        });
                }
            }
            toggled
        }
        cmd @ (AppCommand::UnlockVaultWithPassword { .. }
        | AppCommand::UnlockVaultWithKeyring
        | AppCommand::InitializeVaultArgon2 { .. }
        | AppCommand::LockVault
        | AppCommand::SwitchVaultToArgon2 { .. }
        | AppCommand::SwitchVaultToKeyring
        | AppCommand::SetVaultAutoLockTimeout { .. }
        | AppCommand::ReloadSshConfig
        | AppCommand::ExportManagedSshConfig
        | AppCommand::SetManagedSshConfigExport { .. }
        | AppCommand::SetSyncRightDrawerAcrossTabs { .. }
        | AppCommand::SetAiProviderSettings { .. }
        | AppCommand::ExportEncryptedBackup { .. }
        | AppCommand::ImportEncryptedBackup { .. }
        | AppCommand::RefreshSshKeyManager
        | AppCommand::GenerateEd25519Key { .. }
        | AppCommand::DeleteKnownHostEntry { .. }
        | AppCommand::SetProdAutoRecordSessions { .. }
        | AppCommand::SetProdReadOnlyDefault { .. }
        | AppCommand::SetSessionLogDir { .. }
        | AppCommand::SetHostAutoRecordSession { .. }
        | AppCommand::SetKeybindOverride { .. }
        | AppCommand::ResetKeybindOverride { .. }
        | AppCommand::ResetAllKeybindOverrides) => {
            let was_synced = state.vault_status.sync_right_drawer_across_tabs;
            let pending_switch_op = match &cmd {
                AppCommand::SwitchVaultToArgon2 { .. } => {
                    if state.vault_status.lock_state.effective_mode() == VaultUnlockMode::Argon2id {
                        Some(crate::ui_overlays::VaultSecurityPendingOp::ChangePassword)
                    } else {
                        Some(crate::ui_overlays::VaultSecurityPendingOp::EnablePassword)
                    }
                }
                AppCommand::SwitchVaultToKeyring => {
                    Some(crate::ui_overlays::VaultSecurityPendingOp::DisablePassword)
                }
                _ => None,
            };
            let pending_backup_op = match &cmd {
                AppCommand::ExportEncryptedBackup { path, .. } => {
                    Some(crate::ui_overlays::VaultBackupPendingOp::Export { path: path.clone() })
                }
                AppCommand::ImportEncryptedBackup { mode, .. } => {
                    Some(crate::ui_overlays::VaultBackupPendingOp::Import { mode: *mode })
                }
                _ => None,
            };
            if matches!(cmd, AppCommand::LockVault) {
                host.cancel_all_ai_chat();
                host.cancel_fleet_runs();
                host.close_all_sftp_edit_sessions();
                reset_ui_on_vault_lock(state);
                let _ = state.sftp.react_pending(host);
            }
            let is_ai_settings = matches!(cmd, AppCommand::SetAiProviderSettings { .. });
            let handled = host.handle_vault_command(cmd, now_secs);
            state.vault_status = host.vault_status();
            state.vault_unlock_in_flight = host.vault_unlock_in_flight();
            if is_ai_settings {
                state.ai_provider = host.ai_provider_projection();
                let ai_error = state.vault_status.last_error.clone();
                let form = &mut state.shell_ui.ai_settings;
                if let Some(err) = ai_error {
                    form.validation_error = Some(err);
                    form.notice = None;
                } else {
                    form.validation_error = None;
                    form.notice = Some("AI 助手配置已保存。".to_owned());
                }
            }
            let latest_prod_read_only_default = host.prod_read_only_default();
            if state.prod_read_only_default != latest_prod_read_only_default {
                state.prod_read_only_default = latest_prod_read_only_default;
                state.last_host_prod_read_only_default = Some(latest_prod_read_only_default);
            }
            let updated_keybinds = host.keybind_overrides();
            if state.keybind_overrides != updated_keybinds {
                state.keybind_overrides = updated_keybinds.clone();
                state.last_host_keybind_overrides = Some(updated_keybinds);
                state.effective_binds = effective_binds(&state.keybind_overrides);
            }
            if let Some(op) = pending_switch_op {
                if host.vault_envelope_switch_in_flight() {
                    if handled {
                        state.shell_ui.vault_security.in_flight = true;
                        state.shell_ui.vault_security.pending_op = Some(op);
                        state.shell_ui.vault_security.validation_error = None;
                        state.shell_ui.vault_security.status_notice = None;
                        state.upsert_async_toast(
                            ASYNC_TOAST_VAULT_SECURITY_SLOT,
                            ASYNC_TOAST_VAULT_SECURITY_KEY,
                            ToastTone::Loading,
                            "安全设置",
                            "正在更新凭据库保护方式...",
                            now_secs,
                        );
                    }
                } else {
                    state.shell_ui.vault_security.in_flight = false;
                    state.shell_ui.vault_security.pending_op = None;
                    state.shell_ui.vault_security.status_notice = None;
                    if let Some(err) = state.vault_status.last_error.clone() {
                        state.shell_ui.vault_security.validation_error = Some(err);
                    }
                }
            }
            if let Some(op) = pending_backup_op {
                if host.vault_backup_in_flight() {
                    if handled {
                        let loading_msg = match &op {
                            crate::ui_overlays::VaultBackupPendingOp::Export { .. } => {
                                "正在导出加密凭据库备份..."
                            }
                            crate::ui_overlays::VaultBackupPendingOp::Import { .. } => {
                                "正在导入加密凭据库备份..."
                            }
                        };
                        state.shell_ui.vault_backup.in_flight = true;
                        state.shell_ui.vault_backup.pending_op = Some(op);
                        state.shell_ui.vault_backup.error = None;
                        state.shell_ui.vault_security.backup_notice = None;
                        state.shell_ui.vault_security.backup_error = None;
                        state.upsert_async_toast(
                            ASYNC_TOAST_VAULT_BACKUP_SLOT,
                            ASYNC_TOAST_VAULT_BACKUP_KEY,
                            ToastTone::Loading,
                            "凭据库备份",
                            loading_msg,
                            now_secs,
                        );
                    }
                } else {
                    state.shell_ui.vault_backup.in_flight = false;
                    state.shell_ui.vault_backup.pending_op = None;
                    if let Some(err) = host
                        .vault_last_backup_error()
                        .or_else(|| state.vault_status.last_error.clone())
                    {
                        state.shell_ui.vault_backup.error = Some(err);
                    }
                }
            }
            let now_synced = state.vault_status.sync_right_drawer_across_tabs;
            if was_synced && !now_synced {
                let current = state.shell_ui.right_drawer_tab;
                for tab in &state.workspace_layout.tabs {
                    state.shell_ui.per_tab_right_drawer.insert(tab.id, current);
                }
            }
            handled
        }
        AppCommand::DeployPublicKeyToHost {
            host_id,
            public_key_openssh,
        } => {
            state.shell_ui.ssh_key_manager.key_notice = None;
            state.shell_ui.ssh_key_manager.key_error = None;
            let handled = host.handle_deploy_public_key(host_id, public_key_openssh);
            state.shell_ui.ssh_key_manager.deploy_in_flight = host.ssh_key_deploy_in_flight();
            if let Some(err) = host.last_ssh_key_error() {
                state.shell_ui.ssh_key_manager.key_error = Some(err);
            }
            handled
        }
        AppCommand::SftpTogglePanel => {
            if !state.vault_status.lock_state.is_unlocked() {
                return false;
            }
            let next = if state.shell_ui.right_drawer_tab == Some(RightDrawerTab::Sftp) {
                None
            } else {
                Some(RightDrawerTab::Sftp)
            };
            set_active_right_drawer_tab(state, host, next);
            true
        }
        AppCommand::SftpSetFollowCwd(enabled) => {
            if !state.vault_status.lock_state.is_unlocked() {
                return false;
            }
            let changed = state.sftp.react_set_follow_cwd(enabled, host);
            if enabled {
                if let Some(pane_id) = state.focused_pane_id {
                    let _ = trigger_cwd_sync_probe(state, host, pane_id, now_secs, None);
                }
            } else {
                state.pending_cwd_probe = None;
            }
            changed
        }
        AppCommand::SftpRequestDelete {
            host_id,
            path,
            is_dir,
        } => {
            if !state.vault_status.lock_state.is_unlocked() {
                return false;
            }
            let summary = host.focused_pane().and_then(|pid| host.pane_summary(pid));
            let host_label = summary
                .as_ref()
                .map(|s| s.host_label.clone())
                .or_else(|| {
                    let lbl = state.sftp.active_host_label();
                    (!lbl.is_empty()).then(|| lbl.to_owned())
                })
                .unwrap_or_else(|| "远程主机".to_owned());
            let env = summary
                .map(|s| s.environment)
                .unwrap_or(state.active_tokens.environment);
            state.shell_ui.delete_confirm = Some(crate::ui_overlays::sftp_delete_confirm_state(
                host_id, path, is_dir, host_label, env,
            ));
            true
        }
        cmd @ (AppCommand::SftpCancelTransfer { .. }
        | AppCommand::SftpCloseEditSession { .. }
        | AppCommand::SftpCancelSync { .. }
        | AppCommand::SftpRevokeSyncDelete { .. }
        | AppCommand::SftpCancelArchiveDownload { .. }) => host.handle_sftp_command(cmd),
        cmd @ (AppCommand::SftpNavigate { .. }
        | AppCommand::SftpRefresh { .. }
        | AppCommand::SftpCreateDir { .. }
        | AppCommand::SftpRename { .. }
        | AppCommand::SftpDelete { .. }
        | AppCommand::SftpChmod { .. }
        | AppCommand::SftpUploadFiles { .. }
        | AppCommand::SftpDownloadFile { .. }
        | AppCommand::SftpDownloadDir { .. }
        | AppCommand::SftpTransferHostToHost { .. }
        | AppCommand::SftpListLocalDir { .. }
        | AppCommand::SftpResumeTransfer { .. }
        | AppCommand::SftpOpenRemoteEdit { .. }
        | AppCommand::SftpConfirmEditUpload { .. }
        | AppCommand::SftpForceEditUpload { .. }
        | AppCommand::SftpReloadEditFromRemote { .. }
        | AppCommand::SftpComputeSyncPlan { .. }
        | AppCommand::SftpExecuteSyncPlan { .. }
        | AppCommand::SftpConfirmSyncDelete { .. }
        | AppCommand::SftpQuickPreview { .. }
        | AppCommand::SftpSyncDiff { .. }
        | AppCommand::SftpDownloadDirArchive { .. }
        | AppCommand::SftpProbeTerminalCwd { .. }) => {
            if !state.vault_status.lock_state.is_unlocked() {
                return false;
            }
            let mut post_dispatch_sync_note: Option<(HostId, Option<bool>, Option<String>)> = None;
            let cmd = match cmd {
                AppCommand::SftpNavigate { host_id, path } => {
                    state.sftp.note_navigated_path(host_id, &path);
                    AppCommand::SftpNavigate { host_id, path }
                }
                AppCommand::SftpOpenRemoteEdit {
                    host_id,
                    remote_path,
                    tab_id,
                    pane_id,
                } => {
                    let resolved_pane = pane_id.or(state.focused_pane_id);
                    let resolved_tab = tab_id
                        .or_else(|| {
                            resolved_pane.and_then(|pid| state.workspace_layout.tab_for_pane(pid))
                        })
                        .or(Some(state.active_tab_id));
                    AppCommand::SftpOpenRemoteEdit {
                        host_id,
                        remote_path,
                        tab_id: resolved_tab,
                        pane_id: resolved_pane,
                    }
                }
                AppCommand::SftpConfirmEditUpload { edit_id } => {
                    state.sftp.note_edit_uploading(edit_id);
                    AppCommand::SftpConfirmEditUpload { edit_id }
                }
                AppCommand::SftpForceEditUpload { edit_id } => {
                    state.sftp.note_edit_uploading(edit_id);
                    AppCommand::SftpForceEditUpload { edit_id }
                }
                AppCommand::SftpComputeSyncPlan {
                    host_id,
                    direction,
                    local_root,
                    remote_root,
                } => {
                    post_dispatch_sync_note = Some((host_id, None, None));
                    AppCommand::SftpComputeSyncPlan {
                        host_id,
                        direction,
                        local_root,
                        remote_root,
                    }
                }
                AppCommand::SftpExecuteSyncPlan {
                    host_id,
                    direction,
                    local_root,
                    remote_root,
                    include_delete,
                    confirmed_delete_paths,
                    dry_run,
                } => {
                    // Defense-in-depth: prod --delete is forced off unless the second-step strong
                    // confirmation was explicitly passed AND matches the previewed delete paths.
                    let (include_delete, confirmed_delete_paths) =
                        state.sftp.effective_sync_delete_authorization(
                            include_delete,
                            confirmed_delete_paths.as_deref(),
                        );
                    post_dispatch_sync_note = Some((host_id, Some(dry_run), None));
                    AppCommand::SftpExecuteSyncPlan {
                        host_id,
                        direction,
                        local_root,
                        remote_root,
                        include_delete,
                        confirmed_delete_paths,
                        dry_run,
                    }
                }
                AppCommand::SftpSyncDiff {
                    host_id,
                    local_root,
                    remote_root,
                    relative_path,
                } => {
                    post_dispatch_sync_note = Some((host_id, None, Some(relative_path.clone())));
                    AppCommand::SftpSyncDiff {
                        host_id,
                        local_root,
                        remote_root,
                        relative_path,
                    }
                }
                other => other,
            };
            let opens_transfer_popover = matches!(
                cmd,
                AppCommand::SftpUploadFiles { .. }
                    | AppCommand::SftpDownloadFile { .. }
                    | AppCommand::SftpDownloadDir { .. }
                    | AppCommand::SftpTransferHostToHost { .. }
                    | AppCommand::SftpResumeTransfer { .. }
                    | AppCommand::SftpDownloadDirArchive { .. }
            );
            let accepted = host.handle_sftp_command(cmd);
            if accepted && opens_transfer_popover {
                state.shell_ui.metrics_popover_open = false;
                state.shell_ui.transfer_popover_open = true;
            }
            if accepted && let Some((host_id, exec_dry_run, diff_rel)) = post_dispatch_sync_note {
                if let Some(dry_run) = exec_dry_run {
                    state.sftp.note_sync_executing(host_id, dry_run);
                } else if let Some(rel) = diff_rel {
                    state.sftp.note_sync_diff_loading(host_id, &rel);
                } else {
                    state.sftp.note_sync_scanning(host_id);
                }
            }
            accepted
        }
        AppCommand::SaveAdjacentSession { session } => {
            match host.save_adjacent_session(session) {
                Ok(()) => {
                    host.mark_vault_dirty();
                    state.vault_dirty_since = Some(now_secs);
                    if let Some(modal) = state.shell_ui.adjacent_session.as_mut() {
                        modal.error = None;
                        modal.notice = Some("已保存至凭据库，下次可直接一键填充。".to_owned());
                    }
                }
                Err(err) => {
                    if let Some(modal) = state.shell_ui.adjacent_session.as_mut() {
                        modal.error = Some(err);
                    }
                }
            }
            true
        }
        AppCommand::DeleteAdjacentSession { id } => {
            match host.delete_adjacent_session(&id) {
                Ok(true) => {
                    host.mark_vault_dirty();
                    state.vault_dirty_since = Some(now_secs);
                    if let Some(modal) = state.shell_ui.adjacent_session.as_mut() {
                        modal.notice = Some("已删除保存的会话配置。".to_owned());
                    }
                }
                Ok(false) => {}
                Err(err) => {
                    if let Some(modal) = state.shell_ui.adjacent_session.as_mut() {
                        modal.error = Some(err);
                    }
                }
            }
            true
        }
        AppCommand::SaveCurrentTabAsWorkspacePreset { name, tunnel_ids } => {
            let notice_pane = state.focused_pane_id.unwrap_or(PaneId(0));
            let Some(active_tab) = state.workspace_layout.active_tab().cloned() else {
                state.terminal_notice = Some(TerminalErgonomicsNotice {
                    pane_id: notice_pane,
                    tone: TerminalNoticeTone::Warning,
                    badge: "工作区预设".to_owned(),
                    message: "当前没有可保存的活动标签页".to_owned(),
                    created_at_secs: now_secs,
                });
                return true;
            };
            let host_summaries = host.host_summaries();
            let pane_ids = active_tab.root.pane_ids();
            let focused_leaf_index = pane_ids
                .iter()
                .position(|&pid| pid == active_tab.focused_pane_id)
                .unwrap_or(0);
            let root = app_kernel::WorkspacePresetNode::from_split_node(
                &active_tab.root,
                &mut |pane_id| {
                    if let Some(summary) = host.pane_summary(pane_id) {
                        if summary.is_local_transport() {
                            app_kernel::WorkspacePresetLeaf {
                                host_id: None,
                                initial_dir: summary.cwd,
                                tmux_session: None,
                            }
                        } else {
                            let tmux_session = host_summaries
                                .iter()
                                .find(|h| h.host_id == summary.host_id)
                                .and_then(|h| h.auto_tmux_session.clone());
                            app_kernel::WorkspacePresetLeaf {
                                host_id: Some(summary.host_id),
                                initial_dir: summary.cwd,
                                tmux_session,
                            }
                        }
                    } else {
                        app_kernel::WorkspacePresetLeaf::default()
                    }
                },
            );
            let record = app_kernel::WorkspacePresetRecord {
                id: app_kernel::WorkspacePresetId(0),
                name: name.clone(),
                root,
                focused_leaf_index,
                tunnel_ids,
            };
            match host.save_workspace_preset(record) {
                Ok(_) => {
                    host.mark_vault_dirty();
                    state.shell_ui.workspace_preset_modal = None;
                    state.terminal_notice = Some(TerminalErgonomicsNotice {
                        pane_id: notice_pane,
                        tone: TerminalNoticeTone::Info,
                        badge: "工作区预设".to_owned(),
                        message: format!("已保存工作区预设「{}」", name.trim()),
                        created_at_secs: now_secs,
                    });
                }
                Err(err) => {
                    if let Some(modal) = state.shell_ui.workspace_preset_modal.as_mut() {
                        modal.validation_error = Some(err);
                    } else {
                        state.terminal_notice = Some(TerminalErgonomicsNotice {
                            pane_id: notice_pane,
                            tone: TerminalNoticeTone::Warning,
                            badge: "工作区预设".to_owned(),
                            message: err,
                            created_at_secs: now_secs,
                        });
                    }
                }
            }
            true
        }
        AppCommand::LaunchWorkspacePreset { preset_id } => {
            let notice_pane = state.focused_pane_id.unwrap_or(PaneId(0));
            let Some(preset) = host
                .workspace_presets()
                .into_iter()
                .find(|p| p.id == preset_id)
            else {
                state.terminal_notice = Some(TerminalErgonomicsNotice {
                    pane_id: notice_pane,
                    tone: TerminalNoticeTone::Warning,
                    badge: "工作区预设".to_owned(),
                    message: "未找到对应的工作区预设".to_owned(),
                    created_at_secs: now_secs,
                });
                return true;
            };
            match host.launch_workspace_preset_tab(&preset) {
                Ok(out) => {
                    let appearance = state.terminal_appearance.clone();
                    for &(pane_id, host_id) in &out.panes {
                        let focused = pane_id == out.focused_pane_id;
                        state.terminals.insert(
                            pane_id,
                            TerminalSurfaceState::with_initial_state_and_appearance(
                                pane_id,
                                true,
                                focused,
                                appearance.clone(),
                            ),
                        );
                        let _ = host.send_vt_control(
                            pane_id,
                            VtControl::ApplyAppearance(Box::new(vt_appearance_config_from(
                                &appearance,
                            ))),
                        );
                        if host_id != app_kernel::LOCAL_SHELL_HOST_ID {
                            state
                                .host_transport_states
                                .entry(host_id)
                                .or_insert(TransportSessionState::Connecting);
                            if !host
                                .pane_summary(pane_id)
                                .is_some_and(|s| s.connected || s.is_local_transport())
                            {
                                begin_host_progress_from_host(state, host, host_id, now_secs);
                            }
                        }
                        let _ = ensure_pane_read_only_lock(state, host, pane_id);
                    }
                    apply_visibility_diff(state, host, &out.visibility);
                    sync_layout_projection(state, host);
                    sync_focus_flags(state, Some(out.focused_pane_id));
                    host.mark_layout_dirty();
                    state.shell_ui.launch_mode = false;
                    state.shell_ui.connection_stage = None;
                    init_new_tab_right_drawer(state, host, out.tab_id);
                    TerminalHost::emit_event(
                        host,
                        AppEvent::TabCreated {
                            tab_id: out.tab_id,
                            pane_id: out.focused_pane_id,
                        },
                    );
                    for tunnel_id in preset.tunnel_ids {
                        TerminalHost::push_command(host, AppCommand::TunnelStart { tunnel_id });
                    }
                    state.terminal_notice = Some(TerminalErgonomicsNotice {
                        pane_id: out.focused_pane_id,
                        tone: TerminalNoticeTone::Info,
                        badge: "工作区预设".to_owned(),
                        message: format!("已启动工作区预设「{}」", preset.name),
                        created_at_secs: now_secs,
                    });
                }
                Err(err) => {
                    state.terminal_notice = Some(TerminalErgonomicsNotice {
                        pane_id: notice_pane,
                        tone: TerminalNoticeTone::Warning,
                        badge: "工作区预设".to_owned(),
                        message: err,
                        created_at_secs: now_secs,
                    });
                }
            }
            true
        }
        AppCommand::RequestDeleteWorkspacePreset { preset_id } => {
            if let Some(preset) = host
                .workspace_presets()
                .into_iter()
                .find(|p| p.id == preset_id)
            {
                state.shell_ui.delete_confirm =
                    Some(crate::ui_overlays::workspace_preset_delete_confirm_state(
                        preset_id,
                        preset.name,
                    ));
            }
            true
        }
        AppCommand::DeleteWorkspacePreset { preset_id } => {
            if let Ok(true) = host.delete_workspace_preset(preset_id) {
                host.mark_vault_dirty();
                state.terminal_notice = Some(TerminalErgonomicsNotice {
                    pane_id: state.focused_pane_id.unwrap_or(PaneId(0)),
                    tone: TerminalNoticeTone::Info,
                    badge: "工作区预设".to_owned(),
                    message: "已删除工作区预设".to_owned(),
                    created_at_secs: now_secs,
                });
            }
            true
        }
        AppCommand::SetMetricsEnabled(enabled) => {
            let _ = state.metrics_bar.set_enabled(enabled);
            let target_pane = if enabled {
                state.metrics_bar.target().map(|t| t.pane_id)
            } else {
                None
            };
            state.last_synced_metrics_collection = Some((enabled, target_pane));
            host.sync_metrics_collection(enabled, target_pane);
            host.emit_metrics_event(AppEvent::MetricsEnabledChanged { enabled });
            true
        }
        AppCommand::TunnelTogglePanel => {
            let next = if state.shell_ui.right_drawer_tab == Some(RightDrawerTab::Tunnels) {
                None
            } else {
                Some(RightDrawerTab::Tunnels)
            };
            set_active_right_drawer_tab(state, host, next);
            true
        }
        AppCommand::TunnelSave { draft } => state
            .port_forward
            .react_action(PortForwardAction::SaveDraft(draft), host),
        AppCommand::TunnelDelete { tunnel_id } => {
            state.port_forward.react_delete_tunnel(tunnel_id, host)
        }
        cmd @ (AppCommand::TunnelStart { .. } | AppCommand::TunnelStop { .. }) => {
            host.handle_tunnel_command(cmd)
        }
        AppCommand::SendCommandBatch {
            targets,
            payload,
            source,
        } => dispatch_command_batch(state, host, targets, payload, source, now_secs),
        AppCommand::SetHostStrictDangerGuard { host_id, enabled } => {
            if host.set_host_strict_danger_guard(host_id, enabled) {
                state.strict_danger_guard_hosts.remove(&host_id);
            } else {
                state.set_host_strict_danger_guard(host_id, enabled);
            }
            true
        }
        AppCommand::SetHostAutoExpect { host_id, enabled } => {
            if host.set_host_auto_expect(host_id, enabled) {
                state.auto_expect_hosts.remove(&host_id);
            } else {
                state.set_host_auto_expect(host_id, enabled);
            }
            let _ = reconcile_auto_expect_output_streaming(state, host);
            true
        }
        AppCommand::SetPaneBastionInteraction { pane_id, active } => {
            state.set_pane_bastion_interaction(pane_id, active);
            let _ = reconcile_auto_expect_output_streaming(state, host);
            true
        }
        AppCommand::ProcessPaneOutputLine { pane_id, line } => {
            process_pane_output_line_auto_expect(state, host, pane_id, line, now_secs)
        }
        AppCommand::DismissAutoExpectNotice => state.auto_expect_notice.take().is_some(),
        AppCommand::ToggleSnippetsPanel => {
            let next = if state.shell_ui.right_drawer_tab == Some(RightDrawerTab::Snippets) {
                None
            } else {
                Some(RightDrawerTab::Snippets)
            };
            set_active_right_drawer_tab(state, host, next);
            true
        }
        AppCommand::ToggleFleetPanel => {
            let next = if state.shell_ui.right_drawer_tab == Some(RightDrawerTab::Fleet) {
                None
            } else {
                Some(RightDrawerTab::Fleet)
            };
            set_active_right_drawer_tab(state, host, next);
            true
        }
        AppCommand::SetFleetFilter(filter) => {
            state.fleet_ui.filter_edit = rune::TextEdit::new(filter);
            true
        }
        AppCommand::ToggleFleetHost(host_id) => {
            state.fleet_ui.toggle(host_id);
            true
        }
        AppCommand::StartFleetBatch { command, host_ids } => {
            if !state.vault_status.lock_state.is_unlocked() {
                return false;
            }
            if command.trim().is_empty() {
                state.fleet_ui.notice = Some("请输入要执行的命令。".to_owned());
                return true;
            }
            let targets = match host.fleet_targets_for_ids(&host_ids) {
                Ok(targets) if !targets.is_empty() => targets,
                Ok(_) => {
                    state.fleet_ui.notice = Some("请先选择至少一台主机。".to_owned());
                    return true;
                }
                Err(err) => {
                    state.fleet_ui.notice = Some(err);
                    return true;
                }
            };
            let (max_concurrency, per_host_timeout, output_limit) =
                match state.fleet_ui.build_request_settings() {
                    Ok(settings) => settings,
                    Err(err) => {
                        state.fleet_ui.notice = Some(err);
                        return true;
                    }
                };
            let mut request = FleetBatchRequest::new(
                command,
                targets,
                max_concurrency,
                per_host_timeout,
                output_limit,
            )
            .bounded();
            request.preflight =
                evaluate_fleet_danger_preflight(state, &request.command, &request.targets);
            if request.preflight.requires_confirmation {
                state.fleet_ui.notice = Some("高危防护需要确认后才能开始批量执行。".to_owned());
                state.fleet_ui.pending_request = Some(request);
                return true;
            }
            match host.start_fleet_batch(request) {
                Ok(()) => {
                    state.fleet_results.clear();
                    state.fleet_ui.notice = Some("批量执行已启动。".to_owned());
                }
                Err(err) => state.fleet_ui.notice = Some(err),
            }
            true
        }
        AppCommand::ConfirmFleetBatch => {
            if !state.vault_status.lock_state.is_unlocked() {
                state.fleet_ui.pending_request = None;
                return false;
            }
            let Some(mut request) = state.fleet_ui.pending_request.take() else {
                return false;
            };
            request.preflight.confirmed = true;
            match host.start_fleet_batch(request) {
                Ok(()) => {
                    state.fleet_results.clear();
                    state.fleet_ui.notice = Some("批量执行已启动。".to_owned());
                }
                Err(err) => state.fleet_ui.notice = Some(err),
            }
            true
        }
        AppCommand::CancelFleetBatch => {
            state.fleet_ui.pending_request = None;
            state.fleet_ui.notice = Some("已取消批量执行。".to_owned());
            true
        }
        AppCommand::CancelFleetRun => {
            let cancelled = host.cancel_fleet_runs();
            state.fleet_ui.notice = Some(
                if cancelled {
                    "已请求取消正在执行的批量任务。"
                } else {
                    "当前没有正在执行的批量任务。"
                }
                .to_owned(),
            );
            true
        }
        AppCommand::CancelFleetHost { host_id } => {
            let cancelled = host.cancel_fleet_host(host_id);
            if cancelled {
                state.fleet_ui.notice = Some("已请求取消该主机。".to_owned());
            }
            cancelled
        }
        AppCommand::SetFleetDiffPair { left, right } => {
            state.fleet_results.set_diff_pair(left, right);
            true
        }
        AppCommand::CloseRightDrawer => {
            set_active_right_drawer_tab(state, host, None);
            true
        }
        AppCommand::ToggleAiAssistantPanel => {
            let next = if state.shell_ui.right_drawer_tab == Some(RightDrawerTab::AiAssistant) {
                None
            } else {
                Some(RightDrawerTab::AiAssistant)
            };
            set_active_right_drawer_tab(state, host, next);
            true
        }
        AppCommand::AiFillCommand { pane_id, command } => {
            handle_ai_fill_command(state, host, pane_id, command, now_secs)
        }
        AppCommand::AiCancelRequest => {
            if let Some(request_id) = state.ai_assistant.streaming_request_id {
                if host.cancel_ai_chat(request_id) {
                    state.ai_assistant.notice = Some("正在取消生成…".to_owned());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        }
        AppCommand::AiRemoveContextChip { id } => state.ai_assistant.remove_context_chip(id),
        AppCommand::AiClearConversation => clear_ai_conversation_and_cancel_inflight(state, host),
        AppCommand::ReconnectHost { host_id } => {
            state.manual_reconnect_count = state.manual_reconnect_count.saturating_add(1);
            state.host_transport_errors.remove(&host_id);
            let in_auto_reconnecting = matches!(
                state.host_transport_states.get(&host_id),
                Some(TransportSessionState::Reconnecting { .. })
            );
            if !in_auto_reconnecting {
                if let Some(progress) = state.host_connection_progress.get_mut(&host_id) {
                    progress.restart_for_reconnect(now_secs);
                } else {
                    begin_host_progress_from_host(state, host, host_id, now_secs);
                    if let Some(progress) = state.host_connection_progress.get_mut(&host_id) {
                        progress.restart_for_reconnect(now_secs);
                    }
                }
                state
                    .host_transport_states
                    .insert(host_id, TransportSessionState::Connecting);
            }
            let _ = host.trigger_manual_reconnect(host_id);
            TerminalHost::emit_event(host, AppEvent::HostReconnectRequested { host_id });
            true
        }
        AppCommand::SetPluginEnabled { plugin, enabled } => {
            let handled_by_vault = host
                .handle_vault_command(AppCommand::SetPluginEnabled { plugin, enabled }, now_secs);
            if handled_by_vault {
                let latest = host.plugin_settings();
                state.last_host_plugin_settings = Some(latest.clone());
                state.plugin_runtime.apply_settings(latest);
            } else {
                let mut next = state.plugin_runtime.settings().clone();
                next.set_enabled(plugin, enabled);
                state.plugin_runtime.apply_settings(next);
                TerminalHost::emit_event(host, AppEvent::PluginSettingsUpdated);
            }
            state.plugin_derive_dirty = true;
            host.wake_ui();
            let _ = reconcile_auto_expect_output_streaming(state, host);
            true
        }
        AppCommand::AddCustomDangerRule {
            pattern,
            severity,
            reason,
        } => {
            let mut candidate = state.plugin_runtime.settings().clone();
            match plugin_runtime::add_custom_danger_rule(
                &mut candidate,
                &pattern,
                severity,
                &reason,
            ) {
                Err(err) => {
                    state.shell_ui.plugin_settings_ui.danger_error = Some(err.clone());
                    TerminalHost::emit_event(
                        host,
                        AppEvent::PluginValidationFailed {
                            plugin: PluginKind::DangerGuard,
                            reason: err,
                        },
                    );
                    true
                }
                Ok(_) => {
                    let handled_by_vault = host.handle_vault_command(
                        AppCommand::AddCustomDangerRule {
                            pattern,
                            severity,
                            reason,
                        },
                        now_secs,
                    );
                    if handled_by_vault {
                        let latest = host.plugin_settings();
                        state.last_host_plugin_settings = Some(latest.clone());
                        state.plugin_runtime.apply_settings(latest);
                    } else {
                        state.plugin_runtime.apply_settings(candidate);
                        TerminalHost::emit_event(host, AppEvent::PluginSettingsUpdated);
                    }
                    state.shell_ui.plugin_settings_ui.danger_error = None;
                    state
                        .shell_ui
                        .plugin_settings_ui
                        .danger_pattern_edit
                        .replace_text("");
                    state
                        .shell_ui
                        .plugin_settings_ui
                        .danger_reason_edit
                        .replace_text("");
                    true
                }
            }
        }
        AppCommand::RemoveCustomDangerRule { rule_id } => {
            let handled_by_vault = host.handle_vault_command(
                AppCommand::RemoveCustomDangerRule {
                    rule_id: rule_id.clone(),
                },
                now_secs,
            );
            if handled_by_vault {
                let latest = host.plugin_settings();
                state.last_host_plugin_settings = Some(latest.clone());
                state.plugin_runtime.apply_settings(latest);
            } else {
                let mut next = state.plugin_runtime.settings().clone();
                if plugin_runtime::remove_custom_danger_rule(&mut next, &rule_id) {
                    state.plugin_runtime.apply_settings(next);
                    TerminalHost::emit_event(host, AppEvent::PluginSettingsUpdated);
                }
            }
            state.shell_ui.plugin_settings_ui.danger_error = None;
            true
        }
        AppCommand::AddCustomLogHighlightRule {
            keyword,
            color,
            case_sensitive,
        } => {
            let mut candidate = state.plugin_runtime.settings().clone();
            match plugin_runtime::add_custom_log_highlight_rule(
                &mut candidate,
                &keyword,
                color,
                case_sensitive,
            ) {
                Err(err) => {
                    state.shell_ui.plugin_settings_ui.log_error = Some(err.clone());
                    TerminalHost::emit_event(
                        host,
                        AppEvent::PluginValidationFailed {
                            plugin: PluginKind::LogHighlighter,
                            reason: err,
                        },
                    );
                    true
                }
                Ok(_) => {
                    let handled_by_vault = host.handle_vault_command(
                        AppCommand::AddCustomLogHighlightRule {
                            keyword,
                            color,
                            case_sensitive,
                        },
                        now_secs,
                    );
                    if handled_by_vault {
                        let latest = host.plugin_settings();
                        state.last_host_plugin_settings = Some(latest.clone());
                        state.plugin_runtime.apply_settings(latest);
                    } else {
                        state.plugin_runtime.apply_settings(candidate);
                        TerminalHost::emit_event(host, AppEvent::PluginSettingsUpdated);
                    }
                    state.shell_ui.plugin_settings_ui.log_error = None;
                    state
                        .shell_ui
                        .plugin_settings_ui
                        .log_keyword_edit
                        .replace_text("");
                    state.plugin_derive_dirty = true;
                    host.wake_ui();
                    true
                }
            }
        }
        AppCommand::RemoveCustomLogHighlightRule { rule_id } => {
            let handled_by_vault = host.handle_vault_command(
                AppCommand::RemoveCustomLogHighlightRule {
                    rule_id: rule_id.clone(),
                },
                now_secs,
            );
            if handled_by_vault {
                let latest = host.plugin_settings();
                state.last_host_plugin_settings = Some(latest.clone());
                state.plugin_runtime.apply_settings(latest);
            } else {
                let mut next = state.plugin_runtime.settings().clone();
                if plugin_runtime::remove_custom_log_highlight_rule(&mut next, &rule_id) {
                    state.plugin_runtime.apply_settings(next);
                    TerminalHost::emit_event(host, AppEvent::PluginSettingsUpdated);
                }
            }
            state.shell_ui.plugin_settings_ui.log_error = None;
            state.plugin_derive_dirty = true;
            host.wake_ui();
            true
        }
        AppCommand::TriggerPluginReload => {
            let triggered = state.plugin_runtime.trigger_manual_reload();
            if triggered {
                state.shell_ui.plugin_settings_ui.reload_notice =
                    Some("已发起后台重新加载…".to_owned());
                TerminalHost::emit_event(host, AppEvent::PluginReloadRequested);
            }
            triggered
        }
        AppCommand::ApprovePluginTrust {
            plugin_id,
            sha256,
            capabilities,
        } => {
            if !is_valid_plugin_id(&plugin_id)
                || is_reserved_builtin_plugin_id(&plugin_id)
                || sha256.len() != 64
                || !sha256.bytes().all(|b| b.is_ascii_hexdigit())
                || capabilities.is_empty()
            {
                let reason = "插件信任授权参数无效，已拒绝保存。".to_owned();
                state.shell_ui.plugin_settings_ui.manager_notice = None;
                state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                TerminalHost::emit_event(
                    host,
                    AppEvent::PluginOperationFailed {
                        plugin_id: Some(plugin_id),
                        reason,
                    },
                );
                return true;
            }
            let handled_by_vault = host.handle_vault_command(
                AppCommand::ApprovePluginTrust {
                    plugin_id: plugin_id.clone(),
                    sha256: sha256.clone(),
                    capabilities: capabilities.clone(),
                },
                now_secs,
            );
            if handled_by_vault {
                let vault_status = host.vault_status();
                let latest = host.plugin_settings();
                let verified = vault_status.lock_state.is_unlocked()
                    && latest.trusted_plugins.get(&plugin_id).is_some_and(|rec| {
                        rec.approved_sha256.eq_ignore_ascii_case(&sha256)
                            && rec.enabled
                            && capabilities
                                .iter()
                                .all(|cap| rec.approved_capabilities.contains(cap))
                    });
                if !verified {
                    let reason = if !vault_status.lock_state.is_unlocked() {
                        "凭据库已锁定，请先解锁后再保存插件信任授权。".to_owned()
                    } else {
                        vault_status
                            .last_error
                            .as_deref()
                            .map(crate::plugin_installer::format_plugin_error_zh)
                            .unwrap_or_else(|| "保存插件信任授权失败，请重试。".to_owned())
                    };
                    state.shell_ui.plugin_settings_ui.manager_notice = None;
                    state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                    TerminalHost::emit_event(
                        host,
                        AppEvent::PluginOperationFailed {
                            plugin_id: Some(plugin_id),
                            reason,
                        },
                    );
                    return true;
                }
                state.last_host_plugin_settings = Some(latest.clone());
                state.plugin_runtime.apply_settings(latest);
            } else {
                let mut next = state.plugin_runtime.settings().clone();
                let record = plugin_runtime::approve_plugin_trust_record(
                    &mut next,
                    &plugin_id,
                    &sha256,
                    &capabilities,
                );
                state.plugin_runtime.apply_settings(next);
                TerminalHost::emit_event(
                    host,
                    AppEvent::PluginTrustApproved {
                        plugin_id: plugin_id.clone(),
                        sha256: record.approved_sha256,
                    },
                );
                TerminalHost::emit_event(host, AppEvent::PluginSettingsUpdated);
            }
            if state
                .shell_ui
                .plugin_trust_dialog
                .as_ref()
                .is_some_and(|d| d.plugin_id == plugin_id)
            {
                state.shell_ui.plugin_trust_dialog = None;
            }
            state.shell_ui.plugin_settings_ui.manager_error = None;
            state.shell_ui.plugin_settings_ui.manager_notice =
                Some(format!("已信任并启用扩展插件「{plugin_id}」。"));
            state.host_providers_sync_needed = true;
            sync_host_providers_if_needed(state, host);
            state.plugin_derive_dirty = true;
            host.wake_ui();
            let _ = reconcile_auto_expect_output_streaming(state, host);
            true
        }
        AppCommand::RevokePluginTrust { plugin_id } => {
            let handled_by_vault = host.handle_vault_command(
                AppCommand::RevokePluginTrust {
                    plugin_id: plugin_id.clone(),
                },
                now_secs,
            );
            if handled_by_vault {
                let vault_status = host.vault_status();
                let latest = host.plugin_settings();
                let verified = vault_status.lock_state.is_unlocked()
                    && vault_status.last_error.is_none()
                    && !latest.trusted_plugins.contains_key(&plugin_id);
                if !verified {
                    let reason = if !vault_status.lock_state.is_unlocked() {
                        "凭据库已锁定，请先解锁后再撤销插件信任。".to_owned()
                    } else {
                        vault_status
                            .last_error
                            .as_deref()
                            .map(crate::plugin_installer::format_plugin_error_zh)
                            .unwrap_or_else(|| "撤销插件信任失败，请重试。".to_owned())
                    };
                    state.shell_ui.plugin_settings_ui.manager_notice = None;
                    state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                    TerminalHost::emit_event(
                        host,
                        AppEvent::PluginOperationFailed {
                            plugin_id: Some(plugin_id),
                            reason,
                        },
                    );
                    return true;
                }
                state.last_host_plugin_settings = Some(latest.clone());
                state.plugin_runtime.apply_settings(latest);
            } else {
                let mut next = state.plugin_runtime.settings().clone();
                if plugin_runtime::revoke_plugin_trust(&mut next, &plugin_id) {
                    state.plugin_runtime.apply_settings(next);
                    TerminalHost::emit_event(
                        host,
                        AppEvent::PluginTrustRevoked {
                            plugin_id: plugin_id.clone(),
                        },
                    );
                    TerminalHost::emit_event(host, AppEvent::PluginSettingsUpdated);
                }
            }
            state.shell_ui.plugin_settings_ui.manager_error = None;
            state.host_providers_sync_needed = true;
            sync_host_providers_if_needed(state, host);
            state.plugin_derive_dirty = true;
            host.wake_ui();
            let _ = reconcile_auto_expect_output_streaming(state, host);
            true
        }
        AppCommand::SetExternalPluginEnabled { plugin_id, enabled } => {
            let handled_by_vault = host.handle_vault_command(
                AppCommand::SetExternalPluginEnabled {
                    plugin_id: plugin_id.clone(),
                    enabled,
                },
                now_secs,
            );
            if handled_by_vault {
                let vault_status = host.vault_status();
                let latest = host.plugin_settings();
                let verified = vault_status.lock_state.is_unlocked()
                    && latest
                        .trusted_plugins
                        .get(&plugin_id)
                        .is_some_and(|rec| rec.enabled == enabled);
                if !verified {
                    let reason = if !vault_status.lock_state.is_unlocked() {
                        "凭据库已锁定，请先解锁后再切换插件启停状态。".to_owned()
                    } else {
                        vault_status
                            .last_error
                            .as_deref()
                            .map(crate::plugin_installer::format_plugin_error_zh)
                            .unwrap_or_else(|| "更新插件启停状态失败，请重试。".to_owned())
                    };
                    state.shell_ui.plugin_settings_ui.manager_notice = None;
                    state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                    TerminalHost::emit_event(
                        host,
                        AppEvent::PluginOperationFailed {
                            plugin_id: Some(plugin_id),
                            reason,
                        },
                    );
                    return true;
                }
                state.last_host_plugin_settings = Some(latest.clone());
                state.plugin_runtime.apply_settings(latest);
            } else {
                let mut next = state.plugin_runtime.settings().clone();
                if plugin_runtime::set_trusted_plugin_enabled(&mut next, &plugin_id, enabled) {
                    state.plugin_runtime.apply_settings(next);
                    TerminalHost::emit_event(host, AppEvent::PluginSettingsUpdated);
                }
            }
            state.shell_ui.plugin_settings_ui.manager_error = None;
            state.host_providers_sync_needed = true;
            sync_host_providers_if_needed(state, host);
            state.plugin_derive_dirty = true;
            host.wake_ui();
            let _ = reconcile_auto_expect_output_streaming(state, host);
            true
        }
        AppCommand::InstallLocalPlugin { source_path } => {
            if state.shell_ui.plugin_settings_ui.install_in_flight
                || state.shell_ui.plugin_settings_ui.uninstall_in_flight
            {
                return false;
            }
            let Some(user_plugins_dir) = state
                .plugin_runtime
                .user_plugins_dir()
                .map(std::path::Path::to_path_buf)
            else {
                let reason = "未配置用户插件目录，无法安装本地扩展插件。".to_owned();
                state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                TerminalHost::emit_event(
                    host,
                    AppEvent::PluginOperationFailed {
                        plugin_id: None,
                        reason,
                    },
                );
                return true;
            };
            state.shell_ui.plugin_settings_ui.manager_error = None;
            state.shell_ui.plugin_settings_ui.manager_notice = None;
            if host.submit_plugin_install(source_path, user_plugins_dir) {
                state.shell_ui.plugin_settings_ui.install_in_flight = true;
                state.upsert_async_toast(
                    ASYNC_TOAST_PLUGIN_INSTALLER_SLOT,
                    ASYNC_TOAST_PLUGIN_INSTALLER_KEY,
                    ToastTone::Loading,
                    "扩展插件",
                    "正在安装扩展插件...",
                    now_secs,
                );
                true
            } else {
                let reason = "无法提交后台插件安装任务，请稍后重试。".to_owned();
                state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                TerminalHost::emit_event(
                    host,
                    AppEvent::PluginOperationFailed {
                        plugin_id: None,
                        reason,
                    },
                );
                true
            }
        }
        AppCommand::UninstallExternalPlugin { plugin_id } => {
            if state.shell_ui.plugin_settings_ui.install_in_flight
                || state.shell_ui.plugin_settings_ui.uninstall_in_flight
            {
                return false;
            }
            if !is_valid_plugin_id(&plugin_id) || is_reserved_builtin_plugin_id(&plugin_id) {
                let reason = "该插件不支持卸载。".to_owned();
                state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                TerminalHost::emit_event(
                    host,
                    AppEvent::PluginOperationFailed {
                        plugin_id: Some(plugin_id),
                        reason,
                    },
                );
                return true;
            }
            let Some(user_plugins_dir) = state
                .plugin_runtime
                .user_plugins_dir()
                .map(std::path::Path::to_path_buf)
            else {
                let reason = "未配置用户插件目录，无法卸载扩展插件。".to_owned();
                state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                TerminalHost::emit_event(
                    host,
                    AppEvent::PluginOperationFailed {
                        plugin_id: Some(plugin_id),
                        reason,
                    },
                );
                return true;
            };
            state.shell_ui.plugin_settings_ui.manager_error = None;
            state.shell_ui.plugin_settings_ui.manager_notice = None;
            if host.submit_plugin_uninstall(plugin_id.clone(), user_plugins_dir) {
                state.shell_ui.plugin_settings_ui.uninstall_in_flight = true;
                state.upsert_async_toast(
                    ASYNC_TOAST_PLUGIN_INSTALLER_SLOT,
                    ASYNC_TOAST_PLUGIN_INSTALLER_KEY,
                    ToastTone::Loading,
                    "扩展插件",
                    format!("正在卸载扩展插件「{plugin_id}」..."),
                    now_secs,
                );
                true
            } else {
                let reason = "无法提交后台插件卸载任务，请稍后重试。".to_owned();
                state.shell_ui.plugin_settings_ui.manager_error = Some(reason.clone());
                TerminalHost::emit_event(
                    host,
                    AppEvent::PluginOperationFailed {
                        plugin_id: Some(plugin_id),
                        reason,
                    },
                );
                true
            }
        }
        AppCommand::ExecutePluginSafeAction {
            pane_id,
            plugin_id: _,
            action,
        } => execute_plugin_safe_action(state, host, pane_id, action, now_secs),
        AppCommand::RefreshHostProviders => {
            let providers = state.plugin_runtime.trusted_host_provider_inputs();
            let limits = state.plugin_runtime.vm_limits();
            let started = host.trigger_host_provider_refresh(providers, limits);
            if started {
                state.upsert_async_toast(
                    ASYNC_TOAST_HOST_PROVIDERS_SLOT,
                    ASYNC_TOAST_HOST_PROVIDERS_KEY,
                    ToastTone::Loading,
                    "主机同步",
                    "正在刷新外部主机来源...",
                    now_secs,
                );
            }
            started
        }
        AppCommand::PromoteProviderHostToVault { host_id } => {
            match host.promote_provider_host_to_vault(host_id) {
                Ok((vault_host_id, alias)) => {
                    host.mark_vault_dirty();
                    TerminalHost::emit_event(
                        host,
                        AppEvent::ProviderHostPromoted {
                            source_host_id: host_id,
                            vault_host_id,
                            alias,
                        },
                    );
                    TerminalHost::emit_event(
                        host,
                        AppEvent::HostSaved {
                            host_id: vault_host_id,
                        },
                    );
                    true
                }
                Err(reason) => {
                    TerminalHost::emit_event(
                        host,
                        AppEvent::PluginOperationFailed {
                            plugin_id: None,
                            reason,
                        },
                    );
                    true
                }
            }
        }
        AppCommand::SetTerminalAppearance(settings) => {
            apply_terminal_appearance_command(state, host, settings, now_secs)
        }
        AppCommand::ZoomTerminal(op) => {
            let next = state.terminal_appearance.apply_zoom(op);
            apply_terminal_appearance_command(state, host, next, now_secs)
        }
        AppCommand::CheckForUpdates => {
            let started = host.handle_update_command(AppCommand::CheckForUpdates);
            if started {
                state.upsert_async_toast(
                    ASYNC_TOAST_UPDATER_SLOT,
                    crate::ASYNC_LOADING_TOAST_KEY,
                    ToastTone::Loading,
                    "检查更新",
                    "正在检查最新版本...",
                    now_secs,
                );
            }
            started
        }
        AppCommand::DownloadAvailableUpdate => {
            let started = host.handle_update_command(AppCommand::DownloadAvailableUpdate);
            if started {
                state.upsert_async_toast(
                    ASYNC_TOAST_UPDATER_SLOT,
                    crate::ASYNC_LOADING_TOAST_KEY,
                    ToastTone::Loading,
                    "下载更新",
                    "正在下载更新包...",
                    now_secs,
                );
            }
            started
        }
        AppCommand::SkipUpdateVersion { version } => {
            let trimmed = version.trim().to_owned();
            if trimmed.is_empty() {
                return false;
            }
            let handled_by_vault = host.handle_vault_command(
                AppCommand::SkipUpdateVersion {
                    version: trimmed.clone(),
                },
                now_secs,
            );
            let effective = if handled_by_vault {
                host.update_settings()
            } else {
                let mut next = state.update_settings.clone();
                next.skipped_version = Some(trimmed.clone());
                let _ = host.set_update_settings(next.clone());
                TerminalHost::emit_event(host, AppEvent::UpdateSettingsUpdated(next.clone()));
                next
            };
            state.update_settings = effective.clone();
            state.last_host_update_settings = Some(effective.clone());
            state.update_status.channel = effective.channel;
            let _ = host.handle_update_command(AppCommand::SkipUpdateVersion {
                version: trimmed.clone(),
            });
            if state
                .update_status
                .available_version
                .as_deref()
                .is_some_and(|v| {
                    matches!(
                        app_kernel::compare_versions(v, &trimmed),
                        Ok(std::cmp::Ordering::Equal)
                    ) || v.trim() == trimmed
                })
            {
                state.update_status.available_version = None;
                state.update_status.release_notes_md = None;
                state.update_status.published_at = None;
                state.update_status.update_kind = None;
                state.update_status.installer_url = None;
                state.update_status.downloaded_bytes = 0;
                state.update_status.total_bytes = None;
                if state.update_status.staged_version.is_none() {
                    state.update_status.phase = UpdatePhase::UpToDate;
                }
            }
            true
        }
        AppCommand::ApplyStagedUpdateAndRestart => {
            let Some(staged_version) = state.update_status.staged_version.clone() else {
                return false;
            };
            let (active_prod_panes, active_sftp_transfers) =
                collect_update_restart_blockers(state, host);
            if !active_prod_panes.is_empty() || !active_sftp_transfers.is_empty() {
                state.shell_ui.update_restart_confirm =
                    Some(crate::ui_overlays::UpdateRestartConfirmState {
                        staged_version,
                        active_prod_panes,
                        active_sftp_transfers,
                    });
                return true;
            }
            execute_staged_update_restart(state, host, staged_version)
        }
        AppCommand::UpdateSettingsChanged(settings) => {
            let prev_channel = state.update_settings.channel;
            let prev_custom_manifest_url = state.update_settings.custom_manifest_url.clone();
            let handled_by_vault = host.handle_vault_command(
                AppCommand::UpdateSettingsChanged(settings.clone()),
                now_secs,
            );
            let effective = if handled_by_vault {
                host.update_settings()
            } else {
                let _ = host.set_update_settings(settings.clone());
                TerminalHost::emit_event(host, AppEvent::UpdateSettingsUpdated(settings.clone()));
                settings
            };
            let feed_changed = prev_channel != effective.channel
                || prev_custom_manifest_url != effective.custom_manifest_url;
            state.update_settings = effective.clone();
            state.last_host_update_settings = Some(effective.clone());
            state.update_status.channel = effective.channel;
            if feed_changed {
                let _ = host
                    .handle_update_command(AppCommand::UpdateSettingsChanged(effective.clone()));
                if state.update_status.staged_version.is_none()
                    && matches!(
                        state.update_status.phase,
                        UpdatePhase::Available | UpdatePhase::InstallerRequired
                    )
                {
                    state.update_status.phase = UpdatePhase::Idle;
                    state.update_status.available_version = None;
                    state.update_status.release_notes_md = None;
                    state.update_status.published_at = None;
                    state.update_status.update_kind = None;
                    state.update_status.installer_url = None;
                    state.update_status.downloaded_bytes = 0;
                    state.update_status.total_bytes = None;
                    state.update_status.last_error = None;
                }
            }
            true
        }
    }
}

fn sync_host_providers_if_needed(state: &mut AppState, host: &mut dyn TickHost) -> bool {
    if !state.host_providers_sync_needed {
        return false;
    }
    state.host_providers_sync_needed = false;
    let providers = state.plugin_runtime.trusted_host_provider_inputs();
    let limits = state.plugin_runtime.vm_limits();
    host.sync_host_providers(providers, limits)
}

fn vt_appearance_config_from(settings: &TerminalAppearanceSettings) -> VtAppearanceConfig {
    let palette = settings.color_scheme.palette();
    VtAppearanceConfig {
        default_fg: palette.fg,
        default_bg: palette.bg,
        cursor_color: Some(palette.cursor),
        palette: Some(palette.to_256_palette()),
        cursor_style: settings.cursor_style.to_vt_cursor_shape(),
        cursor_blink: settings.cursor_blink,
    }
}

fn fan_out_terminal_appearance(
    state: &mut AppState,
    host: &mut dyn TickHost,
    settings: &TerminalAppearanceSettings,
) {
    let vt_cfg = vt_appearance_config_from(settings);
    let pane_ids: Vec<PaneId> = state.terminals.keys().copied().collect();
    for pane_id in pane_ids {
        let _ = host.send_vt_control(pane_id, VtControl::ApplyAppearance(Box::new(vt_cfg)));
        if let Some(surface) = state.terminals.get_mut(&pane_id) {
            let _ = surface.react_apply_appearance(settings.clone(), host);
        }
    }
}

fn apply_terminal_appearance_command(
    state: &mut AppState,
    host: &mut dyn TickHost,
    settings: TerminalAppearanceSettings,
    now_secs: f64,
) -> bool {
    let next = settings.normalized();
    if state.terminal_appearance == next
        && state.last_host_terminal_appearance.as_ref() == Some(&next)
    {
        return false;
    }
    let handled_by_vault =
        host.handle_vault_command(AppCommand::SetTerminalAppearance(next.clone()), now_secs);
    let effective = if handled_by_vault {
        host.terminal_appearance().normalized()
    } else {
        next
    };
    state.terminal_appearance = effective.clone();
    state.last_host_terminal_appearance = Some(effective.clone());
    state.shell_ui.term_font_size = f32::from(effective.font_size);
    if state.shell_ui.terminal_font_family_edit.text != effective.font_family {
        state
            .shell_ui
            .terminal_font_family_edit
            .replace_text(&effective.font_family);
    }
    fan_out_terminal_appearance(state, host, &effective);
    if !handled_by_vault {
        TerminalHost::emit_event(host, AppEvent::TerminalAppearanceUpdated(effective));
    }
    true
}

fn apply_right_drawer_tab(
    state: &mut AppState,
    host: &mut dyn TickHost,
    target: Option<RightDrawerTab>,
) {
    let want_sftp = target == Some(RightDrawerTab::Sftp);
    let want_tunnels = target == Some(RightDrawerTab::Tunnels);
    let want_snippets = target == Some(RightDrawerTab::Snippets);
    let sftp_was_open = state.sftp.panel_open();

    if sftp_was_open != want_sftp {
        state.sftp.react_toggle_panel(host);
    }
    if want_sftp && !sftp_was_open && state.sftp.follow_cwd() {
        state.last_sftp_sync_pane = state.focused_pane_id;
        if let Some(pane_id) = state.focused_pane_id {
            let _ = trigger_cwd_sync_probe(state, host, pane_id, 0.0, None);
        }
    } else if !want_sftp {
        state.pending_cwd_probe = None;
    }
    if state.port_forward.is_panel_open() != want_tunnels {
        state.port_forward.toggle_panel();
    }
    if state.snippets.panel_open() != want_snippets {
        state.snippets.toggle_panel();
    }
    state.shell_ui.right_drawer_tab = target;
    if target != Some(RightDrawerTab::AiAssistant) {
        state.ai_assistant.composer_focused = false;
    }
    if target != Some(RightDrawerTab::Fleet) {
        state.fleet_ui.focused_input = None;
    }
    state.sftp_inspector.set_open(target.is_some());
}

fn set_active_right_drawer_tab(
    state: &mut AppState,
    host: &mut dyn TickHost,
    target: Option<RightDrawerTab>,
) {
    apply_right_drawer_tab(state, host, target);
    if !state.vault_status.sync_right_drawer_across_tabs && !state.workspace_layout.tabs.is_empty()
    {
        state
            .shell_ui
            .per_tab_right_drawer
            .insert(state.active_tab_id, target);
    }
}

fn init_new_tab_right_drawer(state: &mut AppState, host: &mut dyn TickHost, tab_id: TabId) {
    if state.vault_status.sync_right_drawer_across_tabs {
        return;
    }
    state.shell_ui.per_tab_right_drawer.insert(tab_id, None);
    apply_right_drawer_tab(state, host, None);
}

fn sync_right_drawer_for_active_tab(state: &mut AppState, host: &mut dyn TickHost) {
    if state.vault_status.sync_right_drawer_across_tabs {
        return;
    }
    let target = if state.workspace_layout.tabs.is_empty() {
        None
    } else {
        state
            .shell_ui
            .per_tab_right_drawer
            .get(&state.active_tab_id)
            .copied()
            .flatten()
    };
    apply_right_drawer_tab(state, host, target);
}

fn apply_ai_chat_event(state: &mut AppState, event: crate::ai_runtime::AiChatEvent) -> bool {
    use crate::ai_runtime::AiChatEvent;
    match event {
        AiChatEvent::Started { .. } => false,
        AiChatEvent::Delta { request_id, text } => {
            if state.ai_assistant.streaming_request_id == Some(request_id) {
                return state.ai_assistant.append_drawer_delta(request_id, &text);
            }
            if let Some(target) = state.ai_assistant.inline_requests.get(&request_id).copied()
                && let Some(surface) = state.terminals.get_mut(&target.pane_id)
            {
                return surface.ai_popover_push_delta(&text);
            }
            false
        }
        AiChatEvent::Done {
            request_id,
            redaction,
            truncated,
        } => {
            if state.ai_assistant.streaming_request_id == Some(request_id) {
                let changed = state
                    .ai_assistant
                    .finish_drawer_streaming(request_id, truncated);
                if redaction.is_redacted() {
                    state.ai_assistant.last_redaction = Some(redaction);
                }
                return changed;
            }
            if let Some(target) = state.ai_assistant.inline_requests.remove(&request_id) {
                let mut changed = false;
                if let Some(surface) = state.terminals.get_mut(&target.pane_id) {
                    let commands =
                        app_kernel::extract_proposed_commands(&surface.ai_popover_state().response);
                    let already_redacted = surface.ai_popover_state().redacted;
                    surface.ai_popover_finish(
                        already_redacted || redaction.is_redacted(),
                        commands,
                        truncated,
                    );
                    changed = true;
                }
                if redaction.is_redacted() {
                    state.ai_assistant.last_redaction = Some(redaction);
                }
                return changed;
            }
            false
        }
        AiChatEvent::Failed {
            request_id,
            message,
        } => {
            if state.ai_assistant.streaming_request_id == Some(request_id) {
                return state
                    .ai_assistant
                    .fail_drawer_streaming(request_id, message);
            }
            if let Some(target) = state.ai_assistant.inline_requests.remove(&request_id) {
                let mut changed = false;
                if let Some(surface) = state.terminals.get_mut(&target.pane_id) {
                    surface.ai_popover_fail(message);
                    changed = true;
                }
                return changed;
            }
            false
        }
        AiChatEvent::Cancelled { request_id } => {
            if state.ai_assistant.streaming_request_id == Some(request_id) {
                return state.ai_assistant.cancel_drawer_streaming(request_id);
            }
            if let Some(target) = state.ai_assistant.inline_requests.remove(&request_id) {
                let mut changed = false;
                if let Some(surface) = state.terminals.get_mut(&target.pane_id) {
                    surface.ai_popover_fail("已取消生成。");
                    changed = true;
                }
                return changed;
            }
            false
        }
    }
}

fn reconcile_ai_context(state: &mut AppState, host: &mut dyn TickHost) -> bool {
    if !state.vault_status.lock_state.is_unlocked() {
        return false;
    }
    let drawer_ai = state.shell_ui.right_drawer_tab == Some(RightDrawerTab::AiAssistant);
    let mut candidates: Vec<PaneId> = Vec::new();
    if drawer_ai && let Some(pid) = state.focused_pane_id.or_else(|| host.focused_pane()) {
        candidates.push(pid);
    }
    if let Some(pid) = state.focused_pane_id
        && state
            .terminals
            .get(&pid)
            .is_some_and(|surface| surface.ai_popover_visible())
    {
        candidates.push(pid);
    }
    for target in state.ai_assistant.inline_requests.values() {
        candidates.push(target.pane_id);
    }
    candidates.sort_unstable();
    candidates.dedup();
    let mut changed = false;
    for pane_id in candidates {
        let Some(surface) = state.terminals.get(&pane_id) else {
            continue;
        };
        let has_output = surface
            .snapshot()
            .last_command_block
            .as_ref()
            .is_some_and(|block| block.output_lines > 0);
        if !has_output {
            if state
                .ai_assistant
                .last_command_outputs
                .remove(&pane_id)
                .is_some()
            {
                changed = true;
            }
            continue;
        }
        let revision = surface.snapshot_revision();
        if state
            .ai_assistant
            .last_output_request
            .get(&pane_id)
            .copied()
            == Some(revision)
        {
            continue;
        }
        if host.request_ai_last_command_output(pane_id) {
            state
                .ai_assistant
                .last_output_request
                .insert(pane_id, revision);
            changed = true;
        }
    }
    changed
}

fn ai_context_for_pane(
    state: &AppState,
    host: &dyn TickHost,
    pane_id: PaneId,
) -> Option<(app_kernel::PaneSummary, crate::ai_assistant::AiPaneContext)> {
    let summary = host.pane_summary(pane_id)?;
    let host_summary = host
        .host_summaries()
        .into_iter()
        .find(|h| h.host_id == summary.host_id);
    let surface = state.terminals.get(&pane_id);
    let has_last_output = surface
        .and_then(|s| s.snapshot().last_command_block.as_ref())
        .is_some_and(|block| block.output_lines > 0);
    let last_output = if has_last_output {
        state
            .ai_assistant
            .last_command_outputs
            .get(&pane_id)
            .map(String::as_str)
    } else {
        None
    };
    let metrics_status = state
        .metrics_bar
        .target()
        .filter(|target| target.host_id == summary.host_id)
        .map(|_| state.metrics_bar.status());
    let ctx = crate::ai_assistant::build_pane_context(
        &summary,
        host_summary.as_ref(),
        surface,
        last_output,
        metrics_status,
    );
    Some((summary, ctx))
}

fn send_ai_drawer_prompt(state: &mut AppState, host: &mut dyn TickHost, _now_secs: f64) -> bool {
    if state.ai_assistant.is_streaming() {
        return false;
    }
    let prompt = state.ai_assistant.composer_edit.text.trim().to_owned();
    if prompt.is_empty() {
        state.ai_assistant.error = Some("请输入问题或指令。".to_owned());
        state.ai_assistant.notice = None;
        return true;
    }
    let projection = host.ai_provider_projection();
    state.ai_provider = projection.clone();
    if let Err(error) = app_kernel::validate_ai_provider_settings(&projection.settings) {
        state.ai_assistant.error = Some(format!("{error} 请先在 设置 → AI 助手 完成配置。"));
        state.ai_assistant.notice = None;
        return true;
    }
    let focused = state.focused_pane_id.or_else(|| host.focused_pane());
    let (env, context_text) = match focused.and_then(|pid| ai_context_for_pane(state, host, pid)) {
        Some((summary, ctx)) => (
            summary.environment,
            crate::ai_assistant::build_ai_context_text(
                Some(&ctx),
                &state.ai_assistant.context_chips,
                projection.settings.include_pane_context,
            ),
        ),
        None => (
            Environment::Dev,
            crate::ai_assistant::build_ai_context_text(
                None,
                &state.ai_assistant.context_chips,
                projection.settings.include_pane_context,
            ),
        ),
    };
    let history = state.ai_assistant.messages.clone();
    let mut messages =
        crate::ai_assistant::build_drawer_chat_messages(&history, &prompt, &context_text);
    let prod_context = env == Environment::Prod
        || state.ai_assistant.prod_context_tainted
        || state
            .ai_assistant
            .context_chips
            .iter()
            .any(|chip| chip.environment == Environment::Prod);
    let redaction = if prod_context {
        state.ai_assistant.prod_context_tainted = true;
        crate::ai_assistant::apply_prod_redaction(&mut messages)
    } else {
        app_kernel::AiRedactionReport::default()
    };
    if prod_context {
        state.ai_assistant.last_redaction = Some(redaction);
        for chip in &mut state.ai_assistant.context_chips {
            chip.redacted = true;
        }
    }
    state.ai_assistant.push_user_message(prompt);
    state.ai_assistant.composer_edit.text.zeroize();
    state.ai_assistant.composer_edit.replace_text("");
    state.ai_assistant.error = None;
    state.ai_assistant.notice = None;
    let spec = crate::ai_runtime::AiChatRequestSpec {
        messages,
        kind: crate::ai_runtime::AiRequestKind::Drawer,
        redaction,
    };
    match host.submit_ai_chat(spec) {
        Ok(request_id) => {
            state.ai_assistant.begin_assistant_streaming(request_id);
        }
        Err(message) => {
            state.ai_assistant.error = Some(message);
        }
    }
    true
}

fn start_ai_inline_request(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: PaneId,
    mode: app_kernel::AiSelectionMode,
    text: &str,
) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        if let Some(surface) = state.terminals.get_mut(&pane_id) {
            surface.ai_popover_fail("未选中可分析的文本。");
        }
        return true;
    }
    let projection = host.ai_provider_projection();
    state.ai_provider = projection.clone();
    if let Err(error) = app_kernel::validate_ai_provider_settings(&projection.settings) {
        if let Some(surface) = state.terminals.get_mut(&pane_id) {
            surface.ai_popover_fail(format!("{error} 请先在 设置 → AI 助手 完成配置。"));
        }
        return true;
    }
    let summary = host.pane_summary(pane_id);
    let env = summary
        .as_ref()
        .map(|s| s.environment)
        .unwrap_or(Environment::Dev);
    let context_text = if let Some((_, ctx)) = ai_context_for_pane(state, host, pane_id) {
        crate::ai_assistant::build_ai_context_text(
            Some(&ctx),
            &state.ai_assistant.context_chips,
            projection.settings.include_pane_context,
        )
    } else {
        String::new()
    };
    let mut messages = crate::ai_assistant::build_ai_inline_messages(mode, &context_text, trimmed);
    let prod_context = env == Environment::Prod
        || state
            .ai_assistant
            .context_chips
            .iter()
            .any(|chip| chip.environment == Environment::Prod);
    let redaction = if prod_context {
        crate::ai_assistant::apply_prod_redaction(&mut messages)
    } else {
        app_kernel::AiRedactionReport::default()
    };
    let stale_inline_ids: Vec<u64> = state
        .ai_assistant
        .inline_requests
        .iter()
        .filter_map(|(&req_id, target)| (target.pane_id == pane_id).then_some(req_id))
        .collect();
    for old_id in stale_inline_ids {
        state.ai_assistant.inline_requests.remove(&old_id);
        let _ = host.cancel_ai_chat(old_id);
    }
    if let Some(surface) = state.terminals.get_mut(&pane_id) {
        surface.ai_popover_begin_request(mode);
        surface.ai_popover_set_redacted(prod_context);
    }
    if prod_context {
        state.ai_assistant.last_redaction = Some(redaction);
    }
    let spec = crate::ai_runtime::AiChatRequestSpec {
        messages,
        kind: crate::ai_runtime::AiRequestKind::Inline { pane_id, mode },
        redaction,
    };
    match host.submit_ai_chat(spec) {
        Ok(request_id) => {
            state.ai_assistant.inline_requests.insert(
                request_id,
                crate::ai_assistant::InlineRequestTarget { pane_id, mode },
            );
        }
        Err(message) => {
            if let Some(surface) = state.terminals.get_mut(&pane_id) {
                surface.ai_popover_fail(message);
            }
        }
    }
    true
}

fn attach_ai_selection_context(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: PaneId,
    text: &str,
) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    let summary = host.pane_summary(pane_id);
    let host_label = summary
        .as_ref()
        .map(|s| s.host_label.clone())
        .unwrap_or_else(|| "终端".to_owned());
    let env = summary
        .as_ref()
        .map(|s| s.environment)
        .unwrap_or(Environment::Dev);
    state.ai_assistant.push_context_chip(
        app_kernel::AiContextChipKind::TerminalSelection,
        "终端选中文本",
        host_label,
        env,
        trimmed,
    );
    state.ai_assistant.error = None;
    state.ai_assistant.notice = Some("已引入选中内容到 AI 助手上下文。".to_owned());
    set_active_right_drawer_tab(state, host, Some(RightDrawerTab::AiAssistant));
    if let Some(surface) = state.terminals.get_mut(&pane_id) {
        surface.dismiss_ai_popover();
    }
    true
}

fn handle_ai_selection_extracted(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: PaneId,
    purpose: SelectionExtractPurpose,
    text: String,
) -> bool {
    match purpose {
        SelectionExtractPurpose::AiExplain => start_ai_inline_request(
            state,
            host,
            pane_id,
            app_kernel::AiSelectionMode::Explain,
            &text,
        ),
        SelectionExtractPurpose::AiFix => start_ai_inline_request(
            state,
            host,
            pane_id,
            app_kernel::AiSelectionMode::Fix,
            &text,
        ),
        SelectionExtractPurpose::AiAttachToAssistant => {
            attach_ai_selection_context(state, host, pane_id, &text)
        }
        _ => false,
    }
}

fn handle_ai_assistant_action(
    state: &mut AppState,
    host: &mut dyn TickHost,
    action: crate::ai_assistant::AiAssistantAction,
    now_secs: f64,
) -> bool {
    use crate::ai_assistant::AiAssistantAction;
    match action {
        AiAssistantAction::Send => send_ai_drawer_prompt(state, host, now_secs),
        AiAssistantAction::Cancel => {
            if let Some(request_id) = state.ai_assistant.streaming_request_id {
                if host.cancel_ai_chat(request_id) {
                    state.ai_assistant.notice = Some("正在取消生成…".to_owned());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        }
        AiAssistantAction::RemoveContextChip(id) => state.ai_assistant.remove_context_chip(id),
        AiAssistantAction::ClearConversation => {
            clear_ai_conversation_and_cancel_inflight(state, host)
        }
        AiAssistantAction::OpenSettings => {
            state.shell_ui.settings_open = true;
            state.shell_ui.settings_tab = crate::ui_overlays::SettingsTab::AiAssistant;
            state.shell_ui.ai_settings.hydrated = false;
            state.shell_ui.ai_settings.validation_error = None;
            state.shell_ui.ai_settings.notice = None;
            true
        }
    }
}

fn clear_ai_conversation_and_cancel_inflight(
    state: &mut AppState,
    host: &mut dyn TickHost,
) -> bool {
    if let Some(request_id) = state.ai_assistant.streaming_request_id {
        let _ = host.cancel_ai_chat(request_id);
    }
    let inline_ids: Vec<(u64, PaneId)> = state
        .ai_assistant
        .inline_requests
        .iter()
        .map(|(&req_id, target)| (req_id, target.pane_id))
        .collect();
    for (req_id, pane_id) in inline_ids {
        let _ = host.cancel_ai_chat(req_id);
        if let Some(surface) = state.terminals.get_mut(&pane_id) {
            surface.ai_popover_fail("已清空对话，请求已取消。".to_owned());
        }
    }
    state.ai_assistant.clear_conversation();
    true
}

/// Fill-only insertion of an AI-proposed command into a terminal **Pane** command line.
///
/// Guarantees zero `\r`/`\n` bytes, respects the per-**Pane** read-only lock, and routes through
/// **Danger Guard** (`CommandBatchSource::AiFill`) before any PTY bytes are transmitted.
fn handle_ai_fill_command(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: Option<PaneId>,
    command: String,
    now_secs: f64,
) -> bool {
    let Some(command) = app_kernel::sanitize_ai_command(&command) else {
        state.ai_assistant.error = Some("该命令不是单行安全命令，已拒绝填入。".to_owned());
        state.ai_assistant.notice = None;
        return true;
    };
    let Some(target) = pane_id
        .or(state.focused_pane_id)
        .or_else(|| host.focused_pane())
    else {
        state.ai_assistant.error = Some("没有可填入命令的终端窗格。".to_owned());
        state.ai_assistant.notice = None;
        return true;
    };
    if host.pane_summary(target).is_none() {
        state.ai_assistant.error = Some("当前终端窗格不可用。".to_owned());
        state.ai_assistant.notice = None;
        return true;
    }
    if state.is_pane_write_locked(target, now_secs) {
        state.ai_assistant.error = Some("当前窗格已只读锁定，无法填入命令。".to_owned());
        state.ai_assistant.notice = None;
        return true;
    }
    if state
        .terminal(target)
        .is_some_and(|surface| surface.snapshot().is_alt_screen)
    {
        state.ai_assistant.error = Some("当前窗格处于全屏程序，无法填入命令行。".to_owned());
        state.ai_assistant.notice = None;
        return true;
    }
    if state.danger_dialog.is_open() {
        state.ai_assistant.error =
            Some("已有待确认的高危防护弹窗，请先处理当前确认框后再填入命令。".to_owned());
        state.ai_assistant.notice = None;
        return true;
    }
    state.ai_assistant.error = None;
    let result = dispatch_command_batch(
        state,
        host,
        vec![target],
        Bytes::from(command.into_bytes()),
        CommandBatchSource::AiFill,
        now_secs,
    );
    if state.danger_dialog.is_open() {
        state.ai_assistant.notice = Some("高危命令需在确认框中确认后才会填入命令行。".to_owned());
    } else if result {
        state.ai_assistant.notice =
            Some("已填入命令行（未自动执行），请确认后再按回车。".to_owned());
    } else {
        state.ai_assistant.error = Some("当前窗格不可写入，未能填入命令行。".to_owned());
        state.ai_assistant.notice = None;
    }
    result
}

fn process_pane_output_line_auto_expect(
    state: &mut AppState,
    host: &mut dyn TickHost,
    pane_id: PaneId,
    line: String,
    now_secs: f64,
) -> bool {
    // Never transmit background auto-expect replies or overwrite an active Danger Guard dialog.
    if state.danger_dialog.is_open() {
        return false;
    }
    let stage = resolve_auto_expect_stage(state, host, pane_id);
    if stage == AutoExpectStage::Inactive {
        return false;
    }
    let Some(summary) = host.pane_summary(pane_id) else {
        return false;
    };
    let ctx = AutoExpectContext {
        pane_id,
        host_id: summary.host_id,
        host_label: summary.host_label,
        environment: summary.environment,
        stage,
        line,
        totp_code: host.current_totp_for_host(summary.host_id),
    };
    let Ok(decision) = state.plugin_runtime.evaluate_auto_expect(&ctx, now_secs) else {
        return false;
    };
    match decision {
        AutoExpectDecision::NoMatch => false,
        AutoExpectDecision::Send {
            rule_id,
            response,
            summary: trigger_summary,
        } => {
            state.auto_expect_notice = Some(AutoExpectNotice {
                pane_id,
                rule_id: rule_id.clone(),
                summary: trigger_summary.clone(),
                rate_limited: false,
                triggered_at_secs: now_secs,
            });
            TerminalHost::emit_event(
                host,
                AppEvent::AutoExpectTriggered {
                    pane_id,
                    rule_id,
                    summary: trigger_summary,
                },
            );
            // Red Line #6 / ADR-0004: EVERY auto-expect reply MUST flow through Danger Guard!
            dispatch_command_batch(
                state,
                host,
                vec![pane_id],
                Bytes::from(response),
                CommandBatchSource::AutoExpect,
                now_secs,
            )
        }
        AutoExpectDecision::RateLimited {
            rule_id,
            summary: trigger_summary,
            reason,
        } => {
            state.auto_expect_notice = Some(AutoExpectNotice {
                pane_id,
                rule_id: rule_id.clone(),
                summary: format!("{trigger_summary} — {reason}"),
                rate_limited: true,
                triggered_at_secs: now_secs,
            });
            TerminalHost::emit_event(
                host,
                AppEvent::AutoExpectRateLimited {
                    pane_id,
                    rule_id,
                    reason,
                },
            );
            true
        }
    }
}

fn is_terminal_enter_key(key: &TerminalKey, mods: TerminalModifiers) -> bool {
    if mods.alt || mods.super_key {
        return false;
    }
    match key {
        TerminalKey::Enter => true,
        TerminalKey::Text(s) if mods.ctrl && !mods.shift => {
            matches!(s.as_str(), "m" | "M" | "j" | "J")
        }
        _ => false,
    }
}

fn react_terminal_or_find_key(
    state: &mut AppState,
    host: &mut dyn TickHost,
    key: &TerminalKey,
    mods: TerminalModifiers,
    now_secs: f64,
) -> bool {
    if (mods.ctrl && mods.shift || mods.super_key)
        && matches!(key, TerminalKey::Text(s) if s.eq_ignore_ascii_case("f"))
    {
        host.record_vault_activity(now_secs);
        if let Some(surface) = state.focused_terminal_mut() {
            surface.react_open_find(host);
            return true;
        }
        return false;
    }
    if state
        .focused_terminal()
        .is_some_and(TerminalSurfaceState::is_find_capturing)
    {
        host.record_vault_activity(now_secs);
        if let Some(surface) = state.focused_terminal_mut() {
            return match key {
                TerminalKey::Escape => surface.react_close_find(host),
                TerminalKey::Enter => {
                    surface.react_find_step(if mods.shift { -1 } else { 1 }, host);
                    true
                }
                TerminalKey::Backspace => surface.react_pop_find_char(host),
                TerminalKey::Text(s) if !mods.ctrl && !mods.alt && !mods.super_key => {
                    surface.react_push_find_char(s, host);
                    true
                }
                _ => true,
            };
        }
        return false;
    }
    host.record_vault_activity(now_secs);
    react_focused_terminal_key(state, host, key, mods, now_secs)
}

fn react_focused_terminal_key(
    state: &mut AppState,
    host: &mut dyn TickHost,
    key: &TerminalKey,
    mods: TerminalModifiers,
    now_secs: f64,
) -> bool {
    let (pane_id, is_focused) = match state.focused_terminal() {
        Some(surface) => (surface.pane_id(), surface.focused()),
        // No terminal Pane is focused (e.g. Launch canvas): still honor global workspace binds.
        None => {
            return match resolve_bind_with(&state.effective_binds, key, mods, false) {
                Some(BindAction::QuickConnect) => {
                    TerminalHost::push_command(host, AppCommand::RequestQuickConnect);
                    true
                }
                Some(BindAction::LockVault) => {
                    TerminalHost::push_command(host, AppCommand::LockVault);
                    true
                }
                _ => false,
            };
        }
    };
    let passes_to_terminal = is_focused
        && route_key_layered(&state.effective_binds, key, mods, true, |_, _| false)
            == KeyRouteOutcome::PassToTerminal;
    let focused_locked = state.is_pane_write_locked(pane_id, now_secs);
    let broadcast_targets = state.active_broadcast_targets();
    if is_terminal_enter_key(key, mods)
        && passes_to_terminal
        && let Some(bytes) = KeyEncoder::encode(key, mods)
    {
        let targets = writable_targets(
            state,
            broadcast_targets.unwrap_or_else(|| vec![pane_id]),
            now_secs,
        );
        if targets.is_empty() {
            return true;
        }
        for &target_id in &targets {
            disarm_post_connect_bastion(state, host, target_id);
            if state
                .terminal(target_id)
                .is_some_and(|surface| surface.scroll_offset() > 0)
            {
                TerminalHost::push_command(
                    host,
                    AppCommand::ScrollPane {
                        pane_id: target_id,
                        offset_from_bottom: 0,
                    },
                );
            }
        }
        TerminalHost::push_command(
            host,
            AppCommand::SendCommandBatch {
                targets,
                payload: bytes,
                source: CommandBatchSource::TerminalEnter,
            },
        );
        if state.sftp.follow_cwd()
            && state.sftp.panel_open()
            && state
                .terminal(pane_id)
                .is_some_and(|surface| !surface.snapshot().is_alt_screen)
        {
            let _ = trigger_cwd_sync_probe(
                state,
                host,
                pane_id,
                now_secs,
                Some(CWD_PROBE_AFTER_ENTER_DELAY_SECS),
            );
        }
        return true;
    }
    if passes_to_terminal
        && let Some(targets) = broadcast_targets
        && let Some(encoded) = KeyEncoder::encode(key, mods)
    {
        let targets = writable_targets(state, targets, now_secs);
        if targets.is_empty() {
            return true;
        }
        let mut any_sent = false;
        for target_id in targets {
            disarm_post_connect_bastion(state, host, target_id);
            if state
                .terminal(target_id)
                .is_some_and(|surface| surface.scroll_offset() > 0)
            {
                TerminalHost::push_command(
                    host,
                    AppCommand::ScrollPane {
                        pane_id: target_id,
                        offset_from_bottom: 0,
                    },
                );
            }
            TerminalHost::push_command(
                host,
                AppCommand::SendPtyBytes {
                    pane_id: target_id,
                    bytes: encoded.clone(),
                },
            );
            any_sent = true;
        }
        return any_sent;
    }
    if focused_locked && passes_to_terminal {
        // Read-only locked Pane: consume keystroke with zero PTY bytes transmitted.
        return true;
    }
    let binds_snapshot = state.effective_binds.clone();
    let handled = state
        .terminal_mut(pane_id)
        .is_some_and(|surface| surface.react_key_with_binds(&binds_snapshot, key, mods, host));
    if handled && passes_to_terminal && KeyEncoder::encode(key, mods).is_some() {
        disarm_post_connect_bastion(state, host, pane_id);
    }
    handled
}

fn react_focused_terminal_paste(
    state: &mut AppState,
    host: &mut dyn TickHost,
    text: &str,
    now_secs: f64,
) -> bool {
    let (pane_id, bracketed) = match state.focused_terminal() {
        Some(surface) if surface.focused() && !text.is_empty() => {
            (surface.pane_id(), surface.snapshot().bracketed_paste_mode)
        }
        _ => return false,
    };
    let encoded = encode_paste(text, bracketed);
    if encoded.is_empty() {
        return false;
    }
    let targets = writable_targets(
        state,
        state
            .active_broadcast_targets()
            .unwrap_or_else(|| vec![pane_id]),
        now_secs,
    );
    if targets.is_empty() {
        return true;
    }
    for &target_id in &targets {
        disarm_post_connect_bastion(state, host, target_id);
        if state
            .terminal(target_id)
            .is_some_and(|surface| surface.scroll_offset() > 0)
        {
            TerminalHost::push_command(
                host,
                AppCommand::ScrollPane {
                    pane_id: target_id,
                    offset_from_bottom: 0,
                },
            );
        }
    }
    TerminalHost::push_command(
        host,
        AppCommand::SendCommandBatch {
            targets,
            payload: encoded,
            source: CommandBatchSource::TerminalPaste,
        },
    );
    true
}

fn react_focused_terminal_ime_commit(
    state: &mut AppState,
    host: &mut dyn TickHost,
    text: &str,
    now_secs: f64,
) -> bool {
    let focused_locked = state
        .focused_terminal()
        .filter(|surface| surface.focused())
        .map(TerminalSurfaceState::pane_id)
        .is_some_and(|pane_id| state.is_pane_write_locked(pane_id, now_secs));
    if focused_locked {
        if let Some(surface) = state.focused_terminal_mut() {
            let _ = surface.react_ime_cancel();
        }
        return true;
    }
    if text.contains(['\r', '\n']) {
        let cleared = state
            .focused_terminal_mut()
            .is_some_and(TerminalSurfaceState::react_ime_cancel);
        let sent = react_focused_terminal_paste(state, host, text, now_secs);
        return cleared || sent;
    }
    if let Some(targets) = state.active_broadcast_targets()
        && !text.is_empty()
        && state
            .focused_terminal()
            .is_some_and(TerminalSurfaceState::focused)
    {
        let _ = state
            .focused_terminal_mut()
            .map(TerminalSurfaceState::react_ime_cancel);
        let payload = Bytes::from(text.as_bytes().to_vec());
        let targets = writable_targets(state, targets, now_secs);
        for target_id in targets {
            disarm_post_connect_bastion(state, host, target_id);
            TerminalHost::push_command(
                host,
                AppCommand::SendPtyBytes {
                    pane_id: target_id,
                    bytes: payload.clone(),
                },
            );
        }
        return true;
    }
    let focused_pane = state
        .focused_terminal()
        .filter(|surface| surface.focused() && !text.is_empty())
        .map(TerminalSurfaceState::pane_id);
    let handled = state
        .focused_terminal_mut()
        .is_some_and(|surface| surface.react_ime_commit(text, host));
    if let Some(pane_id) = focused_pane {
        disarm_post_connect_bastion(state, host, pane_id);
    }
    handled
}

fn decode_payload_for_danger_scan(payload: &[u8]) -> String {
    let raw = String::from_utf8_lossy(payload);
    raw.replace("\x1b[200~", "").replace("\x1b[201~", "")
}

fn apply_danger_dialog_action(
    state: &mut AppState,
    host: &mut dyn TickHost,
    action: DangerDialogAction,
    now_secs: f64,
) -> bool {
    let Some(batch) = state.danger_dialog.take_active() else {
        return false;
    };
    match action {
        DangerDialogAction::Cancel => {
            TerminalHost::emit_event(
                host,
                AppEvent::DangerGuardCancelled {
                    targets: batch.targets,
                    rule_id: batch.rule_id,
                    source: batch.source,
                },
            );
            true
        }
        DangerDialogAction::ConfirmExecute => {
            TerminalHost::emit_event(
                host,
                AppEvent::DangerGuardConfirmed {
                    targets: batch.targets.clone(),
                    rule_id: batch.rule_id,
                    source: batch.source,
                },
            );
            dispatch_approved_command_batch(
                state,
                host,
                batch.targets,
                batch.skipped_targets,
                batch.payload,
                batch.source,
                now_secs,
            )
        }
    }
}

struct BlockingMatch {
    is_prod: bool,
    severity: DangerSeverity,
    rule_id: String,
    reason: String,
    matched_text: String,
    command_preview: String,
}

/// Single unified outgoing command batch exit in Phase 3 (`React`).
///
/// Enforces **Danger Guard** (`ADR-0004`, Red Line #6) synchronously before fanout:
/// - Evaluates EVERY live target **Pane**'s context (`RenderSnapshot`, **Environment**,
///   `is_alt_screen`, `osc133_command_active`, per-**Host** strict mode).
/// - If ANY live target **Pane** matches a high-risk rule, blocks the ENTIRE batch atomically
///   (ZERO bytes transmitted to ANY **Pane**) and opens a single `DangerGuardDialog` listing all
///   affected **Panes** with `prod` badges highlighted.
fn dispatch_command_batch(
    state: &mut AppState,
    host: &mut dyn TickHost,
    targets: Vec<PaneId>,
    payload: Bytes,
    source: CommandBatchSource,
    now_secs: f64,
) -> bool {
    if payload.is_empty() {
        return false;
    }

    let mut seen = HashSet::with_capacity(targets.len());
    let mut live_targets = Vec::with_capacity(targets.len());
    let mut skipped_targets = Vec::new();

    for pane_id in targets {
        if !seen.insert(pane_id) {
            continue;
        }
        // Read-only locked Panes are skipped with ZERO bytes before Danger Guard evaluation.
        if state.is_pane_write_locked(pane_id, now_secs) {
            skipped_targets.push(pane_id);
            continue;
        }
        match host.pane_summary(pane_id) {
            Some(summary) => live_targets.push(summary),
            None => skipped_targets.push(pane_id),
        }
    }

    if live_targets.is_empty() {
        host.emit_snippet_event(AppEvent::CommandBatchDispatched {
            targets: Vec::new(),
            skipped_targets,
            payload_len: payload.len(),
            source,
        });
        return true;
    }

    let payload_text = if source == CommandBatchSource::TerminalEnter {
        None
    } else {
        Some(decode_payload_for_danger_scan(&payload))
    };

    let mut affected_panes = Vec::with_capacity(live_targets.len());
    let mut blocking_match: Option<BlockingMatch> = None;

    for summary in &live_targets {
        let pane_id = summary.pane_id;
        let snap = state.terminals.get(&pane_id).map(|s| s.snapshot());
        let is_alt_screen = snap.is_some_and(|s| s.is_alt_screen);
        let osc133_passthrough = snap.is_some_and(|s| s.osc133_command_active);
        let command_line = match source {
            CommandBatchSource::TerminalEnter => snap
                .and_then(|s| s.current_command_line.clone())
                .unwrap_or_default(),
            CommandBatchSource::TerminalPaste
            | CommandBatchSource::SnippetSingle
            | CommandBatchSource::SnippetBroadcast
            | CommandBatchSource::AutoExpect
            | CommandBatchSource::AiFill
            | CommandBatchSource::SftpTailFollow
            | CommandBatchSource::SftpCd
            | CommandBatchSource::FleetBatch => payload_text.clone().unwrap_or_default(),
        };
        let strict_prod_mode = state
            .strict_danger_guard_override(summary.host_id)
            .unwrap_or_else(|| host.is_pane_strict_danger_guard(pane_id));

        let check_ctx = DangerCheckContext {
            command_line: command_line.clone(),
            source,
            environment: summary.environment,
            is_alt_screen,
            osc133_passthrough,
            strict_prod_mode,
        };

        let verdict = match state.plugin_runtime.check_danger(&check_ctx) {
            Ok(v) => v,
            Err(err) => {
                // Fail-safe: a runaway/broken plugin never freezes UI and never silently bypasses
                // safety; surface confirmation dialog with explicit Cancel/Confirm.
                DangerGuardVerdict::Block {
                    rule_id: "plugin-runtime-error".to_owned(),
                    severity: DangerSeverity::High,
                    reason: format!(
                        "高危防护插件异常（已安全阻断）：{}",
                        crate::plugin_installer::format_plugin_error_zh(&err.to_string())
                    ),
                    matched_text: command_line.clone(),
                }
            }
        };

        let triggered = match verdict {
            DangerGuardVerdict::Allow => false,
            DangerGuardVerdict::Block {
                rule_id,
                severity,
                reason,
                matched_text,
            } => {
                let is_prod = summary.environment == Environment::Prod;
                let replace = match &blocking_match {
                    None => true,
                    Some(prev) => {
                        (is_prod && !prev.is_prod)
                            || (is_prod == prev.is_prod && severity > prev.severity)
                    }
                };
                if replace {
                    blocking_match = Some(BlockingMatch {
                        is_prod,
                        severity,
                        rule_id,
                        reason,
                        matched_text,
                        command_preview: command_line,
                    });
                }
                true
            }
        };

        affected_panes.push(DangerTargetPane {
            pane_id,
            host_id: summary.host_id,
            host_label: summary.host_label.clone(),
            environment: summary.environment,
            triggered,
        });
    }

    if let Some(m) = blocking_match {
        let live_pane_ids: Vec<PaneId> = live_targets.iter().map(|s| s.pane_id).collect();
        let opened = state.danger_dialog.open(BlockedCommandBatch {
            targets: live_pane_ids.clone(),
            skipped_targets,
            payload,
            source,
            command_preview: m.command_preview,
            rule_id: m.rule_id.clone(),
            severity: m.severity,
            reason: m.reason.clone(),
            matched_text: m.matched_text,
            affected_panes,
        });
        if !opened {
            return false;
        }
        TerminalHost::emit_event(
            host,
            AppEvent::DangerGuardBlocked {
                targets: live_pane_ids,
                rule_id: m.rule_id,
                reason: m.reason,
                source,
            },
        );
        return true;
    }

    let live_pane_ids: Vec<PaneId> = live_targets.into_iter().map(|s| s.pane_id).collect();
    dispatch_approved_command_batch(
        state,
        host,
        live_pane_ids,
        skipped_targets,
        payload,
        source,
        now_secs,
    )
}

fn dispatch_approved_command_batch(
    state: &mut AppState,
    host: &mut dyn TickHost,
    targets: Vec<PaneId>,
    mut skipped_targets: Vec<PaneId>,
    payload: Bytes,
    source: CommandBatchSource,
    now_secs: f64,
) -> bool {
    let mut dispatched_targets = Vec::with_capacity(targets.len());
    let payload_len = payload.len();

    for pane_id in targets {
        // Re-check liveness and lock state (a Pane could close or lock while DangerGuardDialog
        // was open).
        if host.pane_summary(pane_id).is_none() || state.is_pane_write_locked(pane_id, now_secs) {
            skipped_targets.push(pane_id);
            continue;
        }
        send_pty_bytes_nonblocking(state, host, pane_id, payload.clone(), now_secs);
        dispatched_targets.push(pane_id);
    }

    host.emit_snippet_event(AppEvent::CommandBatchDispatched {
        targets: dispatched_targets,
        skipped_targets,
        payload_len,
        source,
    });
    true
}

fn collect_update_restart_blockers(
    state: &AppState,
    host: &dyn TickHost,
) -> (Vec<String>, Vec<String>) {
    let mut prod_panes = Vec::new();
    for pane_id in state.workspace_layout.all_pane_ids() {
        if let Some(summary) = host.pane_summary(pane_id)
            && summary.environment == Environment::Prod
        {
            prod_panes.push(summary.host_label);
        }
    }
    let mut active_transfers = Vec::new();
    for transfer in state.sftp.transfers() {
        if transfer.status.is_active() {
            let dir = match transfer.direction {
                app_kernel::SftpTransferDirection::Upload => "上传",
                app_kernel::SftpTransferDirection::Download => "下载",
                app_kernel::SftpTransferDirection::HostToHost => "主机直传",
            };
            active_transfers.push(format!("{dir} {}", transfer.remote_path));
        }
    }
    (prod_panes, active_transfers)
}

fn flush_all_pending_persistence(state: &mut AppState, host: &mut dyn TickHost) {
    let layout_dirty = host.take_layout_dirty() || state.layout_dirty_since.take().is_some();
    if layout_dirty {
        host.schedule_async_persist_target(PersistTarget::Layout);
    }

    let vault_dirty = host.take_vault_dirty() || state.vault_dirty_since.take().is_some();
    if vault_dirty {
        host.schedule_async_persist_target(PersistTarget::Vault);
    }

    let vard_ssh_dirty =
        host.take_vard_ssh_config_dirty() || state.vard_ssh_config_dirty_since.take().is_some();
    if vard_ssh_dirty {
        host.schedule_async_persist_target(PersistTarget::VardSshConfig);
    }
}

fn execute_staged_update_restart(
    state: &mut AppState,
    host: &mut dyn TickHost,
    staged_version: String,
) -> bool {
    state.shell_ui.update_restart_confirm = None;
    state.shell_ui.close_settings();
    flush_all_pending_persistence(state, host);
    state.pending_update_restart = Some(staged_version.clone());
    let _ = host.handle_update_command(AppCommand::ApplyStagedUpdateAndRestart);
    TerminalHost::emit_event(host, AppEvent::UpdateRestartRequested { staged_version });
    true
}

/// Phase 4 (`Persist`): debounces dirty layout/Vault/managed SSH config flags by 500ms after
/// the *last* dirty signal for each target and dispatches async atomic persist off the UI thread.
pub fn phase_persist(state: &mut AppState, host: &mut dyn TickHost, frame: &FrameCtx) {
    if host.take_layout_dirty() {
        state.layout_dirty_since = Some(frame.now_secs);
    }
    if host.take_vault_dirty() {
        state.vault_dirty_since = Some(frame.now_secs);
    }
    if host.take_vard_ssh_config_dirty() {
        state.vard_ssh_config_dirty_since = Some(frame.now_secs);
    }

    if let Some(since) = state.layout_dirty_since
        && (frame.now_secs - since) >= PERSIST_DEBOUNCE_SECS
    {
        state.layout_dirty_since = None;
        host.schedule_async_persist_target(PersistTarget::Layout);
    }

    if let Some(since) = state.vault_dirty_since
        && (frame.now_secs - since) >= PERSIST_DEBOUNCE_SECS
    {
        state.vault_dirty_since = None;
        host.schedule_async_persist_target(PersistTarget::Vault);
    }

    if let Some(since) = state.vard_ssh_config_dirty_since
        && (frame.now_secs - since) >= PERSIST_DEBOUNCE_SECS
    {
        state.vard_ssh_config_dirty_since = None;
        host.schedule_async_persist_target(PersistTarget::VardSshConfig);
    }
}
