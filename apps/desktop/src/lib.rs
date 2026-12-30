//! Vard desktop application shell (Tier 4).
//!
//! Aggregates `AppState` and `DesktopHost`, runs the unidirectional 4-phase tick loop on every
//! Rune frame (`Ingest -> Derive -> React -> Persist`), and renders the OpenCode Minimal flush
//! terminal workspace with multi-**Tab** `TabStrip`, arbitrarily nested `SplitPane`, 232px Host
//! sidebar, unified 372px right tool drawer (SFTP / Tunnels / Snippets), 26px bottom status
//! footer, floating Metrics/Transport/Vault popovers, right-click Context Menus, and Universal
//! Secondary Delete Confirmation.

#![deny(unsafe_code)]

pub mod adjacent_session;
pub mod ai_assistant;
pub mod ai_runtime;
pub mod audit;
pub mod audit_view;
pub mod auth_dialog;
pub mod bench;
pub mod client_import;
pub mod danger_dialog;
pub mod ffi;
pub mod fleet_view;
pub mod headless_scenes;
pub mod host;
pub mod host_provider_runtime;
pub mod metrics_runtime;
pub mod plugin_installer;
pub mod plugin_launch;
pub mod reconnect_runtime;
pub mod secondary_window;
pub mod session_bridge;
pub mod session_recorder;
pub mod sftp_runtime;
pub mod ssh_launch;
pub mod tick;
pub mod tmux_control;
pub mod tunnel_runtime;
pub mod ui_overlays;
pub mod updater_runtime;
pub mod vault_runtime;
pub mod vault_sync;

pub use host::DesktopHost;
pub use plugin_launch::PluginLaunchConfig;
pub use ssh_launch::SshLaunchConfig;
pub use tick::AppState;

use std::borrow::Cow;
use std::path::PathBuf;
use std::rc::Rc;

use app_kernel::{
    AppCommand, AppEvent, Environment, OpenHostTarget, PaneId, SelectionExtractPurpose,
    SftpEntryKind, SplitAxis, SplitNode, TabId, TabLayout, VaultHost, VaultLockState,
    WorkspaceHost,
};
use app_kit::{EnvironmentTokens, icons};
use feature_host_explorer::{
    HostExplorerAction, HostSidebarCallbacks, HostTreeContextTarget, build_host_editor_overlay,
    build_host_sidebar_with_callbacks, build_quick_connect_overlay,
};
use feature_port_forward::{PortForwardAction, build_port_forward_panel};
use feature_sftp_browser::SftpContextTarget;
use feature_snippets::SnippetsAction;
use feature_terminal_surface::{
    AiSelectionPopoverAction, AiSelectionPopoverHandlers, HoverCardHandlers, HoverLinkAction,
    PaneHeaderActions,
};
use rune::{
    App, AppSpec, Color, ColorScheme, Cx, El, Icon, Ime, Key, KeyEvent, Mods, PasteHandler, Phase,
    PointerButton, PointerPress, ScrollSpec, TextStyle, Titlebar, Transition, Tx, TxHandler, Vec2,
    Waker, col, el, icon, row, spacer, text,
};
use rune_kit::shell::{
    SplitView, TabItem, TabItemStatus, TabOrientation, TabReorder, TabStrip, TabTearOut,
    TearOutSpec,
};
use rune_kit::{Loader, Spinner, SplitAxis as KitSplitAxis, SplitPane, TextInput};
use ssh_core::TransportSessionState;
use vt_core::{MouseButton, TerminalKey, TerminalModifiers};

use crate::tick::{FrameCtx, TickInput, run_tick};
use crate::ui_overlays::{
    ContextMenuAction, ContextMenuEntry, ContextMenuState, DeleteConfirmState, PendingDeleteTarget,
    RightDrawerTab, SettingsTab, ThemeMode,
};
use crate::vault_runtime::VaultBootstrapConfig;

const INITIAL_PANE_ID: PaneId = PaneId(1);
pub const DEFAULT_WINDOW_SIZE: (f32, f32) = (1140.0, 740.0);
const WINDOW_SIZE: (f32, f32) = DEFAULT_WINDOW_SIZE;
const VARD_APP_ICON_PNG: &[u8] = include_bytes!("../../../assets/brand/icon-256.png");
pub const STATUS_BANNER_KEY: &str = "pane-status-banner";
pub const TOAST_REGION_KEY: &str = "vard-toast-region";
pub const ASYNC_LOADING_TOAST_KEY: &str = "vard-async-loading-toast";
pub const AUTO_EXPECT_NOTICE_KEY: &str = "vard-auto-expect-notice";
pub const AUTO_EXPECT_DISMISS_BTN_KEY: &str = "vard-auto-expect-dismiss-btn";
pub const ENV_WARNING_BAR_KEY: &str = "vard-env-warning-bar";
pub const ENV_WARNING_STRIPE_KEY: &str = "vard-env-warning-stripe";
pub const ENV_STATUS_CUE_KEY: &str = "vard-env-status-cue";
pub const READONLY_STATUS_CUE_KEY: &str = "vard-readonly-status-cue";
pub const RECONNECT_NOW_BUTTON_KEY: &str = "vard-reconnect-now-btn";
pub const TAB_STRIP_KEY: &str = "vard-tab-strip";
pub const WORKSPACE_BAR_KEY: &str = "vard-workspace-bar";
pub const NEW_TAB_BUTTON_KEY: &str = "vard-new-tab-btn";
pub const TOPBAR_LOCAL_SHELL_BTN_KEY: &str = "vard-topbar-local-shell-btn";
pub const TOPBAR_ADJACENT_SESSION_BTN_KEY: &str = "vard-topbar-adjacent-session-btn";
pub const SPLIT_H_BUTTON_KEY: &str = "vard-split-h-btn";
pub const SPLIT_V_BUTTON_KEY: &str = "vard-split-v-btn";
pub const VAULT_LOCK_BUTTON_KEY: &str = "vard-vault-lock-btn";
pub const VAULT_LOCK_SCREEN_KEY: &str = "vault-lock-screen";
pub const VAULT_PASSWORD_BOX_KEY: &str = "vault-password-box";
pub const VAULT_UNLOCK_SUBMIT_BTN_KEY: &str = "vault-unlock-submit-btn";
pub const VAULT_UNLOCK_SPINNER_KEY: &str = "vault-unlock-spinner";
pub const VAULT_LOCK_ERROR_KEY: &str = "vault-lock-error";
pub const VAULT_LOCK_SETTINGS_HINT_KEY: &str = "vault-lock-settings-hint";
pub const VAULT_POPOVER_MODE_BADGE_KEY: &str = "vault-popover-mode-badge";
pub const VARD_CONF_EXPORT_TOGGLE_KEY: &str = "vard-ssh-export-toggle-btn";
pub const VARD_CONF_INCLUDE_BANNER_KEY: &str = "vard-ssh-include-guidance";
pub const SFTP_TOGGLE_BUTTON_KEY: &str = "vard-sftp-toggle-btn";
pub const TUNNELS_TOGGLE_BUTTON_KEY: &str = "vard-tunnels-toggle-btn";
pub const SNIPPETS_TOGGLE_BUTTON_KEY: &str = "vard-snippets-toggle-btn";
pub const SIDEBAR_TOGGLE_BUTTON_KEY: &str = "vard-sidebar-toggle-btn";
pub const CMDK_TRIGGER_BUTTON_KEY: &str = "vard-cmdk-trigger-btn";
pub const VAULT_TRIGGER_BUTTON_KEY: &str = "vard-vault-trigger-btn";
pub const SETTINGS_TRIGGER_BUTTON_KEY: &str = "vard-settings-trigger-btn";
pub const TOPBAR_UPDATE_BADGE_KEY: &str = "vard-topbar-update-badge";
pub const BOTTOM_FOOTER_KEY: &str = "vard-bottom-footer";
pub const TRANSPORT_FOOTER_BTN_KEY: &str = "vard-transport-footer-btn";
pub const RIGHT_DRAWER_KEY: &str = "vard-right-drawer";
pub const RIGHT_DRAWER_CLOSE_BTN_KEY: &str = "vard-right-drawer-close-btn";

static TAB_CLOSE_ICON: Icon = Icon {
    name: "vard-tab-close",
    view: 16.0,
    body: r#"<path d="M4.5 4.5L11.5 11.5M11.5 4.5L4.5 11.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

/// Returns the stable `TabStrip` item ID string for a given [`TabId`].
pub fn tab_item_id(tab_id: TabId) -> String {
    format!("tab-{}", tab_id.0)
}

fn parse_tab_item_id(id: &str) -> Option<TabId> {
    id.strip_prefix("tab-")?.parse::<u64>().ok().map(TabId)
}

/// Returns the stable Rune element key for a nested [`SplitPane`] node.
pub fn split_node_key(split_id: app_kernel::SplitId) -> String {
    format!("split-node-{}", split_id.0)
}

/// Returns `true` when the non-intrusive workspace top-bar update pill should be shown
/// (non-skipped available update or staged update ready to restart).
pub fn should_show_topbar_update_badge(
    status: &app_kernel::UpdateStatusProjection,
    settings: &app_kernel::UpdateSettings,
) -> bool {
    match status.phase {
        app_kernel::UpdatePhase::ReadyToRestart => status
            .staged_version
            .as_deref()
            .or(status.available_version.as_deref())
            .is_some(),
        app_kernel::UpdatePhase::Available | app_kernel::UpdatePhase::InstallerRequired => {
            let Some(ver) = status.available_version.as_deref().map(str::trim) else {
                return false;
            };
            if ver.is_empty() {
                return false;
            }
            !settings.skipped_version.as_deref().is_some_and(|skipped| {
                fn norm(s: &str) -> &str {
                    let t = s.trim();
                    t.strip_prefix('v')
                        .or_else(|| t.strip_prefix('V'))
                        .unwrap_or(t)
                }
                norm(skipped) == norm(ver)
            })
        }
        _ => false,
    }
}

/// Resolves the executable to relaunch after applying a staged update: prefers
/// `VARD_LAUNCHER_EXE` (the thin launcher binary) and falls back to `std::env::current_exe()`.
pub fn resolve_relaunch_executable(launcher_exe: Option<&std::path::Path>) -> Option<PathBuf> {
    if let Some(path) = launcher_exe
        && !path.as_os_str().is_empty()
    {
        return Some(path.to_path_buf());
    }
    if let Some(env_exe) = std::env::var_os(updater_runtime::VARD_LAUNCHER_EXE_ENV)
        && !env_exe.is_empty()
    {
        return Some(PathBuf::from(env_exe));
    }
    std::env::current_exe().ok()
}

/// Root Rune application state pairing `AppState` with the live `DesktopHost`.
pub struct DesktopApp {
    pub app_state: AppState,
    pub host: DesktopHost,
    last_now: f64,
    last_dark: bool,
    last_window_size: [f32; 2],
    last_pointer_pos: [f32; 2],
    native_multi_window_enabled: bool,
    native_restart_enabled: bool,
    update_restart_dispatched: bool,
    boot_health_confirm_pending: bool,
    auto_update_check_enabled: bool,
    last_auto_update_check_secs: Option<f64>,
    first_live_frame_rendered: std::sync::atomic::AtomicBool,
    pub(crate) secondary_windows:
        std::collections::BTreeMap<app_kernel::DetachedWindowId, rune::WindowHandle>,
}

impl DesktopApp {
    pub fn new() -> Self {
        let plugin_launch = PluginLaunchConfig::from_env_and_args();
        let app = if let Some(launch) = SshLaunchConfig::from_env_and_args() {
            Self::new_ssh(launch)
        } else {
            Self::new_loopback()
        };
        app.with_plugin_launch(&plugin_launch)
    }

    /// Reconfigures this desktop app's Psychoscript `PluginRuntime` from CLI/env launch options
    /// (`--plugin-hot`, `--plugins-dir`).
    pub fn with_plugin_launch(mut self, launch: &PluginLaunchConfig) -> Self {
        if let Ok(rt) = plugin_runtime::PluginRuntime::new(launch.to_runtime_config()) {
            self.app_state = self.app_state.with_plugin_runtime(rt);
        }
        self
    }

    /// Enables or disables opening real native OS secondary windows on `AppEvent::TabTornOff`.
    pub fn with_native_multi_window(mut self, enabled: bool) -> Self {
        self.native_multi_window_enabled = enabled;
        self
    }

    /// Enables or disables spawning the relaunch process + requesting clean app exit once
    /// off-UI-thread persistence flush completes for a staged update restart (live runs only).
    pub fn with_native_restart(mut self, enabled: bool) -> Self {
        self.native_restart_enabled = enabled;
        self
    }

    /// Returns `true` once pending persistence flush completed and update restart handoff fired.
    pub fn update_restart_dispatched(&self) -> bool {
        self.update_restart_dispatched
    }

    /// Enables or disables one-shot off-UI-thread post-boot A/B update health confirmation after
    /// the first live frame renders (enabled only on live non-headless native runs).
    pub fn with_boot_health_confirmation(mut self, enabled: bool) -> Self {
        self.boot_health_confirm_pending = enabled;
        self
    }

    /// Enables or disables automatic background update checks driven by
    /// `UpdateSettings::{auto_check_enabled, check_interval_hours}` (enabled only on live
    /// non-headless native runs; default `false` for headless/tests so tests make zero network
    /// calls).
    pub fn with_auto_update_check(mut self, enabled: bool) -> Self {
        self.auto_update_check_enabled = enabled;
        self
    }

    fn maybe_schedule_auto_update_check(&mut self, now_secs: f64) -> bool {
        if !self.auto_update_check_enabled {
            return false;
        }
        if !self.app_state.vault_status.lock_state.is_unlocked() {
            return false;
        }
        if !self.app_state.update_settings.auto_check_enabled {
            return false;
        }
        if self.host.updater_is_in_flight()
            || self.app_state.update_status.staged_version.is_some()
            || matches!(
                self.app_state.update_status.phase,
                app_kernel::UpdatePhase::Checking
                    | app_kernel::UpdatePhase::Downloading
                    | app_kernel::UpdatePhase::Verifying
                    | app_kernel::UpdatePhase::ReadyToRestart
            )
        {
            return false;
        }
        let interval_secs =
            f64::from(self.app_state.update_settings.check_interval_hours.max(1)) * 3600.0;
        let due = match self.last_auto_update_check_secs {
            None => true,
            Some(last) => (now_secs - last) >= interval_secs,
        };
        if !due {
            return false;
        }
        self.last_auto_update_check_secs = Some(now_secs);
        self.dispatch_input_no_tx(TickInput::Command(AppCommand::CheckForUpdates))
    }

    /// Number of currently tracked native secondary OS windows.
    pub fn open_secondary_window_count(&self) -> usize {
        self.secondary_windows.len()
    }

    /// Creates the local loopback demo Pane (default when no `--ssh` host is provided).
    pub fn new_loopback() -> Self {
        let host = DesktopHost::new(INITIAL_PANE_ID, "local-dev", Environment::Dev);
        let mut app_state = AppState::from_layout(&host.workspace_layout());
        app_state.transport_state = TransportSessionState::Connected;
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
            last_window_size: [WINDOW_SIZE.0, WINDOW_SIZE.1],
            last_pointer_pos: [240.0, 160.0],
            native_multi_window_enabled: false,
            native_restart_enabled: false,
            update_restart_dispatched: false,
            boot_health_confirm_pending: false,
            auto_update_check_enabled: false,
            last_auto_update_check_secs: None,
            first_live_frame_rendered: std::sync::atomic::AtomicBool::new(false),
            secondary_windows: std::collections::BTreeMap::new(),
        }
    }

    /// Creates a real `russh` SSH2 PTY Pane backed by `DesktopHost::connect_ssh` with an ephemeral
    /// in-memory Vault (safe for tests without touching OS Keyring or `~/.ssh/config`).
    pub fn new_ssh(launch: SshLaunchConfig) -> Self {
        let endpoint = format!(
            "{}@{}:{}",
            launch.connect.user, launch.connect.host, launch.connect.port
        );
        let jump_label = if !launch.connect.jump_chain.is_empty() {
            Some(
                launch
                    .connect
                    .jump_chain
                    .iter()
                    .map(|hop| format!("{}:{}", hop.host, hop.port))
                    .collect::<Vec<_>>()
                    .join(" → "),
            )
        } else {
            None
        };
        let auth_hint = match &launch.connect.auth {
            ssh_core::SshAuthMethod::Password(_) => "密码认证",
            ssh_core::SshAuthMethod::PasswordPrompt => "询问密码",
            ssh_core::SshAuthMethod::PrivateKeyPem { .. }
            | ssh_core::SshAuthMethod::PrivateKeyFile { .. } => "私钥认证",
            ssh_core::SshAuthMethod::Agent(_) => "SSH Agent",
            ssh_core::SshAuthMethod::KeyboardInteractive => "交互认证",
            ssh_core::SshAuthMethod::Totp(_) => "动态验证码认证",
            _ => "SSH 认证",
        }
        .to_owned();
        let host = DesktopHost::connect_ssh(INITIAL_PANE_ID, launch);
        let mut app_state = AppState::from_layout(&host.workspace_layout());
        app_state.transport_state = TransportSessionState::Connecting;
        let summary = host.summary();
        let env = summary.environment;
        app_state
            .host_transport_states
            .insert(summary.host_id, TransportSessionState::Connecting);
        app_state.begin_host_connection_progress(
            summary.host_id,
            endpoint,
            jump_label,
            auth_hint,
            0.0,
        );
        app_state.active_tokens = app_kit::EnvironmentTokens::for_environment(env, true);
        tick::sync_initial_pane_locks(&mut app_state, &host);
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
            last_window_size: [WINDOW_SIZE.0, WINDOW_SIZE.1],
            last_pointer_pos: [240.0, 160.0],
            native_multi_window_enabled: false,
            native_restart_enabled: false,
            update_restart_dispatched: false,
            boot_health_confirm_pending: false,
            auto_update_check_enabled: false,
            last_auto_update_check_secs: None,
            first_live_frame_rendered: std::sync::atomic::AtomicBool::new(false),
            secondary_windows: std::collections::BTreeMap::new(),
        }
    }

    /// Creates an empty native workspace wired to the user's **Vault** without spawning any fake
    /// `local-dev` loopback session (default native startup so users connect directly to real
    /// servers).
    pub fn new_workspace_with_vault(config: VaultBootstrapConfig) -> Self {
        let host = DesktopHost::new_empty_with_vault(config);
        let mut app_state = AppState::from_layout(&host.workspace_layout());
        app_state.transport_state = TransportSessionState::Disconnected;
        app_state.vault_status = host.vault_status();
        app_state.shell_ui.launch_mode = true;
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
            last_window_size: [WINDOW_SIZE.0, WINDOW_SIZE.1],
            last_pointer_pos: [240.0, 160.0],
            native_multi_window_enabled: false,
            native_restart_enabled: false,
            update_restart_dispatched: false,
            boot_health_confirm_pending: false,
            auto_update_check_enabled: false,
            last_auto_update_check_secs: None,
            first_live_frame_rendered: std::sync::atomic::AtomicBool::new(false),
            secondary_windows: std::collections::BTreeMap::new(),
        }
    }

    /// Creates a `DesktopApp` wired to an explicit **Vault** bootstrap configuration (used both
    /// by native launch with OS Keyring / `~/.ssh/config` and by deterministic Vault tests).
    pub fn new_with_vault(config: VaultBootstrapConfig) -> Self {
        let host =
            DesktopHost::new_with_vault(INITIAL_PANE_ID, "local-dev", Environment::Dev, config);
        let mut app_state = AppState::from_layout(&host.workspace_layout());
        app_state.transport_state = TransportSessionState::Connected;
        app_state.vault_status = host.vault_status();
        tick::sync_initial_pane_locks(&mut app_state, &host);
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
            last_window_size: [WINDOW_SIZE.0, WINDOW_SIZE.1],
            last_pointer_pos: [240.0, 160.0],
            native_multi_window_enabled: false,
            native_restart_enabled: false,
            update_restart_dispatched: false,
            boot_health_confirm_pending: false,
            auto_update_check_enabled: false,
            last_auto_update_check_secs: None,
            first_live_frame_rendered: std::sync::atomic::AtomicBool::new(false),
            secondary_windows: std::collections::BTreeMap::new(),
        }
    }

    /// Creates a `DesktopApp` restoring persisted **Tabs** and nested splits from `layout_path`.
    pub fn new_restoring_layout(
        layout_path: PathBuf,
        vault_config: Option<VaultBootstrapConfig>,
    ) -> Self {
        let host = DesktopHost::new_restoring_layout(
            layout_path,
            "local-dev",
            Environment::Dev,
            vault_config,
        );
        let mut app_state = AppState::from_layout(&host.workspace_layout());
        app_state.transport_state = TransportSessionState::Connected;
        app_state.vault_status = host.vault_status();
        tick::sync_initial_pane_locks(&mut app_state, &host);
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
            last_window_size: [WINDOW_SIZE.0, WINDOW_SIZE.1],
            last_pointer_pos: [240.0, 160.0],
            native_multi_window_enabled: false,
            native_restart_enabled: false,
            update_restart_dispatched: false,
            boot_health_confirm_pending: false,
            auto_update_check_enabled: false,
            last_auto_update_check_secs: None,
            first_live_frame_rendered: std::sync::atomic::AtomicBool::new(false),
            secondary_windows: std::collections::BTreeMap::new(),
        }
    }

    /// Creates a real `russh` SSH2 PTY Pane paired with an explicit **Vault** bootstrap config.
    pub fn new_ssh_with_vault(launch: SshLaunchConfig, config: VaultBootstrapConfig) -> Self {
        let host = DesktopHost::connect_ssh_with_vault(INITIAL_PANE_ID, launch, config);
        let mut app_state = AppState::from_layout(&host.workspace_layout());
        app_state.transport_state = TransportSessionState::Connecting;
        let env = host.summary().environment;
        app_state.active_tokens = app_kit::EnvironmentTokens::for_environment(env, true);
        tick::sync_initial_pane_locks(&mut app_state, &host);
        app_state.vault_status = host.vault_status();
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
            last_window_size: [WINDOW_SIZE.0, WINDOW_SIZE.1],
            last_pointer_pos: [240.0, 160.0],
            native_multi_window_enabled: false,
            native_restart_enabled: false,
            update_restart_dispatched: false,
            boot_health_confirm_pending: false,
            auto_update_check_enabled: false,
            last_auto_update_check_secs: None,
            first_live_frame_rendered: std::sync::atomic::AtomicBool::new(false),
            secondary_windows: std::collections::BTreeMap::new(),
        }
    }

    fn step_tick(&mut self, now_secs: f64, dark: bool) -> bool {
        self.last_now = now_secs;
        self.last_dark = dark;
        let effective_dark = self.app_state.shell_ui.theme_mode.resolve(dark);
        run_tick(
            &mut self.app_state,
            &mut self.host,
            &FrameCtx {
                now_secs,
                dark: effective_dark,
            },
        )
    }

    fn dispatch_input(&mut self, input: TickInput, tx: &mut Tx) -> bool {
        self.dispatch_inputs(std::iter::once(input), tx)
    }

    pub(crate) fn dispatch_inputs(
        &mut self,
        inputs: impl IntoIterator<Item = TickInput>,
        tx: &mut Tx,
    ) -> bool {
        let prev_env = self.app_state.active_tokens.environment;
        let prev_dark = self.app_state.active_tokens.dark;
        for input in inputs {
            self.app_state.push_input(input);
        }
        let changed = self.step_tick(self.last_now, self.last_dark);
        let needs_followup_tick = self.app_state.needs_derive();
        if needs_followup_tick
            || self.app_state.active_tokens.environment != prev_env
            || self.app_state.active_tokens.dark != prev_dark
        {
            tx.instant();
        }
        if needs_followup_tick {
            self.host.wake_ui();
        }
        self.flush_platform_effects(tx);
        changed
    }

    fn dispatch_input_no_tx(&mut self, input: TickInput) -> bool {
        self.app_state.push_input(input);
        self.step_tick(self.last_now, self.last_dark)
    }

    fn flush_platform_effects(&mut self, tx: &mut Tx) {
        let mut panes_to_show: Vec<PaneId> = Vec::new();
        for event in self.host.drain_events() {
            match event {
                AppEvent::ClipboardCopyReady { text, .. } => {
                    tx.copy(text);
                }
                AppEvent::ClipboardPasteRequested { pane_id } => {
                    if !self.app_state.vault_status.lock_state.is_unlocked()
                        || self.app_state.has_blocking_modal()
                        || self.app_state.shell_ui.context_menu.is_some()
                    {
                        continue;
                    }
                    tx.read_clipboard(move |app: &mut DesktopApp, content, tx| {
                        let text = content.text().to_owned();
                        if text.is_empty()
                            || !app.app_state.vault_status.lock_state.is_unlocked()
                            || app.app_state.has_blocking_modal()
                            || app.app_state.shell_ui.context_menu.is_some()
                            || app.app_state.focused_pane_id() != Some(pane_id)
                        {
                            return;
                        }
                        tx.focus(feature_terminal_surface::pane_viewport_key(pane_id), false);
                        app.dispatch_input(TickInput::TerminalPanePaste { pane_id, text }, tx);
                    });
                }
                AppEvent::OpenExternalUrlRequested { url } => {
                    let _ = tx.open_url(&url);
                }
                AppEvent::TabTornOff { .. } => {
                    // Handled below by the unified detached-window reconciliation loop so both
                    // interactive TearOffTab events and restored detached layouts stay in sync.
                }
                AppEvent::TabReattached { window_id, .. } => {
                    if self
                        .app_state
                        .workspace_layout
                        .detached_window(window_id)
                        .is_none()
                        && let Some(handle) = self.secondary_windows.remove(&window_id)
                    {
                        handle.close();
                    }
                }
                AppEvent::PtyBackpressure { pane_id } => {
                    // Backpressure counters are accounted synchronously inside `tick.rs`
                    // (`enqueue_pending_pty_outbound` for outbound PTY and
                    // `drain_tmux_backpressure_drops` for inbound `tmux -CC`), so do not
                    // double-increment here. Surface the notice if not already displayed.
                    if self.app_state.terminal_notice.is_none() {
                        self.app_state.terminal_notice = Some(tick::TerminalErgonomicsNotice {
                            pane_id,
                            tone: tick::TerminalNoticeTone::Warning,
                            badge: "输出背压".to_owned(),
                            message: "该窗格输出速率超过渲染上限，已省略部分积压输出以保持界面流畅"
                                .to_owned(),
                            created_at_secs: self.last_now,
                        });
                    }
                }
                AppEvent::PaneSnapshotUpdated { .. }
                | AppEvent::PaneTitleChanged { .. }
                | AppEvent::PaneCwdChanged { .. }
                | AppEvent::PaneBell { .. }
                | AppEvent::PaneCommandFinished { .. }
                | AppEvent::PtyDisconnected { .. }
                | AppEvent::QuickConnectRequested
                | AppEvent::HostPaneOpened { .. }
                | AppEvent::HostPaneOpenFailed { .. }
                | AppEvent::HostSaved { .. }
                | AppEvent::HostDeleted { .. }
                | AppEvent::TabCreated { .. }
                | AppEvent::TabSwitched { .. }
                | AppEvent::TabClosed { .. }
                | AppEvent::TabReordered { .. }
                | AppEvent::PaneSplit { .. }
                | AppEvent::PaneClosed { .. }
                | AppEvent::LayoutPersisted
                | AppEvent::VaultUnlocked { .. }
                | AppEvent::VaultLocked { .. }
                | AppEvent::VaultUnlockFailed { .. }
                | AppEvent::VaultKeyringUnavailable { .. }
                | AppEvent::VaultPersisted
                | AppEvent::VardSshConfigPersisted { .. }
                | AppEvent::VaultBackupExported { .. }
                | AppEvent::VaultBackupImported { .. }
                | AppEvent::VaultBackupFailed { .. }
                | AppEvent::SshConfigReloaded { .. }
                | AppEvent::PersistFailed { .. }
                | AppEvent::SftpTargetChanged { .. }
                | AppEvent::SftpDirectoryLoaded { .. }
                | AppEvent::SftpTransferProgressed { .. }
                | AppEvent::SftpError { .. }
                | AppEvent::SftpEditOpened { .. }
                | AppEvent::SftpEditDiffReady { .. }
                | AppEvent::SftpEditUploaded { .. }
                | AppEvent::SftpEditConflict { .. }
                | AppEvent::SftpEditClosed { .. }
                | AppEvent::MetricsEnabledChanged { .. }
                | AppEvent::MetricsSampleIngested { .. }
                | AppEvent::MetricsTargetChanged { .. }
                | AppEvent::TunnelSaved { .. }
                | AppEvent::TunnelDeleted { .. }
                | AppEvent::TunnelStatusChanged { .. }
                | AppEvent::TunnelTrafficUpdated { .. }
                | AppEvent::TunnelValidationFailed { .. }
                | AppEvent::FleetResultReady { .. }
                | AppEvent::CommandBatchDispatched { .. }
                | AppEvent::DangerGuardBlocked { .. }
                | AppEvent::DangerGuardConfirmed { .. }
                | AppEvent::DangerGuardCancelled { .. }
                | AppEvent::AutoExpectTriggered { .. }
                | AppEvent::AutoExpectRateLimited { .. }
                | AppEvent::SnippetSaved { .. }
                | AppEvent::SnippetDeleted { .. }
                | AppEvent::HostReconnectRequested { .. }
                | AppEvent::HostReconnected { .. }
                | AppEvent::PluginSettingsUpdated
                | AppEvent::PluginValidationFailed { .. }
                | AppEvent::PluginReloadRequested
                | AppEvent::PluginReloaded { .. }
                | AppEvent::PluginReloadFailed { .. }
                | AppEvent::PluginTrustApproved { .. }
                | AppEvent::PluginTrustRevoked { .. }
                | AppEvent::PluginInstalled { .. }
                | AppEvent::PluginUninstalled { .. }
                | AppEvent::PluginOperationFailed { .. }
                | AppEvent::HostProvidersRefreshed { .. }
                | AppEvent::HostProviderRefreshFailed { .. }
                | AppEvent::ProviderHostPromoted { .. }
                | AppEvent::TerminalAppearanceUpdated(_)
                | AppEvent::SshKeyManagerRefreshed { .. }
                | AppEvent::SshKeyGenerated { .. }
                | AppEvent::SshKeyDeployed { .. }
                | AppEvent::KnownHostDeleted { .. }
                | AppEvent::SshKeyManagerFailed { .. }
                | AppEvent::LocalShellTabOpened { .. }
                | AppEvent::BroadcastStateChanged { .. }
                | AppEvent::PaneRecordingStarted { .. }
                | AppEvent::PaneRecordingStopped { .. }
                | AppEvent::SessionRecordingFailed { .. }
                | AppEvent::KeybindsUpdated
                | AppEvent::KeybindValidationFailed { .. }
                | AppEvent::UpdateEvent(_)
                | AppEvent::UpdateSettingsUpdated(_)
                | AppEvent::UpdateRestartRequested { .. } => {}
                AppEvent::ReadOsc52Once { request_id } => {
                    if self.app_state.awaiting_osc52_result(request_id) {
                        tx.read_clipboard(move |app: &mut DesktopApp, content, tx| {
                            let value = content.text();
                            let text = (value.len() <= vt_core::MAX_OSC52_CLIPBOARD_BYTES)
                                .then(|| app_kernel::RedactedString::new(value));
                            app.dispatch_input(TickInput::Osc52Result { request_id, text }, tx);
                        });
                    }
                }
                AppEvent::Osc52ClipboardReadRequested { .. }
                | AppEvent::Osc52ClipboardWriteCopied { .. }
                | AppEvent::Osc52ClipboardWriteIgnored { .. }
                | AppEvent::Osc52ClipboardReadBlocked { .. }
                | AppEvent::LastCommandOutputCopied { .. }
                | AppEvent::LastCommandOutputUnavailable { .. }
                | AppEvent::DesktopNotificationDispatched { .. }
                | AppEvent::Osc52ClipboardPolicyUpdated(_)
                | AppEvent::DesktopNotifyOnCommandFinishUpdated { .. } => {}
            }
        }

        // Reconcile any detached windows present in the layout (both live TearOffTab and
        // persisted layouts restored on startup) with native OS secondary window handles.
        if self.native_multi_window_enabled {
            let missing_windows: Vec<app_kernel::DetachedWindowId> = self
                .app_state
                .workspace_layout
                .detached_windows
                .iter()
                .map(|w| w.id)
                .filter(|wid| !self.secondary_windows.contains_key(wid))
                .collect();
            for window_id in missing_windows {
                if let Some(spec) = secondary_window::build_detached_window_spec(self, window_id) {
                    let handle = tx.open_shared_window(spec);
                    self.secondary_windows.insert(window_id, handle);
                    if let Some(win) = self
                        .app_state
                        .workspace_layout
                        .detached_window(window_id)
                        .and_then(|w| w.active_tab())
                    {
                        panes_to_show.extend(win.pane_ids());
                    }
                }
            }
        }

        // Keep detached secondary windows' panes visible so live 60 FPS terminal rendering runs.
        for pane_id in panes_to_show {
            if let Some(surface) = self.app_state.terminal_mut(pane_id) {
                let _ = surface.react_set_visible(true, &mut self.host);
            } else {
                self.dispatch_input_no_tx(TickInput::Command(AppCommand::SetPaneVisibility {
                    pane_id,
                    visible: true,
                }));
            }
        }

        // Close any tracked secondary OS window whose detached layout is now empty (e.g. after
        // closing its last Pane directly inside the secondary window).
        let stale_windows: Vec<app_kernel::DetachedWindowId> = self
            .secondary_windows
            .keys()
            .copied()
            .filter(|wid| {
                self.app_state
                    .workspace_layout
                    .detached_window(*wid)
                    .is_none()
            })
            .collect();
        for wid in stale_windows {
            if let Some(handle) = self.secondary_windows.remove(&wid) {
                handle.close();
            }
        }

        // Complete staged update restart ONLY after off-UI-thread PersistWorker finishes flushing
        // all pending Vault / layout / managed SSH config writes.
        if self.app_state.pending_update_restart.is_some() && !self.update_restart_dispatched {
            if let Some(err) = self.host.take_persist_flush_error() {
                self.app_state.pending_update_restart = None;
                self.app_state.update_status.phase = app_kernel::UpdatePhase::Error;
                self.app_state.update_status.last_error = Some(err);
            } else if self.host.take_persist_flush_completed() {
                if self.native_restart_enabled {
                    match resolve_relaunch_executable(self.host.updater_launcher_exe()) {
                        Some(exe) => match std::process::Command::new(&exe).spawn() {
                            Ok(_) => {
                                self.update_restart_dispatched = true;
                                tx.quit();
                            }
                            Err(err) => {
                                self.app_state.pending_update_restart = None;
                                self.app_state.update_status.phase = app_kernel::UpdatePhase::Error;
                                self.app_state.update_status.last_error =
                                    Some(format!("重启应用失败，请手动重新打开 Vard：{err}"));
                            }
                        },
                        None => {
                            self.app_state.pending_update_restart = None;
                            self.app_state.update_status.phase = app_kernel::UpdatePhase::Error;
                            self.app_state.update_status.last_error =
                                Some("未找到可重启的程序路径，请手动重新打开 Vard。".to_owned());
                        }
                    }
                } else {
                    self.update_restart_dispatched = true;
                }
            }
        }
    }

    /// Drives one 4-phase tick directly (used by Rune headless integration tests).
    pub fn step_tick_for_test(&mut self, now_secs: f64) -> bool {
        self.step_tick(now_secs, self.last_dark)
    }

    /// Drives one 4-phase tick with an explicit dark/light appearance mode (used by headless UI
    /// theme regression tests).
    pub fn step_tick_with_dark_for_test(&mut self, now_secs: f64, dark: bool) -> bool {
        self.step_tick(now_secs, dark)
    }

    /// Opens the **审计日志与回放** viewer on the requested tab and queues async log/recording reads.
    pub fn open_audit_viewer(&mut self, tab: audit_view::AuditViewTab) {
        audit_view::open_viewer(self, tab);
    }

    /// Headless-testable seam to open a `.cast` file directly into the isolated replay worker.
    pub fn open_cast_replay_file(&mut self, path: PathBuf) {
        let wake = self.host.audit.waker();
        self.app_state.audit_view.open_replay_file(path, wake);
    }

    /// Headless-testable seam to export the currently filtered audit log to `path`.
    pub fn export_audit_log_to(&mut self, path: PathBuf, format: audit::Format) {
        let audit = self.host.audit.clone();
        self.app_state
            .audit_view
            .request_export(&audit, path, format);
    }

    fn close_right_drawer(&mut self, tx: &mut Tx) {
        self.dispatch_input(TickInput::Command(AppCommand::CloseRightDrawer), tx);
    }

    fn execute_context_menu_action(&mut self, action: ContextMenuAction, tx: &mut Tx) {
        self.app_state.shell_ui.context_menu = None;
        self.app_state.shell_ui.context_menu_tab = None;
        match action {
            ContextMenuAction::DuplicateTabMux(tab_id) => {
                let target_host_id = self
                    .app_state
                    .workspace_layout
                    .tab(tab_id)
                    .and_then(|t| self.host.summary_for_pane(t.focused_pane_id))
                    .map(|s| s.host_id);
                if !self.host.allows_loopback_tabs()
                    && let Some(host_id) = target_host_id
                {
                    self.app_state.shell_ui.launch_mode = false;
                    self.app_state.shell_ui.zoomed_pane = None;
                    self.dispatch_input(
                        TickInput::Command(AppCommand::OpenHostPane {
                            host_id,
                            target: OpenHostTarget::NewTab,
                        }),
                        tx,
                    );
                } else {
                    self.dispatch_input(
                        TickInput::Command(AppCommand::CreateTab { title: None }),
                        tx,
                    );
                }
            }
            ContextMenuAction::ReconnectTabHost(tab_id) => {
                if let Some(host_id) = self
                    .app_state
                    .workspace_layout
                    .tab(tab_id)
                    .and_then(|t| self.host.summary_for_pane(t.focused_pane_id))
                    .map(|s| s.host_id)
                {
                    self.dispatch_input(
                        TickInput::Command(AppCommand::ReconnectHost { host_id }),
                        tx,
                    );
                }
            }
            ContextMenuAction::TearOffTab(tab_id) => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::TearOffTab {
                        tab_id,
                        drop_position_tenths: None,
                    }),
                    tx,
                );
            }
            ContextMenuAction::ReattachDetachedTab { window_id, tab_id } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::ReattachTab { window_id, tab_id }),
                    tx,
                );
            }
            ContextMenuAction::CloseOtherTabs(keep_id) => {
                let to_close: Vec<TabId> = self
                    .app_state
                    .workspace_layout
                    .tabs
                    .iter()
                    .filter(|t| t.id != keep_id)
                    .map(|t| t.id)
                    .collect();
                for tid in to_close {
                    self.dispatch_input(TickInput::Command(AppCommand::CloseTab(tid)), tx);
                }
            }
            ContextMenuAction::CloseTabsToRight(anchor_id) => {
                let tabs = &self.app_state.workspace_layout.tabs;
                if let Some(idx) = tabs.iter().position(|t| t.id == anchor_id) {
                    let to_close: Vec<TabId> = tabs.iter().skip(idx + 1).map(|t| t.id).collect();
                    for tid in to_close {
                        self.dispatch_input(TickInput::Command(AppCommand::CloseTab(tid)), tx);
                    }
                }
            }
            ContextMenuAction::CloseAllTabs => {
                let to_close: Vec<TabId> = self
                    .app_state
                    .workspace_layout
                    .tabs
                    .iter()
                    .map(|t| t.id)
                    .collect();
                for tid in to_close {
                    self.dispatch_input(TickInput::Command(AppCommand::CloseTab(tid)), tx);
                }
            }
            ContextMenuAction::CloseTab(tab_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::CloseTab(tab_id)), tx);
            }
            ContextMenuAction::ConnectHost { host_id, in_split } => {
                let target = if in_split {
                    OpenHostTarget::CurrentTabSplit
                } else {
                    OpenHostTarget::NewTab
                };
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::ActivateHost { host_id, target }),
                    tx,
                );
            }
            ContextMenuAction::EditHost(host_id) => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::OpenEditHostEditor(host_id)),
                    tx,
                );
            }
            ContextMenuAction::PromoteProviderHostToVault(host_id) => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::PromoteProviderHostToVault(
                        host_id,
                    )),
                    tx,
                );
            }
            ContextMenuAction::RefreshHostProviders => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::RefreshHostProviders),
                    tx,
                );
            }
            ContextMenuAction::ToggleProviderSection {
                provider_id,
                provider_name,
            } => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::ToggleSection(
                        feature_host_explorer::TreeSectionKind::PluginProvider {
                            provider_id,
                            provider_name,
                        },
                    )),
                    tx,
                );
            }
            ContextMenuAction::RequestDeleteHost {
                host_id,
                label,
                endpoint,
                env,
            } => {
                self.app_state.shell_ui.delete_confirm = Some(DeleteConfirmState {
                    badge: "删除主机".to_owned(),
                    env: Some(env),
                    host_name: Some(label.clone()),
                    title: format!("确认删除主机 \"{label}\"？"),
                    desc: "从 Vault 移除该主机，不影响 ~/.ssh/config。".to_owned(),
                    target_text: format!("{label} ({endpoint})"),
                    target: PendingDeleteTarget::Host(host_id),
                });
            }
            ContextMenuAction::AddHostInGroup(group_id) => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::OpenNewHostEditor {
                        group_id: Some(group_id),
                    }),
                    tx,
                );
            }
            ContextMenuAction::AddHostRoot => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::OpenNewHostEditor {
                        group_id: None,
                    }),
                    tx,
                );
            }
            ContextMenuAction::NewGroup => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::OpenNewGroupEditor {
                        parent_id: None,
                    }),
                    tx,
                );
            }
            ContextMenuAction::ToggleGroup(group_id) => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::ToggleGroup(group_id)),
                    tx,
                );
            }
            ContextMenuAction::RequestDeleteGroup { group_id, name } => {
                self.app_state.shell_ui.delete_confirm = Some(DeleteConfirmState {
                    badge: "删除分组".to_owned(),
                    env: None,
                    host_name: None,
                    title: format!("确认删除分组 \"{name}\"？"),
                    desc: "分组内主机将移至未分组，不会删除主机配置。".to_owned(),
                    target_text: format!("分组：{name}"),
                    target: PendingDeleteTarget::Group(group_id),
                });
            }
            ContextMenuAction::PaneCopy(pane_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                if let Some((start, end)) = self
                    .app_state
                    .terminal(pane_id)
                    .and_then(feature_terminal_surface::TerminalSurfaceState::selection_range)
                {
                    self.dispatch_input(
                        TickInput::Command(AppCommand::ExtractSelection {
                            pane_id,
                            start,
                            end,
                            purpose: SelectionExtractPurpose::Clipboard,
                        }),
                        tx,
                    );
                }
            }
            ContextMenuAction::PanePaste(pane_id) => {
                if let Some(surface) = self.app_state.terminal_mut(pane_id) {
                    surface.set_find_input_focused(false);
                }
                self.app_state.sftp.blur_inline_inputs();
                self.app_state.snippets.set_input_focused(false);
                self.app_state.ai_assistant.composer_focused = false;
                self.app_state.fleet_ui.focused_input = None;
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                self.dispatch_input(
                    TickInput::Command(AppCommand::RequestClipboardPaste { pane_id }),
                    tx,
                );
            }
            ContextMenuAction::PaneCopyLastCommandOutput(pane_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                self.dispatch_input(
                    TickInput::Command(AppCommand::CopyLastCommandOutput { pane_id }),
                    tx,
                );
            }
            ContextMenuAction::PaneJumpPrevPrompt(pane_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                self.dispatch_input(
                    TickInput::Command(AppCommand::JumpPanePrompt { pane_id, delta: -1 }),
                    tx,
                );
            }
            ContextMenuAction::PaneJumpNextPrompt(pane_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                self.dispatch_input(
                    TickInput::Command(AppCommand::JumpPanePrompt { pane_id, delta: 1 }),
                    tx,
                );
            }
            ContextMenuAction::PaneToggleLastCommandFold(pane_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                self.dispatch_input(
                    TickInput::Command(AppCommand::ToggleLastCommandFold { pane_id }),
                    tx,
                );
            }
            ContextMenuAction::PaneSearchSelection(pane_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                if let Some((start, end)) = self
                    .app_state
                    .terminal(pane_id)
                    .and_then(feature_terminal_surface::TerminalSurfaceState::selection_range)
                {
                    self.dispatch_input(
                        TickInput::Command(AppCommand::ExtractSelection {
                            pane_id,
                            start,
                            end,
                            purpose: SelectionExtractPurpose::SearchInFind,
                        }),
                        tx,
                    );
                    tx.focus_when_shown_in(
                        feature_terminal_surface::TERMINAL_FIND_INPUT_KEY,
                        "input",
                        false,
                    );
                }
            }
            ContextMenuAction::PaneSaveSelectionAsSnippet(pane_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                if let Some((start, end)) = self
                    .app_state
                    .terminal(pane_id)
                    .and_then(feature_terminal_surface::TerminalSurfaceState::selection_range)
                {
                    self.dispatch_input(
                        TickInput::Command(AppCommand::ExtractSelection {
                            pane_id,
                            start,
                            end,
                            purpose: SelectionExtractPurpose::SaveAsSnippet,
                        }),
                        tx,
                    );
                    tx.focus_when_shown_in(
                        feature_snippets::SNIPPETS_EDITOR_NAME_INPUT_KEY,
                        "input",
                        false,
                    );
                }
            }
            ContextMenuAction::PaneClearBuffer(pane_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                self.dispatch_input(
                    TickInput::Command(AppCommand::ClearPaneBuffer { pane_id }),
                    tx,
                );
            }
            ContextMenuAction::PaneFind(pane_id) => {
                self.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
                self.dispatch_input(
                    TickInput::PaneFind {
                        pane_id,
                        action: crate::tick::TerminalFindAction::Open,
                    },
                    tx,
                );
                tx.focus_when_shown_in(
                    feature_terminal_surface::TERMINAL_FIND_INPUT_KEY,
                    "input",
                    false,
                );
            }
            ContextMenuAction::PaneToggleZoom(pane_id) => {
                if self.app_state.shell_ui.zoomed_pane == Some(pane_id) {
                    self.app_state.shell_ui.zoomed_pane = None;
                } else {
                    self.app_state.shell_ui.zoomed_pane = Some(pane_id);
                }
            }
            ContextMenuAction::PaneSplitAxis { pane_id, axis } => {
                self.app_state.shell_ui.zoomed_pane = None;
                self.dispatch_input(
                    TickInput::Command(AppCommand::SplitPane { pane_id, axis }),
                    tx,
                );
            }
            ContextMenuAction::PaneOpenTransportInspector => {
                self.app_state.shell_ui.close_all_popovers();
                self.app_state.shell_ui.transport_popover_open = true;
            }
            ContextMenuAction::PaneToggleBroadcast => {
                self.dispatch_input(TickInput::Command(AppCommand::ToggleTabBroadcast), tx);
            }
            ContextMenuAction::PaneToggleRecording(pane_id) => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::TogglePaneRecording { pane_id }),
                    tx,
                );
            }
            ContextMenuAction::PaneToggleReadOnlyLock(pane_id) => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::TogglePaneReadOnlyLock { pane_id }),
                    tx,
                );
            }
            ContextMenuAction::PaneTimedUnlockWrites {
                pane_id,
                duration_secs,
            } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::TimedUnlockPaneWrites {
                        pane_id,
                        duration_secs,
                    }),
                    tx,
                );
            }
            ContextMenuAction::PaneToggleHostAutoRecord {
                host_id,
                next_policy,
            } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::SetHostAutoRecordSession {
                        host_id,
                        policy: next_policy,
                    }),
                    tx,
                );
            }
            ContextMenuAction::PaneClose(pane_id) => {
                if self.app_state.shell_ui.zoomed_pane == Some(pane_id) {
                    self.app_state.shell_ui.zoomed_pane = None;
                }
                self.dispatch_input(TickInput::Command(AppCommand::ClosePane(pane_id)), tx);
            }
            ContextMenuAction::SftpOpenDir { host_id, path } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::SftpNavigate { host_id, path }),
                    tx,
                );
            }
            ContextMenuAction::SftpNewDir => {
                if self.app_state.sftp.open_create_dir_prompt() {
                    tx.focus_when_shown_in(
                        feature_sftp_browser::SFTP_NAME_PROMPT_INPUT_KEY,
                        "input",
                        false,
                    );
                }
            }
            ContextMenuAction::SftpToggleShowHidden => {
                let _ = self.app_state.sftp.toggle_show_hidden();
            }
            ContextMenuAction::SftpToggleFollowCwd => {
                let next = !self.app_state.sftp.follow_cwd();
                self.dispatch_input(TickInput::Command(AppCommand::SftpSetFollowCwd(next)), tx);
            }
            ContextMenuAction::SftpCopyPath(path) => {
                self.dispatch_input(TickInput::Command(AppCommand::SftpCopyPath { path }), tx);
            }
            ContextMenuAction::SftpCdInTerminal {
                host_id,
                remote_path,
            } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::SftpCdInTerminal {
                        host_id,
                        remote_path,
                    }),
                    tx,
                );
            }
            ContextMenuAction::SftpSafeEdit {
                host_id,
                remote_path,
            } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::SftpOpenRemoteEdit {
                        host_id,
                        remote_path,
                        tab_id: Some(self.app_state.active_tab_id()),
                        pane_id: self.app_state.focused_pane_id(),
                    }),
                    tx,
                );
            }
            ContextMenuAction::SftpDownload {
                host_id,
                remote_path,
                is_dir,
            } => {
                let local_target = self
                    .app_state
                    .sftp
                    .download_path_for_remote_path(&remote_path);
                let cmd = if is_dir {
                    AppCommand::SftpDownloadDir {
                        host_id,
                        remote_path,
                        local_dir: local_target,
                    }
                } else {
                    AppCommand::SftpDownloadFile {
                        host_id,
                        remote_path,
                        local_path: local_target,
                    }
                };
                self.dispatch_input(TickInput::Command(cmd), tx);
            }
            ContextMenuAction::SftpRename(path) => {
                if self.app_state.sftp.open_rename_prompt_for(&path) {
                    tx.focus_when_shown_in(
                        feature_sftp_browser::SFTP_NAME_PROMPT_INPUT_KEY,
                        "input",
                        false,
                    );
                }
            }
            ContextMenuAction::SftpRenameSelected => {
                if self.app_state.sftp.open_rename_selected_prompt() {
                    tx.focus_when_shown_in(
                        feature_sftp_browser::SFTP_NAME_PROMPT_INPUT_KEY,
                        "input",
                        false,
                    );
                }
            }
            ContextMenuAction::SftpOpenChmod(path) => {
                if self.app_state.sftp.open_chmod_modal_for(&path) {
                    tx.instant();
                }
            }
            ContextMenuAction::SftpJumpToSymlinkTarget { host_id, dest_path } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::SftpNavigate {
                        host_id,
                        path: dest_path,
                    }),
                    tx,
                );
            }
            ContextMenuAction::RequestDeleteSftp {
                host_id,
                path,
                is_dir,
                host_label,
                env,
            } => {
                self.app_state.shell_ui.delete_confirm = Some(
                    ui_overlays::sftp_delete_confirm_state(host_id, path, is_dir, host_label, env),
                );
            }
            ContextMenuAction::SftpQuickPreview {
                host_id: _,
                remote_path,
            } => {
                if let Some(cmd) = self.app_state.sftp.react_quick_preview(&remote_path) {
                    self.dispatch_input(TickInput::Command(cmd), tx);
                }
            }
            ContextMenuAction::SftpTailFollow {
                host_id,
                remote_path,
            } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::SftpTailFollow {
                        host_id,
                        remote_path,
                    }),
                    tx,
                );
            }
            ContextMenuAction::SftpArchiveDownload {
                host_id: _,
                remote_path,
            } => {
                if let Some(cmd) = self.app_state.sftp.react_download_dir_archive(&remote_path) {
                    self.dispatch_input(TickInput::Command(cmd), tx);
                }
            }
            ContextMenuAction::SftpSyncPreview {
                host_id: _,
                remote_path,
                host_label,
                is_prod,
            } => {
                if let Some(cmd) =
                    self.app_state
                        .sftp
                        .react_open_sync_preview(&remote_path, &host_label, is_prod)
                {
                    self.dispatch_input(TickInput::Command(cmd), tx);
                }
            }
        }
    }

    fn execute_pending_delete(&mut self, tx: &mut Tx) {
        let Some(confirm) = self.app_state.shell_ui.delete_confirm.take() else {
            return;
        };
        tx.instant();
        match confirm.target {
            PendingDeleteTarget::Host(host_id) => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::DeleteHost(host_id)),
                    tx,
                );
            }
            PendingDeleteTarget::Group(group_id) => {
                self.dispatch_input(
                    TickInput::HostExplorer(HostExplorerAction::DeleteGroup(group_id)),
                    tx,
                );
            }
            PendingDeleteTarget::SftpEntry {
                host_id,
                path,
                is_dir,
            } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::SftpDelete {
                        host_id,
                        path,
                        is_dir,
                        recursive: is_dir,
                    }),
                    tx,
                );
            }
            PendingDeleteTarget::Tunnel(tunnel_id) => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::TunnelDelete { tunnel_id }),
                    tx,
                );
            }
            PendingDeleteTarget::Snippet(snippet_id) => {
                self.dispatch_input(
                    TickInput::Snippets(SnippetsAction::DeleteSnippet(snippet_id)),
                    tx,
                );
            }
            PendingDeleteTarget::KnownHostEntry {
                line_number,
                expected_fingerprint,
            } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::DeleteKnownHostEntry {
                        line_number,
                        expected_fingerprint,
                    }),
                    tx,
                );
            }
            PendingDeleteTarget::ExternalPlugin { plugin_id } => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::UninstallExternalPlugin { plugin_id }),
                    tx,
                );
            }
            PendingDeleteTarget::WorkspacePreset(preset_id) => {
                self.dispatch_input(
                    TickInput::Command(AppCommand::DeleteWorkspacePreset { preset_id }),
                    tx,
                );
            }
        }
    }
}

impl Default for DesktopApp {
    fn default() -> Self {
        Self::new()
    }
}

fn setup(app: &mut DesktopApp, waker: Waker) {
    let waker_for_plugins = std::sync::Arc::clone(&waker);
    app.app_state
        .plugin_runtime
        .set_waker(move || waker_for_plugins());
    app.host.set_waker(waker);
}

pub fn poll(app: &mut DesktopApp, now: f64, tx: &mut Tx) -> bool {
    if app.boot_health_confirm_pending
        && app
            .first_live_frame_rendered
            .load(std::sync::atomic::Ordering::Acquire)
    {
        app.boot_health_confirm_pending = false;
        app.host.confirm_updater_boot_health_async();
    }
    let prev_env = app.app_state.active_tokens.environment;
    let prev_dark = app.app_state.active_tokens.dark;
    let was_find_capturing = app
        .app_state
        .focused_terminal()
        .is_some_and(feature_terminal_surface::TerminalSurfaceState::is_find_capturing);
    let was_snippet_editor_open = app.app_state.snippets.is_editor_open();
    let was_showing_conn_canvas = app
        .app_state
        .focused_pane_id()
        .and_then(|pid| {
            app.host
                .summary_for_pane(pid)
                .map(|summary| app.app_state.pane_shows_connection_canvas(pid, summary))
        })
        .unwrap_or(false);
    let mut changed = app.step_tick(now, app.last_dark);
    if let Some(remaining) = app.app_state.next_timed_unlock_wake_secs(now) {
        let step = remaining.clamp(0.05, 1.0);
        tx.wake_after(std::time::Duration::from_secs_f64(step));
    }
    if let Some(remaining) = app.app_state.next_pending_cwd_probe_wake_secs(now) {
        let step = remaining.clamp(0.01, 0.5);
        tx.wake_after(std::time::Duration::from_secs_f64(step));
    }
    if let Some(remaining) = app.app_state.next_terminal_notice_wake_secs(now) {
        let step = remaining.clamp(0.05, 5.0);
        tx.wake_after(std::time::Duration::from_secs_f64(step));
    }
    if let Some(step) = app.app_state.next_connecting_elapsed_wake_secs(now) {
        tx.wake_after(std::time::Duration::from_secs_f64(step));
    }
    let now_showing_conn_canvas = app
        .app_state
        .focused_pane_id()
        .and_then(|pid| {
            app.host
                .summary_for_pane(pid)
                .map(|summary| app.app_state.pane_shows_connection_canvas(pid, summary))
        })
        .unwrap_or(false);
    if was_showing_conn_canvas
        && !now_showing_conn_canvas
        && !app.app_state.has_blocking_modal()
        && let Some(pid) = app.app_state.focused_pane_id()
    {
        tx.focus(feature_terminal_surface::pane_viewport_key(pid), false);
    }
    if app.maybe_schedule_auto_update_check(now) {
        changed = true;
    }
    if app.app_state.needs_derive() {
        changed = true;
        app.host.wake_ui();
    }
    if app.app_state.active_tokens.environment != prev_env
        || app.app_state.active_tokens.dark != prev_dark
    {
        tx.instant();
    }
    let now_find_capturing = app
        .app_state
        .focused_terminal()
        .is_some_and(feature_terminal_surface::TerminalSurfaceState::is_find_capturing);
    if now_find_capturing && !was_find_capturing {
        tx.focus_when_shown_in(
            feature_terminal_surface::TERMINAL_FIND_INPUT_KEY,
            "input",
            false,
        );
    }
    if app.app_state.snippets.is_editor_open() && !was_snippet_editor_open {
        tx.focus_when_shown_in(
            feature_snippets::SNIPPETS_EDITOR_NAME_INPUT_KEY,
            "input",
            false,
        );
    }
    app.flush_platform_effects(tx);
    changed
}

pub fn on_key(app: &mut DesktopApp, event: &KeyEvent, tx: &mut Tx) -> bool {
    on_key_with_scope(app, event, tx, false)
}

pub(crate) fn on_key_with_scope(
    app: &mut DesktopApp,
    event: &KeyEvent,
    tx: &mut Tx,
    detached: bool,
) -> bool {
    let Some((key, mods)) = translate_rune_key(event) else {
        return false;
    };
    let was_find_capturing = app
        .app_state
        .focused_terminal()
        .is_some_and(feature_terminal_surface::TerminalSurfaceState::is_find_capturing);
    let is_find_shortcut = (mods.ctrl && mods.shift || mods.super_key)
        && matches!(&key, vt_core::TerminalKey::Text(s) if s.eq_ignore_ascii_case("f"));
    let input = if detached {
        TickInput::DetachedKey { key, mods }
    } else {
        TickInput::Key { key, mods }
    };
    app.dispatch_input(input, tx);
    let now_find_capturing = app
        .app_state
        .focused_terminal()
        .is_some_and(feature_terminal_surface::TerminalSurfaceState::is_find_capturing);
    if now_find_capturing && (!was_find_capturing || is_find_shortcut) {
        tx.focus_when_shown_in(
            feature_terminal_surface::TERMINAL_FIND_INPUT_KEY,
            "input",
            false,
        );
    } else if was_find_capturing
        && !now_find_capturing
        && let Some(pid) = app.app_state.focused_pane_id()
    {
        tx.focus(feature_terminal_surface::pane_viewport_key(pid), false);
    }
    app.app_state.last_key_handled()
}

/// Window-level key capture (`App::on_key_capture`) enforcing Red Line #5 (Lossless Terminal
/// Input): runs *before* Rune's focus traversal (`Tab` / `F6`) and control activation (`Space`
/// pressing a focused button/region) so `Space`, `Tab`, `Ctrl+Space`, and function keys always
/// reach the active terminal PTY or custom modal editor unless a native Rune `TextInput`/`TextArea`
/// currently owns text focus.
pub fn on_key_capture(app: &mut DesktopApp, event: &KeyEvent, tx: &mut Tx) -> bool {
    let agent_sign_modal = app.app_state.auth_dialog.is_agent_sign_request_open();
    let escape_on_confirm_modal =
        event.key == Key::Escape && app.app_state.has_escape_capturing_modal();
    if tx.text_focused() && !escape_on_confirm_modal && !agent_sign_modal {
        return false;
    }
    on_key(app, event, tx)
}

pub fn on_ime(app: &mut DesktopApp, event: &Ime, tx: &mut Tx) -> bool {
    let input = match event {
        Ime::Preedit(text, range, _clauses) => TickInput::ImePreedit {
            text: text.clone(),
            cursor_range: *range,
        },
        Ime::Commit(text) => TickInput::ImeCommit(text.clone()),
        Ime::Disabled => TickInput::ImeCancel,
        Ime::Enabled | Ime::Select(_) => return false,
    };
    tx.instant();
    app.dispatch_input(input, tx);
    true
}

#[inline(never)]
fn build_ai_toggle_button(tokens: &EnvironmentTokens, ai_open: bool) -> El {
    row()
        .key(crate::ai_assistant::AI_TOGGLE_BUTTON_KEY)
        .role("button")
        .label("切换 AI 助手")
        .no_window_drag()
        .h(26.0)
        .px(7.0)
        .gap(5.0)
        .radius(5.0)
        .items_center()
        .fill(if ai_open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(TickInput::Command(AppCommand::ToggleAiAssistantPanel), tx);
        })
        .child(icon(&icons::AI_ASSISTANT, 13.0).color(if ai_open {
            tokens.terminal_fg
        } else {
            tokens.fg_secondary
        }))
        .child(
            text("AI 助手")
                .font(TextStyle::new(11.5, if ai_open { 500.0 } else { 400.0 }))
                .color(if ai_open {
                    tokens.terminal_fg
                } else {
                    tokens.fg_secondary
                }),
        )
}

fn v_divider(tokens: &EnvironmentTokens, height: f32) -> El {
    el().w(1.0).h(height).fill(tokens.border_hairline)
}

fn tab_environment_for(app: &DesktopApp, tab: &TabLayout) -> Environment {
    for pid in tab.pane_ids() {
        if let Some(summary) = app.host.summary_for_pane(pid) {
            return summary.environment;
        }
    }
    Environment::Dev
}

fn build_workspace_tab_bar(
    app: &DesktopApp,
    cx: &mut Cx<DesktopApp>,
    tokens: &EnvironmentTokens,
    overlays: &mut Vec<El>,
) -> El {
    let layout = &app.app_state.workspace_layout;
    let can_close = layout.tabs.len() > 1 || !app.host.allows_loopback_tabs();
    let active_id = tab_item_id(layout.active_tab_id);

    let tab_count = layout.tabs.len();
    let allows_loopback = app.host.allows_loopback_tabs();
    let ctx_menu_tab = app.app_state.shell_ui.context_menu_tab;
    let tab_items: Vec<TabItem<'_, DesktopApp>> = layout
        .tabs
        .iter()
        .enumerate()
        .map(|(tab_idx, tab)| {
            let tab_id = tab.id;
            let pane_count = tab.pane_ids().len();
            let env = tab_environment_for(app, tab);
            let dot_color = EnvironmentTokens::badge_for(env, tokens.dark).dot;
            let dot = el().size(6.0, 6.0).radius(3.0).fill(dot_color);
            let label = if pane_count > 1 {
                format!("{} ({pane_count})", tab.title)
            } else {
                tab.title.clone()
            };
            let has_host = app.host.summary_for_pane(tab.focused_pane_id).is_some();
            let has_right_tabs = tab_idx + 1 < tab_count;
            let has_other_tabs = tab_count > 1;
            let can_close_all = !allows_loopback || tab_count > 1;
            let cmd_alert = app.app_state.tab_command_alert(tab_id);
            let tab_status = cmd_alert.map(|alert| {
                if alert.is_error() {
                    TabItemStatus::Failed
                } else {
                    TabItemStatus::Saved
                }
            });
            let mut item = TabItem::new(tab_item_id(tab_id), label)
                .avatar(dot)
                .status(tab_status)
                .closable(can_close)
                .marked(ctx_menu_tab == Some(tab_id));
            if let Some(alert) = cmd_alert {
                item = item
                    .pulse(alert.pulse_seq)
                    .help_detail(crate::tick::format_command_alert_tooltip(alert));
            }
            item.decorate(move |tab_el, _density| {
                tab_el.on_secondary_press(
                    move |app: &mut DesktopApp, p: PointerPress, tx: &mut Tx| {
                        app.app_state.shell_ui.close_all_popovers();
                        app.app_state.shell_ui.context_menu_tab = Some(tab_id);
                        app.app_state.shell_ui.context_menu = Some(ContextMenuState {
                            x: p.x,
                            y: p.y,
                            items: vec![
                                ContextMenuEntry::Action {
                                    label: "复制标签（复用会话）".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: !has_host && !allows_loopback,
                                    action: ContextMenuAction::DuplicateTabMux(tab_id),
                                },
                                ContextMenuEntry::Action {
                                    label: "重新连接".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: !has_host,
                                    action: ContextMenuAction::ReconnectTabHost(tab_id),
                                },
                                ContextMenuEntry::Action {
                                    label: "拆分为独立窗口".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: !has_other_tabs,
                                    action: ContextMenuAction::TearOffTab(tab_id),
                                },
                                ContextMenuEntry::Divider,
                                ContextMenuEntry::Action {
                                    label: "关闭当前标签".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: !can_close,
                                    action: ContextMenuAction::CloseTab(tab_id),
                                },
                                ContextMenuEntry::Action {
                                    label: "关闭其他标签".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: !has_other_tabs,
                                    action: ContextMenuAction::CloseOtherTabs(tab_id),
                                },
                                ContextMenuEntry::Action {
                                    label: "关闭右侧标签".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: !has_right_tabs,
                                    action: ContextMenuAction::CloseTabsToRight(tab_id),
                                },
                                ContextMenuEntry::Action {
                                    label: "关闭所有标签".to_owned(),
                                    kbd: None,
                                    danger: true,
                                    disabled: !can_close_all,
                                    action: ContextMenuAction::CloseAllTabs,
                                },
                            ],
                        });
                        tx.instant();
                    },
                )
            })
        })
        .collect();

    let sidebar_open = app.app_state.host_explorer.sidebar_pane.is_open();
    let sidebar_toggle_btn = el()
        .key(SIDEBAR_TOGGLE_BUTTON_KEY)
        .role("button")
        .label("切换主机侧边栏")
        .no_window_drag()
        .size(26.0, 26.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(if sidebar_open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, _tx: &mut Tx| {
            let open = app.app_state.host_explorer.sidebar_pane.is_open();
            app.app_state.host_explorer.sidebar_pane.set_open(!open);
        })
        .child(icon(&icons::SIDEBAR_TOGGLE, 14.0).color(if sidebar_open {
            tokens.terminal_fg
        } else {
            tokens.fg_muted
        }));

    let new_tab_btn = el()
        .key(NEW_TAB_BUTTON_KEY)
        .role("button")
        .label("新建连接")
        .no_window_drag()
        .size(24.0, 24.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            if app.host.allows_loopback_tabs() {
                app.dispatch_input(
                    TickInput::Command(AppCommand::CreateTab { title: None }),
                    tx,
                );
            } else {
                app.app_state.shell_ui.close_all_popovers();
                app.dispatch_input(TickInput::Command(AppCommand::RequestQuickConnect), tx);
            }
        })
        .child(icon(&icons::PLUS, 13.0).color(tokens.fg_muted));

    let strip = if tab_items.is_empty() {
        row()
            .key(TAB_STRIP_KEY)
            .h(28.0)
            .items_center()
            .child(new_tab_btn)
    } else {
        TabStrip::new(TAB_STRIP_KEY, TabOrientation::Horizontal)
            .tabs(tab_items)
            .active(Some(active_id.as_str()))
            .viewport_width(cx.layout_size("vard-tab-strip-slot").map(|z| z[0]))
            .drag_state(&app.app_state.tab_drag, |app: &mut DesktopApp| {
                &mut app.app_state.tab_drag
            })
            .tear_out(Some(TearOutSpec::default()))
            .close_icon(&TAB_CLOSE_ICON)
            .trailing_action(new_tab_btn)
            .on_select(|app: &mut DesktopApp, id: &str, tx: &mut Tx| {
                if let Some(tab_id) = parse_tab_item_id(id) {
                    app.app_state.shell_ui.launch_mode = false;
                    app.app_state.shell_ui.zoomed_pane = None;
                    app.dispatch_input(TickInput::Command(AppCommand::SwitchTab(tab_id)), tx);
                }
            })
            .on_close(|app: &mut DesktopApp, id: &str, tx: &mut Tx| {
                if let Some(tab_id) = parse_tab_item_id(id) {
                    app.dispatch_input(TickInput::Command(AppCommand::CloseTab(tab_id)), tx);
                }
            })
            .on_reorder(|app: &mut DesktopApp, r: TabReorder, tx: &mut Tx| {
                app.dispatch_input(
                    TickInput::Command(AppCommand::ReorderTab {
                        from_index: r.from,
                        to_index: r.to,
                    }),
                    tx,
                );
            })
            .on_tear_out(|app: &mut DesktopApp, t: TabTearOut, tx: &mut Tx| {
                if let Some(tab_id) = parse_tab_item_id(&t.id) {
                    let drop_position_tenths = t
                        .window_point
                        .map(|[x, y]| [(x * 10.0).round() as i32, (y * 10.0).round() as i32]);
                    tx.instant();
                    app.dispatch_input(
                        TickInput::Command(AppCommand::TearOffTab {
                            tab_id,
                            drop_position_tenths,
                        }),
                        tx,
                    );
                }
            })
            .build_layered(&tokens.kit, overlays)
    };

    let focused_pane = app.app_state.focused_pane_id().unwrap_or(INITIAL_PANE_ID);

    let cmdk_pill = row()
        .key(CMDK_TRIGGER_BUTTON_KEY)
        .role("button")
        .label("快捷连接 (⌘K)")
        .no_window_drag()
        .h(24.0)
        .px(8.0)
        .gap(6.0)
        .radius(6.0)
        .items_center()
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.app_state.shell_ui.close_all_popovers();
            app.dispatch_input(TickInput::Command(AppCommand::RequestQuickConnect), tx);
        })
        .child(icon(&icons::SEARCH, 12.0).color(tokens.fg_muted))
        .child(
            text("连接或命令...")
                .font(TextStyle::new(11.0, 400.0))
                .color(tokens.fg_muted),
        )
        .child(
            el().px(4.0)
                .py(1.0)
                .radius(3.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text("⌘K")
                        .font(TextStyle::new(9.5, 500.0).mono())
                        .color(tokens.fg_muted),
                ),
        );

    let split_h_btn = el()
        .key(SPLIT_H_BUTTON_KEY)
        .role("button")
        .label("左右分屏")
        .no_window_drag()
        .size(26.0, 26.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .hover_fill(tokens.hover_bg)
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            let target = app.app_state.focused_pane_id();
            if !app.host.allows_loopback_tabs() && target.is_none() {
                app.app_state.shell_ui.close_all_popovers();
                app.dispatch_input(TickInput::Command(AppCommand::RequestQuickConnect), tx);
                return;
            }
            let target = target.unwrap_or(focused_pane);
            app.app_state.shell_ui.launch_mode = false;
            app.app_state.shell_ui.zoomed_pane = None;
            app.dispatch_input(
                TickInput::Command(AppCommand::SplitPane {
                    pane_id: target,
                    axis: SplitAxis::Horizontal,
                }),
                tx,
            );
        })
        .child(icon(&icons::SPLIT_GRID, 13.5).color(tokens.fg_secondary));

    let split_v_btn = el()
        .key(SPLIT_V_BUTTON_KEY)
        .role("button")
        .label("上下分屏")
        .no_window_drag()
        .size(26.0, 26.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .hover_fill(tokens.hover_bg)
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            let target = app.app_state.focused_pane_id();
            if !app.host.allows_loopback_tabs() && target.is_none() {
                app.app_state.shell_ui.close_all_popovers();
                app.dispatch_input(TickInput::Command(AppCommand::RequestQuickConnect), tx);
                return;
            }
            let target = target.unwrap_or(focused_pane);
            app.app_state.shell_ui.launch_mode = false;
            app.app_state.shell_ui.zoomed_pane = None;
            app.dispatch_input(
                TickInput::Command(AppCommand::SplitPane {
                    pane_id: target,
                    axis: SplitAxis::Vertical,
                }),
                tx,
            );
        })
        .child(icon(&icons::SPLIT_HORIZONTAL, 13.5).color(tokens.fg_secondary));

    let active_drawer = app.app_state.shell_ui.right_drawer_tab;
    let sftp_open = active_drawer == Some(RightDrawerTab::Sftp);
    let tunnels_open = active_drawer == Some(RightDrawerTab::Tunnels);
    let snippets_open = active_drawer == Some(RightDrawerTab::Snippets);
    let active_tunnels = app.app_state.port_forward.active_tunnel_count();

    let sftp_toggle_btn = row()
        .key(SFTP_TOGGLE_BUTTON_KEY)
        .role("button")
        .label("切换 SFTP 文件浏览器")
        .no_window_drag()
        .h(26.0)
        .px(7.0)
        .gap(5.0)
        .radius(5.0)
        .items_center()
        .fill(if sftp_open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(TickInput::Command(AppCommand::SftpTogglePanel), tx);
        })
        .child(icon(&icons::FOLDER, 13.0).color(if sftp_open {
            tokens.terminal_fg
        } else {
            tokens.fg_secondary
        }))
        .child(
            text("SFTP")
                .font(TextStyle::new(11.5, if sftp_open { 500.0 } else { 400.0 }))
                .color(if sftp_open {
                    tokens.terminal_fg
                } else {
                    tokens.fg_secondary
                }),
        );

    let mut tunnels_toggle_btn = row()
        .key(TUNNELS_TOGGLE_BUTTON_KEY)
        .role("button")
        .label("切换端口转发面板")
        .no_window_drag()
        .h(26.0)
        .px(7.0)
        .gap(5.0)
        .radius(5.0)
        .items_center()
        .fill(if tunnels_open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(TickInput::Command(AppCommand::TunnelTogglePanel), tx);
        })
        .child(icon(&icons::TUNNELS, 13.0).color(if tunnels_open {
            tokens.terminal_fg
        } else {
            tokens.fg_secondary
        }))
        .child(
            text("隧道")
                .font(TextStyle::new(
                    11.5,
                    if tunnels_open { 500.0 } else { 400.0 },
                ))
                .color(if tunnels_open {
                    tokens.terminal_fg
                } else {
                    tokens.fg_secondary
                }),
        );
    if active_tunnels > 0 {
        tunnels_toggle_btn = tunnels_toggle_btn.child(
            el().px(4.5).py(1.0).radius(4.0).fill(tokens.ok_bg).child(
                text(active_tunnels.to_string())
                    .font(TextStyle::new(9.5, 600.0).mono())
                    .color(tokens.ok_fg),
            ),
        );
    }

    let snippets_toggle_btn = row()
        .key(SNIPPETS_TOGGLE_BUTTON_KEY)
        .role("button")
        .label("切换命令片段")
        .no_window_drag()
        .h(26.0)
        .px(7.0)
        .gap(5.0)
        .radius(5.0)
        .items_center()
        .fill(if snippets_open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(TickInput::Command(AppCommand::ToggleSnippetsPanel), tx);
        })
        .child(icon(&icons::CODE, 13.0).color(if snippets_open {
            tokens.terminal_fg
        } else {
            tokens.fg_secondary
        }))
        .child(
            text("片段")
                .font(TextStyle::new(
                    11.5,
                    if snippets_open { 500.0 } else { 400.0 },
                ))
                .color(if snippets_open {
                    tokens.terminal_fg
                } else {
                    tokens.fg_secondary
                }),
        );

    let ai_open = active_drawer == Some(RightDrawerTab::AiAssistant);
    let ai_toggle_btn = build_ai_toggle_button(tokens, ai_open);

    let vault_open = app.app_state.shell_ui.vault_popover_open;
    let vault_btn = row()
        .key(VAULT_TRIGGER_BUTTON_KEY)
        .role("button")
        .label("凭据库状态与操作")
        .no_window_drag()
        .h(26.0)
        .px(6.0)
        .gap(4.0)
        .radius(5.0)
        .items_center()
        .fill(if vault_open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, _tx: &mut Tx| {
            let next = !app.app_state.shell_ui.vault_popover_open;
            app.app_state.shell_ui.close_all_popovers();
            app.app_state.shell_ui.vault_popover_open = next;
        })
        .child(icon(&icons::LOCK_OPEN, 13.5).color(if vault_open {
            tokens.terminal_fg
        } else {
            tokens.fg_secondary
        }))
        .child(el().size(5.0, 5.0).radius(2.5).fill(tokens.ok_fg));

    let settings_btn = el()
        .key(SETTINGS_TRIGGER_BUTTON_KEY)
        .role("button")
        .label("设置")
        .no_window_drag()
        .size(26.0, 26.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(if app.app_state.shell_ui.settings_open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.app_state.shell_ui.close_all_popovers();
            app.app_state.shell_ui.settings_open = true;
            if app.app_state.shell_ui.settings_tab == SettingsTab::VaultSecurity {
                app.dispatch_input(TickInput::Command(AppCommand::RefreshSshKeyManager), tx);
            } else if app.app_state.shell_ui.settings_tab == SettingsTab::Plugins {
                let current_dir = app.host.session_log_dir().unwrap_or_default();
                app.app_state
                    .shell_ui
                    .plugin_settings_ui
                    .session_log_dir_edit
                    .replace_text(&current_dir);
            } else if app.app_state.shell_ui.settings_tab == SettingsTab::AiAssistant {
                app.app_state.shell_ui.ai_settings.hydrated = false;
            }
        })
        .child(icon(&icons::SETTINGS, 14.0).color(tokens.fg_secondary));

    let local_shell_btn = el()
        .key(TOPBAR_LOCAL_SHELL_BTN_KEY)
        .role("button")
        .label("新建本地终端")
        .no_window_drag()
        .h(24.0)
        .px(7.0)
        .gap(4.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(Color::TRANSPARENT)
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.app_state.shell_ui.close_all_popovers();
            app.dispatch_input(TickInput::Command(AppCommand::OpenLocalShellTab), tx);
        })
        .child(
            text(">_")
                .font(TextStyle::new(10.5, 600.0).mono())
                .color(tokens.fg_secondary)
                .single_line(),
        )
        .child(
            text("本地终端")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary)
                .single_line(),
        );

    let adjacent_session_btn = el()
        .key(TOPBAR_ADJACENT_SESSION_BTN_KEY)
        .role("button")
        .label("新建容器或串口会话")
        .no_window_drag()
        .h(24.0)
        .px(7.0)
        .gap(4.0)
        .radius(5.0)
        .items_center()
        .justify_center()
        .fill(Color::TRANSPARENT)
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.app_state.shell_ui.close_all_popovers();
            app.app_state.shell_ui.adjacent_session =
                Some(crate::adjacent_session::AdjacentSessionModalState::new(
                    crate::adjacent_session::AdjacentSessionMode::Container,
                ));
            tx.instant();
        })
        .child(
            text("容器 / 串口")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary)
                .single_line(),
        );

    let mut actions = row()
        .gap(4.0)
        .items_center()
        .child(cmdk_pill)
        .child(local_shell_btn)
        .child(adjacent_session_btn)
        .child(split_h_btn)
        .child(split_v_btn)
        .child(v_divider(tokens, 16.0))
        .child(sftp_toggle_btn)
        .child(tunnels_toggle_btn)
        .child(snippets_toggle_btn)
        .child(ai_toggle_btn)
        .child(v_divider(tokens, 16.0));

    if should_show_topbar_update_badge(&app.app_state.update_status, &app.app_state.update_settings)
    {
        let is_ready = app.app_state.update_status.phase == app_kernel::UpdatePhase::ReadyToRestart;
        let target_ver = app
            .app_state
            .update_status
            .staged_version
            .as_deref()
            .or(app.app_state.update_status.available_version.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (pill_label, pill_help, dot_color, bg_color, border_color, fg_color) = if is_ready {
            let help = match target_ver {
                Some(v) => format!("版本 v{v} 已准备就绪，点击打开设置重启并更新"),
                None => "新版本已准备就绪，点击打开设置重启并更新".to_owned(),
            };
            (
                "重启更新".to_owned(),
                help,
                tokens.ok_fg,
                tokens.ok_bg,
                tokens.ok_fg.alpha(0.35),
                tokens.ok_fg,
            )
        } else {
            let (lbl, help) = match target_ver {
                Some(v) => (
                    format!("新版本 v{v}"),
                    format!("发现新版本 v{v}，点击查看更新详情"),
                ),
                None => (
                    "发现更新".to_owned(),
                    "发现新版本，点击查看更新详情".to_owned(),
                ),
            };
            (
                lbl,
                help,
                tokens.switch_on_bg,
                tokens.switch_on_bg.alpha(0.14),
                tokens.switch_on_bg.alpha(0.35),
                tokens.switch_on_bg,
            )
        };
        let update_badge = row()
            .key(TOPBAR_UPDATE_BADGE_KEY)
            .role("button")
            .label(pill_label.clone())
            .help(pill_help)
            .no_window_drag()
            .h(24.0)
            .px(8.0)
            .gap(5.0)
            .radius(5.0)
            .items_center()
            .fill(bg_color)
            .border(1.0, border_color)
            .hover_fill(tokens.hover_bg)
            .on_press(|app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.close_all_popovers();
                app.app_state.shell_ui.settings_tab = SettingsTab::AboutUpdate;
                app.app_state.shell_ui.settings_open = true;
            })
            .child(el().size(5.0, 5.0).radius(2.5).fill(dot_color))
            .child(
                text(pill_label)
                    .font(TextStyle::new(10.5, 600.0).mono())
                    .color(fg_color)
                    .single_line(),
            );
        actions = actions.child(update_badge);
    }

    actions = actions.child(vault_btn).child(settings_btn);

    for detached in &layout.detached_windows {
        for tab in &detached.tabs {
            let win_id = detached.id;
            let tab_id = tab.id;
            let chip = el()
                .key(format!("detached-tab-{}", tab_id.0))
                .role("button")
                .label(format!("重新吸附 {}", tab.title))
                .h(24.0)
                .px(7.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(tokens.active_bg)
                .border(1.0, tokens.border_strong)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    tx.instant();
                    app.dispatch_input(
                        TickInput::Command(AppCommand::ReattachTab {
                            window_id: win_id,
                            tab_id,
                        }),
                        tx,
                    );
                })
                .child(
                    text(format!("↩ {}", tab.title))
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.terminal_fg),
                );
            actions = actions.child(chip);
        }
    }

    let chrome = cx.chrome_insets();
    let mut top_row = row()
        .key(WORKSPACE_BAR_KEY)
        .w_full()
        .h(36.0)
        .pl(8.0 + chrome.leading)
        .pr(8.0 + chrome.trailing)
        .gap(6.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .window_drag()
        .clip_soft(0.0)
        .child(sidebar_toggle_btn)
        .child(v_divider(tokens, 16.0))
        .child(
            el().key("vard-tab-strip-slot")
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .h(28.0)
                .items_center()
                .window_drag()
                .clip_soft(0.0)
                .child(strip),
        )
        .child(actions);

    let _ = &mut top_row;

    col()
        .key("vard-tab-bar-shell")
        .w_full()
        .child(top_row)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
}

pub(crate) fn build_pane_element(
    app: &DesktopApp,
    pane_id: PaneId,
    is_split: bool,
    tokens: &EnvironmentTokens,
) -> El {
    let Some(surface) = app.app_state.terminal(pane_id) else {
        return el()
            .key(format!("missing-pane-{}", pane_id.0))
            .w_full()
            .h_full();
    };
    let Some(summary) = app
        .host
        .summary_for_pane(pane_id)
        .or_else(|| app.host.active_summary())
    else {
        return el()
            .key(format!("missing-pane-summary-{}", pane_id.0))
            .w_full()
            .h_full();
    };

    let all_hosts = app.host.host_summaries();
    let jump_label = all_hosts
        .iter()
        .find(|h| h.label == summary.host_label || h.alias == summary.host_label)
        .or_else(|| all_hosts.iter().find(|h| h.host_id == summary.host_id))
        .and_then(|h| {
            if h.jump_chain.is_empty() {
                None
            } else {
                Some(h.jump_chain.join("→"))
            }
        });

    let is_zoomed = app.app_state.shell_ui.zoomed_pane == Some(pane_id);
    let pane_tab_id = app
        .app_state
        .workspace_layout
        .tab_for_pane(pane_id)
        .unwrap_or(summary.tab_id);
    let broadcast_targets = app.app_state.broadcast_targets_for_tab(pane_tab_id);
    let broadcast_selected =
        app.app_state.is_tab_broadcast_active(pane_tab_id) && broadcast_targets.contains(&pane_id);
    let broadcast_has_prod = broadcast_targets.iter().any(|pid| {
        app.host
            .summary_for_pane(*pid)
            .is_some_and(|s| s.environment == Environment::Prod)
    });
    let recording_elapsed_secs =
        crate::tick::TickHost::pane_recording_elapsed_secs(&app.host, pane_id);
    let read_only_locked = app.app_state.is_pane_read_only_locked(pane_id);
    let write_unlock_remaining_secs = app
        .app_state
        .pane_write_unlock_remaining(pane_id, app.last_now);
    let actions = PaneHeaderActions {
        is_split,
        is_zoomed,
        broadcast_selected,
        broadcast_has_prod,
        recording_elapsed_secs,
        read_only_locked,
        write_unlock_remaining_secs,
        jump_label,
        rtt_label: None,
        cert_summary: all_hosts
            .iter()
            .find(|h| h.host_id == summary.host_id)
            .and_then(|h| h.certificate.clone()),
        on_toggle_broadcast: is_split.then(|| {
            TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(TickInput::Command(AppCommand::ToggleTabBroadcast), tx);
                tx.instant();
            })
        }),
        on_toggle_read_only_lock: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::Command(AppCommand::TogglePaneReadOnlyLock { pane_id }),
                tx,
            );
            tx.instant();
        })),
        on_toggle_recording: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::Command(AppCommand::TogglePaneRecording { pane_id }),
                tx,
            );
            tx.instant();
        })),
        on_find: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(TickInput::Command(AppCommand::FocusPane(pane_id)), tx);
            app.dispatch_input(
                TickInput::PaneFind {
                    pane_id,
                    action: crate::tick::TerminalFindAction::Toggle,
                },
                tx,
            );
            if app
                .app_state
                .terminal(pane_id)
                .is_some_and(feature_terminal_surface::TerminalSurfaceState::find_open)
            {
                tx.focus_when_shown_in(
                    feature_terminal_surface::TERMINAL_FIND_INPUT_KEY,
                    "input",
                    false,
                );
            } else {
                tx.focus(feature_terminal_surface::pane_viewport_key(pane_id), false);
            }
            tx.instant();
        })),
        on_clear: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::Command(AppCommand::ClearPaneBuffer { pane_id }),
                tx,
            );
            tx.instant();
        })),
        on_split: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::Command(AppCommand::SplitPane {
                    pane_id,
                    axis: SplitAxis::Horizontal,
                }),
                tx,
            );
        })),
        on_zoom: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            if app.app_state.shell_ui.zoomed_pane == Some(pane_id) {
                app.app_state.shell_ui.zoomed_pane = None;
            } else {
                app.app_state.shell_ui.zoomed_pane = Some(pane_id);
            }
            tx.instant();
        })),
        on_close: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            if app.app_state.shell_ui.zoomed_pane == Some(pane_id) {
                app.app_state.shell_ui.zoomed_pane = None;
            }
            app.dispatch_input(TickInput::Command(AppCommand::ClosePane(pane_id)), tx);
        })),
        on_context_menu: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            let [x, y] = app.last_pointer_pos;
            let zoomed = app.app_state.shell_ui.zoomed_pane == Some(pane_id);
            app.app_state.shell_ui.context_menu = Some(ContextMenuState {
                x,
                y,
                items: vec![
                    ContextMenuEntry::Action {
                        label: "在终端中查找".to_owned(),
                        kbd: Some("Ctrl+Shift+F".to_owned()),
                        danger: false,
                        disabled: false,
                        action: ContextMenuAction::PaneFind(pane_id),
                    },
                    ContextMenuEntry::Action {
                        label: if zoomed {
                            "还原分屏布局".to_owned()
                        } else {
                            "最大化当前窗格".to_owned()
                        },
                        kbd: None,
                        danger: false,
                        disabled: !is_split,
                        action: ContextMenuAction::PaneToggleZoom(pane_id),
                    },
                    ContextMenuEntry::Action {
                        label: "左右分屏".to_owned(),
                        kbd: None,
                        danger: false,
                        disabled: false,
                        action: ContextMenuAction::PaneSplitAxis {
                            pane_id,
                            axis: SplitAxis::Horizontal,
                        },
                    },
                    ContextMenuEntry::Divider,
                    ContextMenuEntry::Action {
                        label: if crate::tick::TickHost::pane_recording_elapsed_secs(
                            &app.host, pane_id,
                        )
                        .is_some()
                        {
                            "停止会话录制 (.cast)".to_owned()
                        } else {
                            "开始会话录制 (.cast)".to_owned()
                        },
                        kbd: None,
                        danger: false,
                        disabled: false,
                        action: ContextMenuAction::PaneToggleRecording(pane_id),
                    },
                    ContextMenuEntry::Action {
                        label: {
                            let policy = app
                                .host
                                .summary_for_pane(pane_id)
                                .and_then(|s| app.host.host_auto_record_session(s.host_id));
                            match policy {
                                None => "此主机自动录制：跟随全局 → 强制开启".to_owned(),
                                Some(true) => "此主机自动录制：已开启 → 禁用".to_owned(),
                                Some(false) => "此主机自动录制：已禁用 → 跟随全局".to_owned(),
                            }
                        },
                        kbd: None,
                        danger: false,
                        disabled: app
                            .host
                            .summary_for_pane(pane_id)
                            .is_none_or(|s| s.is_local_shell()),
                        action: {
                            let host_id = app
                                .host
                                .summary_for_pane(pane_id)
                                .map(|s| s.host_id)
                                .unwrap_or(app_kernel::LOCAL_SHELL_HOST_ID);
                            let next_policy = match app.host.host_auto_record_session(host_id) {
                                None => Some(true),
                                Some(true) => Some(false),
                                Some(false) => None,
                            };
                            ContextMenuAction::PaneToggleHostAutoRecord {
                                host_id,
                                next_policy,
                            }
                        },
                    },
                    ContextMenuEntry::Action {
                        label: if app.app_state.is_pane_write_locked(pane_id, app.last_now) {
                            "解除只读锁定".to_owned()
                        } else if app.app_state.is_pane_read_only_locked(pane_id) {
                            "立即重新锁定只读".to_owned()
                        } else {
                            "锁定为只读".to_owned()
                        },
                        kbd: None,
                        danger: false,
                        disabled: false,
                        action: ContextMenuAction::PaneToggleReadOnlyLock(pane_id),
                    },
                    ContextMenuEntry::Action {
                        label: if app
                            .app_state
                            .pane_write_unlock_remaining(pane_id, app.last_now)
                            .is_some()
                        {
                            "重新临时解锁 10 分钟".to_owned()
                        } else {
                            "临时解锁 10 分钟".to_owned()
                        },
                        kbd: None,
                        danger: false,
                        disabled: !app.app_state.is_pane_read_only_locked(pane_id),
                        action: ContextMenuAction::PaneTimedUnlockWrites {
                            pane_id,
                            duration_secs: crate::tick::PANE_TIMED_UNLOCK_DURATION_SECS,
                        },
                    },
                    ContextMenuEntry::Action {
                        label: if app
                            .app_state
                            .is_tab_broadcast_active(app.app_state.active_tab_id())
                        {
                            "退出多窗格广播输入".to_owned()
                        } else {
                            "启用多窗格广播输入".to_owned()
                        },
                        kbd: None,
                        danger: false,
                        disabled: !is_split,
                        action: ContextMenuAction::PaneToggleBroadcast,
                    },
                    ContextMenuEntry::Action {
                        label: "传输会话诊断".to_owned(),
                        kbd: None,
                        danger: false,
                        disabled: false,
                        action: ContextMenuAction::PaneOpenTransportInspector,
                    },
                    ContextMenuEntry::Divider,
                    ContextMenuEntry::Action {
                        label: "关闭窗格".to_owned(),
                        kbd: None,
                        danger: true,
                        disabled: !is_split
                            && app
                                .app_state
                                .workspace_layout
                                .detached_window_for_pane(pane_id)
                                .is_none(),
                        action: ContextMenuAction::PaneClose(pane_id),
                    },
                ],
            });
            if let Some(detached_win_id) = app
                .app_state
                .workspace_layout
                .detached_window_for_pane(pane_id)
                && let Some(menu) = app.app_state.shell_ui.context_menu.as_mut()
            {
                menu.items.insert(
                    0,
                    ContextMenuEntry::Action {
                        label: "合并回主窗口".to_owned(),
                        kbd: None,
                        danger: false,
                        disabled: false,
                        action: ContextMenuAction::ReattachDetachedTab {
                            window_id: detached_win_id,
                            tab_id: pane_tab_id,
                        },
                    },
                );
                menu.items.insert(1, ContextMenuEntry::Divider);
            }
            tx.instant();
        })),
        on_find_prev: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::PaneFind {
                    pane_id,
                    action: crate::tick::TerminalFindAction::Step(-1),
                },
                tx,
            );
            tx.focus_in(
                feature_terminal_surface::TERMINAL_FIND_INPUT_KEY,
                "input",
                false,
            );
            tx.instant();
        })),
        on_find_next: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::PaneFind {
                    pane_id,
                    action: crate::tick::TerminalFindAction::Step(1),
                },
                tx,
            );
            tx.focus_in(
                feature_terminal_surface::TERMINAL_FIND_INPUT_KEY,
                "input",
                false,
            );
            tx.instant();
        })),
        on_find_toggle_case: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::PaneFind {
                    pane_id,
                    action: crate::tick::TerminalFindAction::ToggleCaseSensitive,
                },
                tx,
            );
            tx.focus_in(
                feature_terminal_surface::TERMINAL_FIND_INPUT_KEY,
                "input",
                false,
            );
            tx.instant();
        })),
        on_find_toggle_regex: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::PaneFind {
                    pane_id,
                    action: crate::tick::TerminalFindAction::ToggleRegex,
                },
                tx,
            );
            tx.focus_in(
                feature_terminal_surface::TERMINAL_FIND_INPUT_KEY,
                "input",
                false,
            );
            tx.instant();
        })),
        on_find_close: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::PaneFind {
                    pane_id,
                    action: crate::tick::TerminalFindAction::Close,
                },
                tx,
            );
            tx.focus(feature_terminal_surface::pane_viewport_key(pane_id), false);
            tx.instant();
        })),
        find_input_el: (surface.focused() && surface.find_open()).then(|| {
            TextInput::new(surface.find_edit())
                .label("在终端回滚记录中查找")
                .placeholder("在终端回滚记录中查找 (WARN / ERROR / nginx)...")
                .plain()
                .width(None)
                .height(24.0)
                .text_style(TextStyle::new(11.5, 400.0).mono().lh(16.0))
                .on_edit(move |app: &mut DesktopApp| {
                    app.app_state
                        .terminals
                        .entry(pane_id)
                        .or_insert_with(|| {
                            feature_terminal_surface::TerminalSurfaceState::new(pane_id)
                        })
                        .find_edit_mut()
                })
                .on_change(move |app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::PaneFind {
                            pane_id,
                            action: crate::tick::TerminalFindAction::SyncFromEdit,
                        },
                        tx,
                    );
                })
                .on_focus_change(move |app: &mut DesktopApp, focused: bool, _tx: &mut Tx| {
                    if let Some(s) = app.app_state.terminal_mut(pane_id) {
                        s.set_find_input_focused(focused);
                    }
                })
                .on_key_preview(move |app: &mut DesktopApp, ev: &KeyEvent, tx: &mut Tx| {
                    if ev.key == Key::Escape {
                        app.dispatch_input(
                            TickInput::PaneFind {
                                pane_id,
                                action: crate::tick::TerminalFindAction::Close,
                            },
                            tx,
                        );
                        tx.focus(feature_terminal_surface::pane_viewport_key(pane_id), false);
                        tx.instant();
                        return true;
                    }
                    if ev.key == Key::Enter {
                        let delta = if ev.mods.shift { -1 } else { 1 };
                        app.dispatch_input(
                            TickInput::PaneFind {
                                pane_id,
                                action: crate::tick::TerminalFindAction::Step(delta),
                            },
                            tx,
                        );
                        tx.instant();
                        return true;
                    }
                    ((ev.mods.ctrl && ev.mods.shift) || ev.mods.logo)
                        && matches!(&ev.key, Key::Text(s) if s.eq_ignore_ascii_case("f"))
                })
                .build(&tokens.kit)
        }),
        on_copy_last_command_output: Some(TxHandler::new(
            move |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(
                    TickInput::Command(AppCommand::CopyLastCommandOutput { pane_id }),
                    tx,
                );
                tx.instant();
            },
        )),
        on_toggle_last_command_fold: Some(TxHandler::new(
            move |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(
                    TickInput::Command(AppCommand::ToggleLastCommandFold { pane_id }),
                    tx,
                );
                tx.instant();
            },
        )),
    };

    let viewport = surface
        .build_viewport(tokens)
        .pointer_buttons([PointerButton::Secondary, PointerButton::Middle])
        .on_key(on_key)
        .on_layout(move |app: &mut DesktopApp, [x, y, w, h]| {
            app.app_state.push_input(TickInput::PaneViewportOrigin {
                pane_id,
                x_pt: x,
                y_pt: y,
            });
            app.dispatch_input_no_tx(TickInput::PaneViewportResized {
                pane_id,
                width_pt: w,
                height_pt: h,
            });
        })
        .on_drag(move |app: &mut DesktopApp, drag, tx: &mut Tx| {
            let Some(button) = translate_pointer_button(tx.button()) else {
                return;
            };
            let input = match drag.phase {
                Phase::Down => {
                    if let Some(s) = app.app_state.terminal_mut(pane_id) {
                        s.set_find_input_focused(false);
                    }
                    tx.focus(feature_terminal_surface::pane_viewport_key(pane_id), false);
                    TickInput::PanePointerDown {
                        pane_id,
                        x_pt: drag.x,
                        y_pt: drag.y,
                        button,
                        mods: translate_rune_mods(drag.press_mods()),
                        clicks: drag.clicks,
                    }
                }
                Phase::Move => TickInput::PanePointerDrag {
                    pane_id,
                    x_pt: drag.x,
                    y_pt: drag.y,
                    button,
                    mods: translate_rune_mods(tx.mods()),
                },
                Phase::Up => TickInput::PanePointerUp {
                    pane_id,
                    x_pt: drag.x,
                    y_pt: drag.y,
                    button,
                    mods: translate_rune_mods(tx.mods()),
                    cancelled: drag.cancelled(),
                },
            };
            app.dispatch_input(input, tx);
        })
        .on_secondary_press(move |app: &mut DesktopApp, p: PointerPress, tx: &mut Tx| {
            if !app.app_state.vault_status.lock_state.is_unlocked()
                || app.app_state.has_blocking_modal()
            {
                return;
            }
            let mods = translate_rune_mods(tx.mods());
            let should_forward = app
                .app_state
                .terminal(pane_id)
                .is_some_and(|s| s.should_forward_mouse_event(mods));
            if should_forward {
                return;
            }
            let has_selection = app
                .app_state
                .terminal(pane_id)
                .is_some_and(feature_terminal_surface::TerminalSurfaceState::has_selection);
            let last_cmd_block = app
                .app_state
                .terminal(pane_id)
                .and_then(|s| s.last_command_block().cloned());
            let has_last_cmd_output = last_cmd_block.as_ref().is_some_and(|b| b.output_lines > 0);
            let last_cmd_folded = last_cmd_block.as_ref().is_some_and(|b| b.folded);
            app.app_state.shell_ui.close_all_popovers();
            app.app_state.shell_ui.context_menu_tab = None;
            let mut items = vec![
                ContextMenuEntry::Action {
                    label: "复制".to_owned(),
                    kbd: Some("Ctrl+Shift+C".to_owned()),
                    danger: false,
                    disabled: !has_selection,
                    action: ContextMenuAction::PaneCopy(pane_id),
                },
                ContextMenuEntry::Action {
                    label: "粘贴".to_owned(),
                    kbd: Some("Ctrl+Shift+V".to_owned()),
                    danger: false,
                    disabled: false,
                    action: ContextMenuAction::PanePaste(pane_id),
                },
                ContextMenuEntry::Action {
                    label: "在终端中查找选中文本".to_owned(),
                    kbd: None,
                    danger: false,
                    disabled: !has_selection,
                    action: ContextMenuAction::PaneSearchSelection(pane_id),
                },
                ContextMenuEntry::Action {
                    label: "保存选中内容为命令片段".to_owned(),
                    kbd: None,
                    danger: false,
                    disabled: !has_selection,
                    action: ContextMenuAction::PaneSaveSelectionAsSnippet(pane_id),
                },
                ContextMenuEntry::Divider,
                ContextMenuEntry::Action {
                    label: "清空终端缓冲".to_owned(),
                    kbd: None,
                    danger: false,
                    disabled: false,
                    action: ContextMenuAction::PaneClearBuffer(pane_id),
                },
                ContextMenuEntry::Divider,
                ContextMenuEntry::Action {
                    label: "水平分屏".to_owned(),
                    kbd: Some("Ctrl+Shift+D".to_owned()),
                    danger: false,
                    disabled: false,
                    action: ContextMenuAction::PaneSplitAxis {
                        pane_id,
                        axis: SplitAxis::Horizontal,
                    },
                },
                ContextMenuEntry::Action {
                    label: "垂直分屏".to_owned(),
                    kbd: Some("Ctrl+Shift+E".to_owned()),
                    danger: false,
                    disabled: false,
                    action: ContextMenuAction::PaneSplitAxis {
                        pane_id,
                        axis: SplitAxis::Vertical,
                    },
                },
                ContextMenuEntry::Divider,
                ContextMenuEntry::Action {
                    label: "复制上一条命令输出".to_owned(),
                    kbd: Some("Ctrl+Shift+O".to_owned()),
                    danger: false,
                    disabled: !has_last_cmd_output,
                    action: ContextMenuAction::PaneCopyLastCommandOutput(pane_id),
                },
                ContextMenuEntry::Action {
                    label: "跳到上一条命令".to_owned(),
                    kbd: Some("Ctrl+Shift+Up".to_owned()),
                    danger: false,
                    disabled: false,
                    action: ContextMenuAction::PaneJumpPrevPrompt(pane_id),
                },
                ContextMenuEntry::Action {
                    label: "跳到下一条命令".to_owned(),
                    kbd: Some("Ctrl+Shift+Down".to_owned()),
                    danger: false,
                    disabled: false,
                    action: ContextMenuAction::PaneJumpNextPrompt(pane_id),
                },
            ];
            if has_last_cmd_output {
                items.push(ContextMenuEntry::Action {
                    label: if last_cmd_folded {
                        "展开上一条命令输出".to_owned()
                    } else {
                        "折叠上一条命令输出".to_owned()
                    },
                    kbd: None,
                    danger: false,
                    disabled: false,
                    action: ContextMenuAction::PaneToggleLastCommandFold(pane_id),
                });
            }

            app.app_state.shell_ui.context_menu = Some(ContextMenuState {
                x: p.x,
                y: p.y,
                items,
            });
            tx.instant();
        })
        .on_pointer_move_local(move |app: &mut DesktopApp, ev, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::PanePointerMove {
                    pane_id,
                    x_pt: ev.x,
                    y_pt: ev.y,
                    mods: translate_rune_mods(tx.mods()),
                },
                tx,
            );
        })
        .on_hover_change(move |app: &mut DesktopApp, over, tx: &mut Tx| {
            if !over {
                app.dispatch_input(TickInput::PanePointerLeave { pane_id }, tx);
            }
        })
        .on_wheel(move |app: &mut DesktopApp, ev, tx: &mut Tx| {
            let lines = if ev.dy.abs() < 1.0 {
                0
            } else {
                (ev.dy / 16.0).round() as i32
            };
            if lines != 0 {
                app.dispatch_input(
                    TickInput::PaneWheel {
                        pane_id,
                        x_pt: ev.x,
                        y_pt: ev.y,
                        delta_lines: lines,
                        mods: translate_rune_mods(ev.mods),
                    },
                    tx,
                );
                true
            } else {
                false
            }
        });

    let show_connection_canvas = (!app.host.has_scene_snapshot(pane_id)
        || (surface.focused() && app.app_state.shell_ui.connection_stage.is_some()))
        && app.app_state.pane_shows_connection_canvas(pane_id, summary);
    let pane_body = if show_connection_canvas {
        if surface.focused()
            && let Some(stage) = app.app_state.shell_ui.connection_stage.as_ref()
            && let Some(demo_canvas) = ui_overlays::build_connection_lifecycle_canvas(
                &summary.host_label,
                summary.environment,
                stage,
                tokens,
                |app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.shell_ui.connection_stage = None;
                    tx.instant();
                },
                |app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.shell_ui.connection_stage = None;
                    if let Some(hid) = app.host.active_summary().map(|s| s.host_id) {
                        app.dispatch_input(
                            TickInput::HostExplorer(HostExplorerAction::OpenEditHostEditor(hid)),
                            tx,
                        );
                    }
                },
                |app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.shell_ui.ssh_diag_open = true;
                    tx.instant();
                },
                |app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.shell_ui.connection_stage = None;
                    tx.instant();
                },
            )
        {
            demo_canvas
        } else {
            let conn_host_id = summary.host_id;
            let conn_pane_id = pane_id;
            let progress = app.app_state.host_connection_progress.get(&conn_host_id);
            let transport_state = app
                .app_state
                .host_transport_states
                .get(&conn_host_id)
                .copied()
                .unwrap_or(TransportSessionState::Connecting);
            let err_summary = app
                .app_state
                .host_transport_errors
                .get(&conn_host_id)
                .map(String::as_str);
            let step = match progress {
                Some(p) => p.display_step,
                None if transport_state == TransportSessionState::Disconnected
                    || err_summary.is_some() =>
                {
                    crate::tick::LiveConnectStep::Failed
                }
                None => crate::tick::LiveConnectStep::Dialing,
            };
            let endpoint = progress
                .map(|p| p.endpoint.as_str())
                .unwrap_or(summary.host_label.as_str());
            let jump_label = progress.and_then(|p| p.jump_label.as_deref());
            let auth_hint = progress.map(|p| p.auth_hint.as_str()).unwrap_or("SSH 认证");
            let elapsed_secs = progress
                .map(|p| p.elapsed_secs(app.last_now))
                .unwrap_or(0.0);
            let failed_step = progress.and_then(|p| p.failed_step);
            let log_lines: &[String] = progress.map(|p| p.log_lines.as_slice()).unwrap_or(&[]);
            let props = ui_overlays::LiveConnectViewProps {
                host_name: &summary.host_label,
                env: summary.environment,
                endpoint,
                jump_label,
                auth_hint,
                step,
                failed_step,
                elapsed_secs,
                log_lines,
                error_summary: err_summary,
            };
            ui_overlays::build_live_connection_canvas(
                &props,
                tokens,
                move |app: &mut DesktopApp, tx: &mut Tx| {
                    tx.instant();
                    app.dispatch_input(
                        TickInput::Command(AppCommand::ReconnectHost {
                            host_id: conn_host_id,
                        }),
                        tx,
                    );
                },
                move |app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::HostExplorer(HostExplorerAction::OpenEditHostEditor(
                            conn_host_id,
                        )),
                        tx,
                    );
                },
                |app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.shell_ui.ssh_diag_open = true;
                    tx.instant();
                },
                move |app: &mut DesktopApp, tx: &mut Tx| {
                    tx.instant();
                    app.dispatch_input(TickInput::Command(AppCommand::ClosePane(conn_pane_id)), tx);
                },
            )
        }
    } else {
        viewport
    };

    surface.build_pane_frame_with_chrome(summary, tokens, pane_body, actions, None)
}

pub(crate) fn build_split_tree(
    app: &DesktopApp,
    node: &SplitNode,
    is_split: bool,
    tokens: &EnvironmentTokens,
) -> El {
    match node {
        SplitNode::Leaf(pane_id) => build_pane_element(app, *pane_id, is_split, tokens),
        SplitNode::Split {
            id,
            axis,
            ratio,
            first,
            second,
        } => {
            let split_id = *id;
            let first_el = build_split_tree(app, first, true, tokens);
            let second_el = build_split_tree(app, second, true, tokens);
            let kit_axis = match axis {
                SplitAxis::Horizontal => KitSplitAxis::Horizontal,
                SplitAxis::Vertical => KitSplitAxis::Vertical,
            };
            SplitPane::new(kit_axis, *ratio, first_el, second_el)
                .key(split_node_key(split_id))
                .min_sizes(120.0, 90.0)
                .divider_width(1.0)
                .divider_color(tokens.border_hairline)
                .on_change(move |app: &mut DesktopApp, next_ratio| {
                    let ratio_bps = (next_ratio.clamp(0.0, 1.0) * 10_000.0).round() as u16;
                    app.dispatch_input_no_tx(TickInput::Command(AppCommand::SetSplitRatio {
                        split_id,
                        ratio_bps,
                    }));
                })
                .on_double_press(move |app: &mut DesktopApp| {
                    app.dispatch_input_no_tx(TickInput::Command(AppCommand::SetSplitRatio {
                        split_id,
                        ratio_bps: 5_000,
                    }));
                })
                .build(&tokens.kit)
        }
    }
}

fn build_unified_right_drawer(app: &DesktopApp, tokens: &EnvironmentTokens) -> El {
    let active_tab = app
        .app_state
        .shell_ui
        .right_drawer_tab
        .unwrap_or(RightDrawerTab::Sftp);
    let active_tunnels = app.app_state.port_forward.active_tunnel_count();

    let tab_btn = |tab: RightDrawerTab,
                   key: &'static str,
                   label: &'static str,
                   count: Option<usize>,
                   cmd: AppCommand| {
        let active = active_tab == tab;
        let mut r = row()
            .key(key)
            .role("tab")
            .label(label)
            .h(26.0)
            .px(8.0)
            .gap(5.0)
            .radius(5.0)
            .items_center()
            .fill(if active {
                tokens.active_bg
            } else {
                Color::TRANSPARENT
            })
            .hover_fill(tokens.hover_bg)
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                if app.app_state.shell_ui.right_drawer_tab != Some(tab) {
                    app.dispatch_input(TickInput::Command(cmd.clone()), tx);
                }
            })
            .child(
                text(label)
                    .font(TextStyle::new(11.5, if active { 600.0 } else { 400.0 }))
                    .color(if active {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_muted
                    }),
            );
        if let Some(c) = count.filter(|c| *c > 0) {
            r = r.child(
                el().px(4.5).py(1.0).radius(4.0).fill(tokens.ok_bg).child(
                    text(c.to_string())
                        .font(TextStyle::new(9.5, 600.0).mono())
                        .color(tokens.ok_fg),
                ),
            );
        }
        r
    };

    let drawer_header = col()
        .w_full()
        .child(
            row()
                .w_full()
                .h(36.0)
                .px(8.0)
                .gap(4.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(tab_btn(
                    RightDrawerTab::Sftp,
                    "vard-drawer-tab-sftp",
                    "SFTP",
                    None,
                    AppCommand::SftpTogglePanel,
                ))
                .child(tab_btn(
                    RightDrawerTab::Tunnels,
                    "vard-drawer-tab-tunnels",
                    "隧道",
                    Some(active_tunnels),
                    AppCommand::TunnelTogglePanel,
                ))
                .child(tab_btn(
                    RightDrawerTab::Snippets,
                    "vard-drawer-tab-snippets",
                    "片段",
                    None,
                    AppCommand::ToggleSnippetsPanel,
                ))
                .child(tab_btn(
                    RightDrawerTab::Fleet,
                    "vard-drawer-tab-fleet",
                    "批量执行",
                    Some(app.app_state.fleet_results.rows().len()),
                    AppCommand::ToggleFleetPanel,
                ))
                .child(tab_btn(
                    RightDrawerTab::AiAssistant,
                    crate::ai_assistant::AI_DRAWER_TAB_BTN_KEY,
                    "AI 助手",
                    None,
                    AppCommand::ToggleAiAssistantPanel,
                ))
                .child(spacer())
                .child(
                    el().key(RIGHT_DRAWER_CLOSE_BTN_KEY)
                        .role("button")
                        .label("关闭右侧工具抽屉")
                        .size(24.0, 24.0)
                        .radius(5.0)
                        .items_center()
                        .justify_center()
                        .hover_fill(tokens.hover_bg)
                        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                            app.close_right_drawer(tx);
                        })
                        .child(icon(&icons::CLOSE, 12.0).color(tokens.fg_muted)),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline));

    let body = match active_tab {
        RightDrawerTab::Sftp => {
            let sftp_ctx_cb: feature_sftp_browser::SftpContextHandler<DesktopApp> = Rc::new(
                |app: &mut DesktopApp,
                 target: SftpContextTarget,
                 [x, y]: [f32; 2],
                 _tx: &mut Tx| {
                    let summary = app
                        .app_state
                        .focused_pane_id()
                        .and_then(|pid| app.host.summary_for_pane(pid))
                        .or_else(|| app.host.active_summary());
                    let Some(host_id) = app
                        .app_state
                        .sftp
                        .active_host_id()
                        .or_else(|| summary.map(|s| s.host_id))
                    else {
                        return;
                    };
                    let summary_host_label = summary
                        .map(|s| s.host_label.clone())
                        .unwrap_or_else(|| "远程主机".to_owned());
                    let summary_env = summary.map(|s| s.environment).unwrap_or(Environment::Dev);
                    let items = match target {
                        SftpContextTarget::Entry(entry) => {
                            let is_dir = entry.kind == SftpEntryKind::Directory;
                            let is_symlink = entry.kind == SftpEntryKind::Symlink;
                            let mut v = Vec::new();
                            if is_symlink {
                                if let Some(dest_path) =
                                    feature_sftp_browser::SftpBrowserState::symlink_jump_destination(
                                        &entry,
                                    )
                                {
                                    v.push(ContextMenuEntry::Action {
                                        label: "跳转到目标位置".to_owned(),
                                        kbd: None,
                                        danger: false,
                                        disabled: false,
                                        action: ContextMenuAction::SftpJumpToSymlinkTarget {
                                            host_id,
                                            dest_path,
                                        },
                                    });
                                }
                            } else if is_dir {
                                v.push(ContextMenuEntry::Action {
                                    label: "进入目录".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpOpenDir {
                                        host_id,
                                        path: entry.path.clone(),
                                    },
                                });
                                v.push(ContextMenuEntry::Action {
                                    label: "将终端切换到此目录".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpCdInTerminal {
                                        host_id,
                                        remote_path: entry.path.clone(),
                                    },
                                });
                                v.push(ContextMenuEntry::Action {
                                    label: "下载目录到本地".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpDownload {
                                        host_id,
                                        remote_path: entry.path.clone(),
                                        is_dir: true,
                                    },
                                });
                                v.push(ContextMenuEntry::Action {
                                    label: "下载为 tar.gz 压缩包".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpArchiveDownload {
                                        host_id,
                                        remote_path: entry.path.clone(),
                                    },
                                });
                                v.push(ContextMenuEntry::Action {
                                    label: "增量同步本地目录...".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpSyncPreview {
                                        host_id,
                                        remote_path: entry.path.clone(),
                                        host_label: summary_host_label.clone(),
                                        is_prod: summary_env == Environment::Prod,
                                    },
                                });
                            } else {
                                v.push(ContextMenuEntry::Action {
                                    label: "安全编辑（Diff 预览）".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpSafeEdit {
                                        host_id,
                                        remote_path: entry.path.clone(),
                                    },
                                });
                                v.push(ContextMenuEntry::Action {
                                    label: "快速预览".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpQuickPreview {
                                        host_id,
                                        remote_path: entry.path.clone(),
                                    },
                                });
                                v.push(ContextMenuEntry::Action {
                                    label: "在终端中 tail -f 查看".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpTailFollow {
                                        host_id,
                                        remote_path: entry.path.clone(),
                                    },
                                });
                                v.push(ContextMenuEntry::Action {
                                    label: "下载到本地".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpDownload {
                                        host_id,
                                        remote_path: entry.path.clone(),
                                        is_dir: false,
                                    },
                                });
                            }
                            v.push(ContextMenuEntry::Action {
                                label: "复制路径".to_owned(),
                                kbd: None,
                                danger: false,
                                disabled: false,
                                action: ContextMenuAction::SftpCopyPath(entry.path.clone()),
                            });
                            if !is_symlink {
                                v.push(ContextMenuEntry::Action {
                                    label: "修改权限".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpOpenChmod(entry.path.clone()),
                                });
                            }
                            v.push(ContextMenuEntry::Action {
                                label: "重命名".to_owned(),
                                kbd: None,
                                danger: false,
                                disabled: false,
                                action: ContextMenuAction::SftpRename(entry.path.clone()),
                            });
                            let follow_cwd = app.app_state.sftp.follow_cwd();
                            v.push(ContextMenuEntry::Divider);
                            v.push(ContextMenuEntry::Action {
                                label: if follow_cwd {
                                    "✓ 同步终端路径".to_owned()
                                } else {
                                    "同步终端路径".to_owned()
                                },
                                kbd: None,
                                danger: false,
                                disabled: false,
                                action: ContextMenuAction::SftpToggleFollowCwd,
                            });
                            v.push(ContextMenuEntry::Divider);
                            v.push(ContextMenuEntry::Action {
                                label: "删除...".to_owned(),
                                kbd: None,
                                danger: true,
                                disabled: false,
                                action: ContextMenuAction::RequestDeleteSftp {
                                    host_id,
                                    path: entry.path,
                                    is_dir,
                                    host_label: summary_host_label.clone(),
                                    env: summary_env,
                                },
                            });
                            v
                        }
                        SftpContextTarget::EmptyViewport { current_path } => {
                            let show_hidden = app.app_state.sftp.show_hidden();
                            let follow_cwd = app.app_state.sftp.follow_cwd();
                            let display_path = if current_path == "." {
                                "~".to_owned()
                            } else {
                                current_path.clone()
                            };
                            vec![
                                ContextMenuEntry::Action {
                                    label: "新建目录...".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpNewDir,
                                },
                                ContextMenuEntry::Action {
                                    label: "复制当前路径".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpCopyPath(display_path),
                                },
                                ContextMenuEntry::Action {
                                    label: "将终端切换到当前目录".to_owned(),
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpCdInTerminal {
                                        host_id,
                                        remote_path: current_path,
                                    },
                                },
                                ContextMenuEntry::Divider,
                                ContextMenuEntry::Action {
                                    label: if follow_cwd {
                                        "✓ 同步终端路径".to_owned()
                                    } else {
                                        "同步终端路径".to_owned()
                                    },
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpToggleFollowCwd,
                                },
                                ContextMenuEntry::Action {
                                    label: if show_hidden {
                                        "隐藏以 . 开头的文件".to_owned()
                                    } else {
                                        "显示隐藏文件 / 文件夹".to_owned()
                                    },
                                    kbd: None,
                                    danger: false,
                                    disabled: false,
                                    action: ContextMenuAction::SftpToggleShowHidden,
                                },
                            ]
                        }
                    };
                    app.app_state.shell_ui.context_menu = Some(ContextMenuState { x, y, items });
                },
            );

            feature_sftp_browser::build_sftp_panel_with_context(
                app,
                tokens,
                |app: &DesktopApp| &app.app_state.sftp,
                |app: &mut DesktopApp| &mut app.app_state.sftp,
                |app: &mut DesktopApp, cmd: AppCommand, tx: &mut Tx| {
                    app.dispatch_input(TickInput::Command(cmd), tx);
                },
                Some(sftp_ctx_cb),
            )
        }
        RightDrawerTab::Tunnels => build_port_forward_panel(
            &app.app_state.port_forward,
            tokens,
            |app: &mut DesktopApp| &mut app.app_state.port_forward,
            |app: &mut DesktopApp, action: PortForwardAction, tx: &mut Tx| {
                app.dispatch_input(TickInput::PortForward(action), tx);
            },
        ),
        RightDrawerTab::Snippets => feature_snippets::build_snippets_panel(
            app,
            tokens,
            |a: &DesktopApp| &a.app_state.snippets,
            |a: &mut DesktopApp| &mut a.app_state.snippets,
            |a: &mut DesktopApp, action: SnippetsAction, tx: &mut Tx| {
                a.dispatch_input(TickInput::Snippets(action), tx);
            },
        ),
        RightDrawerTab::Fleet => fleet_view::build_fleet_results_panel(app, tokens),
        RightDrawerTab::AiAssistant => crate::ai_assistant::build_ai_assistant_panel(app, tokens),
    };

    col()
        .key(RIGHT_DRAWER_KEY)
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(tokens.chrome_bg)
        .child(drawer_header)
        .child(el().w_full().grow(1.0).min_h(0.0).child(body))
}

fn build_bottom_status_footer(app: &DesktopApp, tokens: &EnvironmentTokens) -> El {
    let main_pane_id = if app.app_state.focused_pane_id().is_some_and(|pid| {
        app.app_state
            .workspace_layout
            .detached_window_for_pane(pid)
            .is_some()
    }) {
        app.app_state
            .workspace_layout
            .main_focused_pane_id()
            .or_else(|| app.app_state.focused_pane_id())
    } else {
        app.app_state.focused_pane_id()
    };
    let summary = main_pane_id
        .and_then(|pid| app.host.summary_for_pane(pid))
        .or_else(|| app.host.active_summary());

    let active_panes = app
        .app_state
        .workspace_layout
        .active_tab()
        .map_or(0, |t| t.pane_ids().len());
    let active_tunnels = app.app_state.port_forward.active_tunnel_count();

    let (env_status_cue, transport_label, cwd_label, strict_guard, guard_env) =
        if let Some(summary) = summary {
            let env_badge = EnvironmentTokens::badge_for(summary.environment, tokens.dark);
            let cue = row()
                .key(ENV_STATUS_CUE_KEY)
                .role("status")
                .label(format!("Focused environment: {}", tokens.status_prompt))
                .gap(6.0)
                .items_center()
                .child(el().size(6.0, 6.0).radius(3.0).fill(env_badge.dot))
                .child(
                    text(summary.host_label.clone())
                        .font(TextStyle::new(10.5, 600.0).mono())
                        .color(tokens.terminal_fg),
                )
                .child(
                    el().px(4.5).py(1.0).radius(3.0).fill(env_badge.bg).child(
                        text(env_badge.label)
                            .font(TextStyle::new(9.0, 600.0).mono())
                            .color(env_badge.fg),
                    ),
                );
            let mux_ch = active_panes.max(1) + active_tunnels + 1;
            let strict = app.app_state.is_host_strict_danger_guard(summary.host_id)
                || summary.environment == Environment::Prod;
            (
                cue,
                format!("{mux_ch} 通道"),
                summary.cwd.as_deref().unwrap_or("~").to_owned(),
                strict,
                summary.environment,
            )
        } else {
            let cue = row()
                .key(ENV_STATUS_CUE_KEY)
                .role("status")
                .label("未连接")
                .gap(6.0)
                .items_center()
                .child(el().size(6.0, 6.0).radius(3.0).fill(tokens.fg_muted))
                .child(
                    text("未连接")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_secondary),
                );
            (
                cue,
                "空闲".to_owned(),
                String::new(),
                false,
                Environment::Dev,
            )
        };

    let transport_open = app.app_state.shell_ui.transport_popover_open;
    let transport_btn = row()
        .key(TRANSPORT_FOOTER_BTN_KEY)
        .role("button")
        .label("切换传输会话诊断")
        .px(6.0)
        .py(2.0)
        .gap(5.0)
        .radius(4.0)
        .items_center()
        .fill(if transport_open {
            tokens.active_bg
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, _tx: &mut Tx| {
            let next = !app.app_state.shell_ui.transport_popover_open;
            app.app_state.shell_ui.close_all_popovers();
            app.app_state.shell_ui.transport_popover_open = next;
        })
        .child(
            text(transport_label)
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(if transport_open {
                    tokens.terminal_fg
                } else {
                    tokens.fg_secondary
                }),
        );

    let cwd_text = text(cwd_label)
        .font(TextStyle::new(10.5, 400.0).mono())
        .color(tokens.fg_muted)
        .truncate()
        .shrink();

    let metrics_summary = feature_metrics_bar::build_metrics_footer_summary(
        &app.app_state.metrics_bar,
        tokens,
        TxHandler::new(|app: &mut DesktopApp, _tx: &mut Tx| {
            let next = !app.app_state.shell_ui.metrics_popover_open;
            app.app_state.shell_ui.close_all_popovers();
            app.app_state.shell_ui.metrics_popover_open = next;
        }),
    );

    let transfer_summary = feature_sftp_browser::build_transfer_footer_trigger(
        &app.app_state.sftp,
        app.app_state.shell_ui.transfer_popover_open,
        tokens,
        |app: &mut DesktopApp, _tx: &mut Tx| {
            let next = !app.app_state.shell_ui.transfer_popover_open;
            app.app_state.shell_ui.close_all_popovers();
            app.app_state.shell_ui.transfer_popover_open = next;
        },
    );

    let readonly_cue = main_pane_id.and_then(|pid| {
        if !app.app_state.is_pane_read_only_locked(pid) {
            return None;
        }
        let (cue_label, cue_color, cue_bg, cue_icon) =
            match app.app_state.pane_write_unlock_remaining(pid, app.last_now) {
                Some(secs) => (
                    format!("临时解锁 {:02}:{:02}", secs / 60, secs % 60),
                    tokens.warn_fg,
                    tokens.warn_bg,
                    &icons::LOCK_OPEN,
                ),
                None => (
                    "只读锁定".to_owned(),
                    tokens.err_fg,
                    tokens.err_bg,
                    &icons::LOCK,
                ),
            };
        Some(
            el().key(READONLY_STATUS_CUE_KEY)
                .role("status")
                .label(cue_label.clone())
                .px(6.0)
                .py(1.5)
                .radius(4.0)
                .gap(4.0)
                .items_center()
                .fill(cue_bg)
                .child(icon(cue_icon, 10.5).color(cue_color))
                .child(
                    text(cue_label)
                        .font(TextStyle::new(10.0, 600.0).mono())
                        .color(cue_color)
                        .single_line(),
                ),
        )
    });

    let guard_color = if guard_env == Environment::Prod {
        tokens.err_fg
    } else {
        tokens.fg_secondary
    };
    let guard_cue = row()
        .gap(4.0)
        .items_center()
        .child(icon(&icons::SHIELD, 11.5).color(guard_color))
        .child(
            text(if strict_guard {
                "严格防护"
            } else {
                "防护就绪"
            })
            .font(TextStyle::new(10.5, 500.0).mono())
            .color(guard_color),
        );

    let mut footer_row = row()
        .key(BOTTOM_FOOTER_KEY)
        .w_full()
        .h(26.0)
        .px(12.0)
        .gap(8.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .clip_soft(0.0)
        .child(env_status_cue)
        .child(v_divider(tokens, 12.0))
        .child(transport_btn)
        .child(v_divider(tokens, 12.0))
        .child(cwd_text)
        .child(spacer())
        .child(transfer_summary)
        .child(v_divider(tokens, 12.0))
        .child(metrics_summary);
    if let Some(cue) = readonly_cue {
        footer_row = footer_row.child(v_divider(tokens, 12.0)).child(cue);
    }
    let footer_row = footer_row
        .child(v_divider(tokens, 12.0))
        .child(audit_view::trigger(app, tokens))
        .child(v_divider(tokens, 12.0))
        .child(guard_cue);

    col()
        .key("vard-bottom-footer-shell")
        .w_full()
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(footer_row)
}

pub fn view(app: &DesktopApp, cx: &mut Cx<DesktopApp>) -> El {
    let root = view_inner(app, cx);
    if app.boot_health_confirm_pending
        && !app
            .first_live_frame_rendered
            .swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        app.host.wake_ui();
    }
    root
}

fn view_inner(app: &DesktopApp, cx: &mut Cx<DesktopApp>) -> El {
    let system_dark = cx.system_dark();
    let effective_dark = app.app_state.shell_ui.theme_mode.resolve(system_dark);
    let tokens_cow: Cow<'_, EnvironmentTokens> =
        if app.app_state.active_tokens.dark == effective_dark {
            Cow::Borrowed(&app.app_state.active_tokens)
        } else {
            Cow::Owned(EnvironmentTokens::for_environment(
                app.app_state.active_tokens.environment,
                effective_dark,
            ))
        };
    let tokens = tokens_cow.as_ref();
    cx.caption_color(tokens.fg_secondary);

    let paste_handler = PasteHandler::new(|app: &mut DesktopApp, text: &str, tx: &mut Tx| {
        app.dispatch_input(TickInput::Paste(text.to_owned()), tx);
    });

    if !app.app_state.vault_status.lock_state.is_unlocked() {
        return build_vault_lock_screen(app, cx, tokens).on_paste_handler(paste_handler);
    }

    let mut overlays = Vec::new();
    let tab_bar = build_workspace_tab_bar(app, cx, tokens, &mut overlays);

    let focused_summary = app
        .app_state
        .focused_pane_id()
        .and_then(|pid| app.host.summary_for_pane(pid))
        .or_else(|| app.host.active_summary());

    let active_content =
        if app.app_state.shell_ui.launch_mode || app.app_state.workspace_layout.tabs.is_empty() {
            let hosts = app.host.host_summaries();
            ui_overlays::build_launch_canvas(
                &hosts,
                &app.app_state.shell_ui.launch_input_edit,
                tokens,
                ui_overlays::LaunchCanvasCallbacks {
                    on_connect_host: |app: &mut DesktopApp, host_id, tx: &mut Tx| {
                        app.app_state.shell_ui.launch_mode = false;
                        app.dispatch_input(
                            TickInput::HostExplorer(HostExplorerAction::ActivateHost {
                                host_id,
                                target: OpenHostTarget::NewTab,
                            }),
                            tx,
                        );
                    },
                    on_new_host: |app: &mut DesktopApp, tx: &mut Tx| {
                        app.dispatch_input(
                            TickInput::HostExplorer(HostExplorerAction::OpenNewHostEditor {
                                group_id: None,
                            }),
                            tx,
                        );
                    },
                    on_open_palette: |app: &mut DesktopApp, tx: &mut Tx| {
                        app.dispatch_input(TickInput::Command(AppCommand::RequestQuickConnect), tx);
                    },
                    on_open_local_shell: |app: &mut DesktopApp, tx: &mut Tx| {
                        app.app_state.shell_ui.launch_mode = false;
                        app.dispatch_input(TickInput::Command(AppCommand::OpenLocalShellTab), tx);
                    },
                    on_open_adjacent: |app: &mut DesktopApp, _tx: &mut Tx| {
                        app.app_state.shell_ui.adjacent_session =
                            Some(crate::adjacent_session::AdjacentSessionModalState::new(
                                crate::adjacent_session::AdjacentSessionMode::Container,
                            ));
                    },
                },
            )
        } else {
            match app.app_state.workspace_layout.active_tab() {
                Some(tab) => {
                    let pane_ids = tab.pane_ids();
                    let is_split = pane_ids.len() > 1;
                    let pane_area = if let Some(zoomed_id) = app
                        .app_state
                        .shell_ui
                        .zoomed_pane
                        .filter(|pid| pane_ids.contains(pid))
                    {
                        build_pane_element(app, zoomed_id, is_split, tokens)
                    } else {
                        build_split_tree(app, &tab.root, is_split, tokens)
                    };
                    if app.app_state.is_tab_broadcast_active(tab.id) {
                        col()
                            .key("workspace-broadcast-shell")
                            .w_full()
                            .h_full()
                            .min_w(0.0)
                            .min_h(0.0)
                            .child(build_broadcast_banner(app, tab.id, &pane_ids, tokens))
                            .child(
                                el().w_full()
                                    .grow(1.0)
                                    .min_h(0.0)
                                    .min_w(0.0)
                                    .child(pane_area),
                            )
                    } else {
                        pane_area
                    }
                }
                None => el().key("empty-workspace").w_full().h_full(),
            }
        };

    let sidebar_callbacks = HostSidebarCallbacks {
        on_context_menu: Some(Rc::new(
            |app: &mut DesktopApp,
             target: HostTreeContextTarget,
             [x, y]: [f32; 2],
             _tx: &mut Tx| {
                let items = match target {
                    HostTreeContextTarget::Host(host) if host.source.is_plugin_provider() => vec![
                        ContextMenuEntry::Action {
                            label: "在新标签页连接".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::ConnectHost {
                                host_id: host.host_id,
                                in_split: false,
                            },
                        },
                        ContextMenuEntry::Action {
                            label: "在分屏窗格打开".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::ConnectHost {
                                host_id: host.host_id,
                                in_split: true,
                            },
                        },
                        ContextMenuEntry::Divider,
                        ContextMenuEntry::Action {
                            label: "导入到 Vault".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::PromoteProviderHostToVault(host.host_id),
                        },
                        ContextMenuEntry::Action {
                            label: "刷新主机清单".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::RefreshHostProviders,
                        },
                    ],
                    HostTreeContextTarget::Host(host) => vec![
                        ContextMenuEntry::Action {
                            label: "在新标签页连接".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::ConnectHost {
                                host_id: host.host_id,
                                in_split: false,
                            },
                        },
                        ContextMenuEntry::Action {
                            label: "在分屏窗格打开".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::ConnectHost {
                                host_id: host.host_id,
                                in_split: true,
                            },
                        },
                        ContextMenuEntry::Divider,
                        ContextMenuEntry::Action {
                            label: "编辑主机配置...".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::EditHost(host.host_id),
                        },
                        ContextMenuEntry::Divider,
                        ContextMenuEntry::Action {
                            label: "删除主机...".to_owned(),
                            kbd: None,
                            danger: true,
                            disabled: false,
                            action: ContextMenuAction::RequestDeleteHost {
                                host_id: host.host_id,
                                label: host.label,
                                endpoint: format!("{}:{}", host.hostname, host.port),
                                env: host.environment,
                            },
                        },
                    ],
                    HostTreeContextTarget::ProviderSection {
                        provider_id,
                        provider_name,
                        collapsed,
                        ..
                    } => vec![
                        ContextMenuEntry::Action {
                            label: if collapsed {
                                "展开主机清单".to_owned()
                            } else {
                                "折叠主机清单".to_owned()
                            },
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::ToggleProviderSection {
                                provider_id,
                                provider_name,
                            },
                        },
                        ContextMenuEntry::Action {
                            label: "刷新主机清单".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::RefreshHostProviders,
                        },
                    ],
                    HostTreeContextTarget::Group {
                        group_id,
                        name,
                        collapsed,
                        ..
                    } => vec![
                        ContextMenuEntry::Action {
                            label: if collapsed {
                                "展开分组".to_owned()
                            } else {
                                "折叠分组".to_owned()
                            },
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::ToggleGroup(group_id),
                        },
                        ContextMenuEntry::Action {
                            label: "在此分组下添加主机...".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::AddHostInGroup(group_id),
                        },
                        ContextMenuEntry::Divider,
                        ContextMenuEntry::Action {
                            label: "删除分组...".to_owned(),
                            kbd: None,
                            danger: true,
                            disabled: false,
                            action: ContextMenuAction::RequestDeleteGroup { group_id, name },
                        },
                    ],
                    HostTreeContextTarget::EmptyArea => vec![
                        ContextMenuEntry::Action {
                            label: "添加 SSH 连接...".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::AddHostRoot,
                        },
                        ContextMenuEntry::Action {
                            label: "新建主机分组...".to_owned(),
                            kbd: None,
                            danger: false,
                            disabled: false,
                            action: ContextMenuAction::NewGroup,
                        },
                    ],
                };
                app.app_state.shell_ui.context_menu = Some(ContextMenuState { x, y, items });
            },
        )),
        on_open_vard_conf_diag: Some(TxHandler::new(|app: &mut DesktopApp, _tx: &mut Tx| {
            app.app_state.shell_ui.close_all_popovers();
            app.app_state.shell_ui.ssh_diag_open = true;
        })),
        on_save_workspace_preset: Some(TxHandler::new(|app: &mut DesktopApp, _tx: &mut Tx| {
            app.app_state.shell_ui.close_all_popovers();
            let default_name = app
                .app_state
                .workspace_layout
                .active_tab()
                .map(|t| t.title.clone())
                .unwrap_or_else(|| "工作区预设".to_owned());
            let active_tab_hosts: Vec<app_kernel::HostId> = app
                .app_state
                .workspace_layout
                .active_tab()
                .map(|tab| {
                    tab.root
                        .pane_ids()
                        .into_iter()
                        .filter_map(|pid| app.host.pane_summary(pid).map(|s| s.host_id))
                        .collect()
                })
                .unwrap_or_default();
            let default_tunnels: Vec<app_kernel::TunnelId> = app
                .host
                .tunnel_specs()
                .into_iter()
                .filter(|spec| active_tab_hosts.contains(&spec.host_id))
                .map(|spec| spec.id)
                .collect();
            app.app_state.shell_ui.workspace_preset_modal = Some(
                ui_overlays::WorkspacePresetModalState::open_for(default_name, default_tunnels),
            );
        })),
    };

    let sidebar_el = build_host_sidebar_with_callbacks(
        &app.app_state.host_explorer,
        tokens,
        |app: &DesktopApp| &app.app_state.host_explorer,
        |app: &mut DesktopApp| &mut app.app_state.host_explorer,
        |app: &mut DesktopApp, action: HostExplorerAction, tx: &mut Tx| {
            app.dispatch_input(TickInput::HostExplorer(action), tx);
        },
        sidebar_callbacks,
    );

    let unified_drawer = build_unified_right_drawer(app, tokens);

    // Mount the Staging / Prod 25px caution strip inside the main terminal column (immediately
    // below the workspace top bar) rather than above `SplitView`, so switching between Dev and
    // Prod Tabs never shifts the Host Explorer sidebar vertically mid-click or mid-double-click.
    let mut main_pane = col()
        .key("vard-main-pane-column")
        .w_full()
        .h_full()
        .min_h(0.0);
    if let Some(env_warning_bar) = build_environment_warning_bar(app, tokens) {
        main_pane = main_pane.child(env_warning_bar);
    }
    let main_pane = main_pane.child(
        el().key("vard-active-content-slot")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .child(active_content),
    );

    let shell_main = SplitView::new(main_pane)
        .sidebar(
            &app.app_state.host_explorer.sidebar_pane,
            |app: &mut DesktopApp| &mut app.app_state.host_explorer.sidebar_pane,
            sidebar_el,
        )
        .inspector(
            &app.app_state.sftp_inspector,
            |app: &mut DesktopApp| &mut app.app_state.sftp_inspector,
            unified_drawer,
        )
        .hide_sidebar_toggle()
        .titlebar(false)
        .flat_main(true)
        .no_background()
        .build(&tokens.kit);

    let mut base = col()
        .key("vard-root")
        .w_full()
        .h_full()
        .fill(tokens.surface_bg)
        .on_layout(|app: &mut DesktopApp, [_x, _y, w, h]| {
            app.last_window_size = [w, h];
        })
        .on_pointer_move_local(|app: &mut DesktopApp, ev, _tx: &mut Tx| {
            app.last_pointer_pos = [ev.x, ev.y];
        });

    // Top-edge 2.0px / 2.5px environment isolation stripe (y = 0) for Staging / Prod.
    if let Some(stripe) = build_environment_warning_stripe(tokens) {
        base = base.child(stripe);
    }

    // 36px flush workspace top bar.
    base = base.child(tab_bar);

    let focused_host_id = app
        .app_state
        .focused_pane_id()
        .and_then(|pid| app.host.summary_for_pane(pid))
        .map(|s| s.host_id)
        .or_else(|| app.host.active_summary().map(|s| s.host_id));
    let focused_pane_showing_conn_canvas = app
        .app_state
        .focused_pane_id()
        .and_then(|pid| {
            app.host.summary_for_pane(pid).map(|summary| {
                (!app.host.has_scene_snapshot(pid)
                    || app.app_state.shell_ui.connection_stage.is_some())
                    && app.app_state.pane_shows_connection_canvas(pid, summary)
            })
        })
        .unwrap_or(false);

    let workspace_body = el()
        .key("vard-workspace-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(shell_main);

    let base = base
        .child(workspace_body)
        .child(build_bottom_status_footer(app, tokens));

    // Overlay layer 1: Floating Metrics Popover (anchored bottom-right above 26px footer).
    if app.app_state.shell_ui.metrics_popover_open {
        let overlay_motion = tokens.kit.motion.overlay;
        let metrics_card = feature_metrics_bar::build_metrics_popover(
            app,
            |a: &DesktopApp| &a.app_state.metrics_bar,
            |a: &mut DesktopApp| &mut a.app_state.metrics_bar,
            tokens,
            TxHandler::new(|app: &mut DesktopApp, tx: &mut Tx| {
                let next = !app.app_state.metrics_bar.is_enabled();
                app.dispatch_input(TickInput::Command(AppCommand::SetMetricsEnabled(next)), tx);
            }),
            Some(TxHandler::new(|app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.metrics_popover_open = false;
            })),
        )
        .transition(Transition::scale_anchor(0.96, Vec2::new(0.85, 1.0)))
        .motion(overlay_motion)
        .modal_tx(true, |app: &mut DesktopApp, _tx: &mut Tx| {
            app.app_state.shell_ui.metrics_popover_open = false;
        });

        overlays.push(
            col()
                .key("vard-metrics-popover-layer")
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .pb(34.0)
                .pr(12.0)
                .child(spacer())
                .child(row().w_full().child(spacer()).child(metrics_card)),
        );
    }

    // Overlay layer 1b: Floating SFTP Transfer Queue Popover (non-blocking, pinned bottom-right
    // above 26px footer; opens by default when transfers start and never blocks SFTP/terminal use).
    if app.app_state.shell_ui.transfer_popover_open {
        let overlay_motion = tokens.kit.motion.overlay;
        let transfer_card = feature_sftp_browser::build_transfer_popover(
            &app.app_state.sftp,
            tokens,
            |app: &mut DesktopApp, cmd, tx: &mut Tx| {
                app.dispatch_input(TickInput::Command(cmd), tx);
            },
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.transfer_popover_open = false;
            },
        )
        .pin(None, None, Some(12.0), Some(34.0))
        .transition(Transition::scale_anchor(0.96, Vec2::new(0.85, 1.0)))
        .motion(overlay_motion);

        overlays.push(transfer_card);
    }

    // Overlay layer 2: Transport Session Diagnostics Popover (anchored bottom-left).
    if app.app_state.shell_ui.transport_popover_open {
        let active_panes = app
            .app_state
            .workspace_layout
            .active_tab()
            .map_or(0, |t| t.pane_ids().len());
        let active_tunnels = app.app_state.port_forward.active_tunnel_count();
        let transport_host_label = focused_summary
            .map(|s| s.host_label.as_str())
            .unwrap_or("未连接");
        let transport_proxy_label = focused_summary
            .and_then(|s| {
                app.host
                    .host_summaries()
                    .into_iter()
                    .find(|h| h.host_id == s.host_id)
            })
            .map(|h| h.proxy.display_label())
            .unwrap_or_else(|| "直连".to_owned());
        ui_overlays::build_transport_popover(
            ui_overlays::TransportPopoverProps {
                host_label: transport_host_label,
                proxy_label: &transport_proxy_label,
                active_panes,
                active_tunnels,
                backpressure_drops: app.app_state.total_backpressure_drops(),
            },
            tokens,
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.transport_popover_open = false;
            },
            &mut overlays,
        );
    }

    // Overlay layer 3: Vault Popover (anchored top-right beneath Vault icon).
    if app.app_state.shell_ui.vault_popover_open {
        ui_overlays::build_vault_popover(
            &app.app_state.vault_status,
            tokens,
            |app: &mut DesktopApp, tx: &mut Tx| {
                let next = !app.app_state.vault_status.managed_export_enabled;
                app.dispatch_input(
                    TickInput::Command(AppCommand::SetManagedSshConfigExport { enabled: next }),
                    tx,
                );
            },
            |app: &mut DesktopApp, tx: &mut Tx| {
                app.app_state.shell_ui.vault_popover_open = false;
                app.app_state.shell_ui.vault_security.clear_form();
                app.app_state.shell_ui.settings_tab = SettingsTab::VaultSecurity;
                app.app_state.shell_ui.settings_open = true;
                app.dispatch_input(TickInput::Command(AppCommand::RefreshSshKeyManager), tx);
            },
            |app: &mut DesktopApp, tx: &mut Tx| {
                app.app_state.shell_ui.vault_popover_open = false;
                app.dispatch_input(TickInput::Command(AppCommand::LockVault), tx);
            },
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.vault_popover_open = false;
                app.app_state.shell_ui.ssh_diag_open = true;
            },
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.vault_popover_open = false;
            },
            &mut overlays,
        );
    }

    // Overlay layer 4: Terminal Link HoverCard.
    if !app.app_state.has_blocking_modal()
        && let Some(focused_pane_id) = app.app_state.focused_pane_id()
        && let Some(surface) = app.app_state.terminal(focused_pane_id)
    {
        let mut hover_overlays = Vec::new();
        let plugin_action_handlers = surface
            .plugin_hover_card()
            .map(|card| {
                card.actions
                    .iter()
                    .map(|act| {
                        let action_id = act.id.clone();
                        (
                            action_id.clone(),
                            TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
                                app.dispatch_input(
                                    TickInput::PanePluginHoverAction {
                                        pane_id: focused_pane_id,
                                        action_id: action_id.clone(),
                                    },
                                    tx,
                                );
                            }),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let hover_handlers = HoverCardHandlers {
            on_copy: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(
                    TickInput::PaneHoverLinkAction {
                        pane_id: focused_pane_id,
                        action: HoverLinkAction::CopyTarget,
                    },
                    tx,
                );
            })),
            on_open_url: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(
                    TickInput::PaneHoverLinkAction {
                        pane_id: focused_pane_id,
                        action: HoverLinkAction::OpenUrl,
                    },
                    tx,
                );
            })),
            on_insert_path: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(
                    TickInput::PaneHoverLinkAction {
                        pane_id: focused_pane_id,
                        action: HoverLinkAction::InsertPath,
                    },
                    tx,
                );
            })),
            plugin_action_handlers,
        };
        surface.build_hover_card_overlay(tokens, hover_handlers, &mut hover_overlays);
        for overlay in hover_overlays {
            let overlay =
                overlay.on_hover_change(move |app: &mut DesktopApp, over, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::PaneHoverCardHovered {
                            pane_id: focused_pane_id,
                            hovered: over,
                        },
                        tx,
                    );
                });
            overlays.push(overlay);
        }
    }

    // Overlay layer 4b: Terminal Selection AI Action Popover (`解释 / 修复` + `引入到右侧助手`).
    build_ai_selection_overlay(app, tokens, &mut overlays);

    // Overlay layer 5: Quick Connect (⌘K), Host Editor, SFTP DiffView.
    if !app.app_state.has_security_modal() {
        build_quick_connect_overlay(
            &app.app_state.host_explorer,
            tokens,
            |app: &mut DesktopApp| &mut app.app_state.host_explorer,
            |app: &mut DesktopApp, action: HostExplorerAction, tx: &mut Tx| {
                app.dispatch_input(TickInput::HostExplorer(action), tx);
            },
            &mut overlays,
        );
        build_host_editor_overlay(
            &app.app_state.host_explorer,
            tokens,
            |app: &mut DesktopApp| &mut app.app_state.host_explorer,
            |app: &mut DesktopApp, action: HostExplorerAction, tx: &mut Tx| {
                app.dispatch_input(TickInput::HostExplorer(action), tx);
            },
            &mut overlays,
        );
        feature_sftp_browser::build_sftp_diff_overlay(
            app,
            tokens,
            |app: &DesktopApp| &app.app_state.sftp,
            |app: &mut DesktopApp| &mut app.app_state.sftp,
            |app: &mut DesktopApp, cmd: AppCommand, tx: &mut Tx| {
                app.dispatch_input(TickInput::Command(cmd), tx);
            },
            &mut overlays,
        );
        feature_sftp_browser::build_sftp_chmod_overlay(
            app,
            tokens,
            |app: &DesktopApp| &app.app_state.sftp,
            |app: &mut DesktopApp| &mut app.app_state.sftp,
            |app: &mut DesktopApp, cmd: AppCommand, tx: &mut Tx| {
                app.dispatch_input(TickInput::Command(cmd), tx);
            },
            &mut overlays,
        );
        feature_sftp_browser::build_sftp_preview_overlay(
            app,
            tokens,
            |app: &DesktopApp| &app.app_state.sftp,
            |app: &mut DesktopApp| &mut app.app_state.sftp,
            &mut overlays,
        );
        feature_sftp_browser::build_sftp_sync_overlay(
            app,
            tokens,
            |app: &DesktopApp| &app.app_state.sftp,
            |app: &mut DesktopApp| &mut app.app_state.sftp,
            |app: &mut DesktopApp, cmd: AppCommand, tx: &mut Tx| {
                app.dispatch_input(TickInput::Command(cmd), tx);
            },
            &mut overlays,
        );
        if let Some(modal) = app.app_state.shell_ui.workspace_preset_modal.as_ref() {
            let tunnels = app.host.tunnel_specs();
            ui_overlays::build_workspace_preset_modal(modal, &tunnels, tokens, &mut overlays);
        }
    }

    // Overlay layer 6: Settings Modal & ~/.ssh/config Diagnostics Modal.
    if app.app_state.shell_ui.settings_open {
        let mut plugin_status = app.app_state.plugin_runtime.status_projection();
        plugin_status.host_providers = app.host.host_provider_statuses();
        let hosts = app.host.host_summaries();
        ui_overlays::build_settings_modal(
            ui_overlays::SettingsModalProps {
                active_tab: app.app_state.shell_ui.settings_tab,
                theme_mode: app.app_state.shell_ui.theme_mode,
                system_dark,
                terminal_appearance: &app.app_state.terminal_appearance,
                terminal_font_family_edit: &app.app_state.shell_ui.terminal_font_family_edit,
                command_alert_threshold_secs: app.host.command_alert_threshold_secs(),
                desktop_notify_on_command_finish: app.host.desktop_notify_on_command_finish(),
                osc52_clipboard_policy: app.host.osc52_clipboard_policy(),
                vault_status: &app.app_state.vault_status,
                vault_security: &app.app_state.shell_ui.vault_security,
                ssh_key_manager: &app.app_state.shell_ui.ssh_key_manager,
                hosts: &hosts,
                plugin_settings: app.app_state.plugin_runtime.settings(),
                plugin_status: &plugin_status,
                plugin_ui: &app.app_state.shell_ui.plugin_settings_ui,
                prod_auto_record_sessions: app.host.prod_auto_record_sessions(),
                prod_read_only_default: app.host.prod_read_only_default(),
                keybind_overrides: &app.app_state.keybind_overrides,
                keybinds_ui: &app.app_state.shell_ui.keybinds_ui,
                update_settings: &app.app_state.update_settings,
                update_status: &app.app_state.update_status,
                ai_settings: &app.app_state.shell_ui.ai_settings,
                ai_provider: &app.app_state.ai_provider,
            },
            ui_overlays::SettingsModalCallbacks {
                on_select_tab: |app: &mut DesktopApp, tab: SettingsTab, tx: &mut Tx| {
                    if app.app_state.shell_ui.settings_tab != tab {
                        app.app_state.shell_ui.vault_security.clear_form();
                        app.app_state.shell_ui.ssh_key_manager.clear_transient();
                        app.app_state.shell_ui.plugin_settings_ui.clear_transient();
                        app.app_state.shell_ui.keybinds_ui.clear_transient();
                        app.app_state.shell_ui.ai_settings.clear_transient();
                    }
                    app.app_state.shell_ui.settings_tab = tab;
                    if tab == SettingsTab::VaultSecurity {
                        app.dispatch_input(
                            TickInput::Command(AppCommand::RefreshSshKeyManager),
                            tx,
                        );
                    } else if tab == SettingsTab::Plugins {
                        let current_dir = app.host.session_log_dir().unwrap_or_default();
                        app.app_state
                            .shell_ui
                            .plugin_settings_ui
                            .session_log_dir_edit
                            .replace_text(&current_dir);
                    } else if tab == SettingsTab::AiAssistant {
                        app.app_state.shell_ui.ai_settings.hydrated = false;
                    }
                },
                on_select_theme: |app: &mut DesktopApp,
                                  mode: ThemeMode,
                                  sys_dark: bool,
                                  tx: &mut Tx| {
                    let prev_dark = app.app_state.shell_ui.theme_mode.resolve(sys_dark);
                    app.app_state.shell_ui.theme_mode = mode;
                    tx.set_color_scheme(mode.to_color_scheme());
                    app.step_tick(app.last_now, sys_dark);
                    if mode.resolve(sys_dark) != prev_dark {
                        tx.instant();
                    }
                },
                on_set_terminal_appearance:
                    |app: &mut DesktopApp,
                     settings: app_kernel::TerminalAppearanceSettings,
                     tx: &mut Tx| {
                        app.dispatch_input(
                            TickInput::Command(AppCommand::SetTerminalAppearance(settings)),
                            tx,
                        );
                    },
                on_set_command_alert_threshold:
                    |app: &mut DesktopApp, threshold_secs: u64, tx: &mut Tx| {
                        app.dispatch_input(
                            TickInput::Command(AppCommand::SetCommandAlertThreshold {
                                threshold_secs,
                            }),
                            tx,
                        );
                    },
                on_toggle_desktop_notify: |app: &mut DesktopApp, enabled: bool, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::SetDesktopNotifyOnCommandFinish { enabled }),
                        tx,
                    );
                },
                on_set_osc52_policy: |app: &mut DesktopApp,
                                      policy: app_kernel::Osc52ClipboardPolicy,
                                      tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::SetOsc52ClipboardPolicy(policy)),
                        tx,
                    );
                },
                on_toggle_sync_right_drawer: |app: &mut DesktopApp, enabled: bool, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::SetSyncRightDrawerAcrossTabs { enabled }),
                        tx,
                    );
                },
                on_plugin_command: |app: &mut DesktopApp, cmd: AppCommand, tx: &mut Tx| {
                    app.dispatch_input(TickInput::Command(cmd), tx);
                },
                on_install_plugin_archive: open_local_plugin_archive_picker,
                on_install_plugin_folder: open_local_plugin_folder_picker,
                on_open_plugin_trust_dialog: open_plugin_trust_dialog,
                on_request_uninstall_plugin: request_uninstall_plugin,
                on_update_command: |app: &mut DesktopApp, cmd: AppCommand, tx: &mut Tx| {
                    app.dispatch_input(TickInput::Command(cmd), tx);
                },
                on_submit_master_password: submit_settings_master_password,
                on_disable_master_password: disable_settings_master_password,
                on_select_auto_lock_timeout:
                    |app: &mut DesktopApp, timeout_secs: Option<u64>, tx: &mut Tx| {
                        app.dispatch_input(
                            TickInput::Command(AppCommand::SetVaultAutoLockTimeout {
                                timeout_secs,
                            }),
                            tx,
                        );
                    },
                on_open_backup_export: open_vault_backup_export_modal,
                on_open_backup_import: open_vault_backup_import_picker,
                on_open_client_import_xshell: open_client_import_xshell_picker,
                on_open_client_import_finalshell: open_client_import_finalshell_picker,
                on_refresh_ssh_key_manager: refresh_ssh_key_manager,
                on_generate_ed25519_key: submit_generate_ed25519_key,
                on_copy_ssh_public_key: copy_ssh_public_key,
                on_deploy_ssh_public_key: deploy_ssh_public_key,
                on_cycle_deploy_host: cycle_ssh_key_deploy_host,
                on_request_delete_known_host: request_delete_known_host,
                on_open_audit_view: |app: &mut DesktopApp, tx: &mut Tx| {
                    audit_view::open_viewer(app, audit_view::AuditViewTab::AuditLog);
                    tx.instant();
                },
                on_save_ai_settings: crate::ai_assistant::submit_ai_settings,
                on_close: |app: &mut DesktopApp, _tx: &mut Tx| {
                    app.app_state.shell_ui.close_settings();
                },
            },
            tokens,
            &mut overlays,
        );
    }

    // Overlay layer 6b: Encrypted Vault Backup Export / Import modal (above Settings).
    if app.app_state.shell_ui.client_import.is_open() {
        crate::client_import::build_client_import_modal(
            &app.app_state.shell_ui.client_import,
            tokens,
            |app: &mut DesktopApp, policy, tx: &mut Tx| {
                app.dispatch_input(
                    TickInput::ClientImport(crate::client_import::ClientImportInput::SetPolicy(
                        policy,
                    )),
                    tx,
                );
            },
            |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(
                    TickInput::ClientImport(crate::client_import::ClientImportInput::ConfirmApply),
                    tx,
                );
            },
            |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(
                    TickInput::ClientImport(crate::client_import::ClientImportInput::Cancel),
                    tx,
                );
            },
            &mut overlays,
        );
    }

    if app.app_state.shell_ui.vault_backup.is_open() {
        ui_overlays::build_vault_backup_modal(
            &app.app_state.shell_ui.vault_backup,
            tokens,
            pick_vault_backup_path,
            |app: &mut DesktopApp, mode: app_kernel::BackupImportMode, _tx: &mut Tx| {
                app.app_state.shell_ui.vault_backup.import_mode = mode;
                app.app_state.shell_ui.vault_backup.error = None;
            },
            submit_vault_backup_modal,
            |app: &mut DesktopApp, _tx: &mut Tx| {
                if !app.app_state.shell_ui.vault_backup.in_flight {
                    app.app_state.shell_ui.vault_backup.close();
                }
            },
            &mut overlays,
        );
    }

    // Overlay layer 6b3: Container Exec / Serial Session creation modal (non-security, below all
    // security overlays so background Auth/Danger/Fleet prompts always render on top).
    if app.app_state.shell_ui.adjacent_session.is_some() {
        crate::adjacent_session::build_adjacent_session_modal(app, tokens, &mut overlays);
    }

    // Overlay layer 6d: ~/.ssh/config Diagnostics modal.
    if app.app_state.shell_ui.ssh_diag_open {
        ui_overlays::build_ssh_diag_modal(
            &app.app_state.vault_status.ssh_config_diagnostics,
            app.app_state.vault_status.managed_export_enabled,
            tokens,
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.ssh_diag_open = false;
            },
            &mut overlays,
        );
    }

    // Overlay layer 6e: Audit Log & .cast Session Replay viewer.
    if app.app_state.audit_view.open && app.app_state.vault_status.lock_state.is_unlocked() {
        audit_view::build(app, tokens, &mut overlays);
    }

    // Overlay layer 7a: Capability & SHA-256 Trust Approval Dialog (security modal, above all
    // non-security modals and below AuthDialog / Fleet / Danger Guard).
    if let Some(trust_dialog) = app.app_state.shell_ui.plugin_trust_dialog.as_ref() {
        ui_overlays::build_plugin_trust_dialog(
            trust_dialog,
            tokens,
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.plugin_trust_dialog = None;
            },
            |app: &mut DesktopApp, tx: &mut Tx| {
                let Some(dialog) = app.app_state.shell_ui.plugin_trust_dialog.clone() else {
                    return;
                };
                app.dispatch_input(
                    TickInput::Command(AppCommand::ApprovePluginTrust {
                        plugin_id: dialog.plugin_id,
                        sha256: dialog.sha256,
                        capabilities: dialog.capabilities,
                    }),
                    tx,
                );
            },
            &mut overlays,
        );
    }

    // Overlay layer 7: Auth Dialog (TOFU / Host Key Mismatch / Password / Passphrase).
    if !app.app_state.danger_dialog.is_open() {
        let auth_host_label = app
            .app_state
            .auth_dialog
            .active_host_id()
            .map(|hid| app.host.resolve_host_label(hid))
            .unwrap_or_else(|| {
                app.host
                    .active_summary()
                    .map(|s| s.host_label.clone())
                    .unwrap_or_else(|| "SSH 主机".to_owned())
            });
        let auth_env = app
            .app_state
            .auth_dialog
            .active_host_id()
            .map(|hid| app.host.resolve_host_environment(hid))
            .unwrap_or_else(|| {
                app.host
                    .active_summary()
                    .map(|s| s.environment)
                    .unwrap_or(Environment::Dev)
            });
        let overlays_before_dialog = overlays.len();
        auth_dialog::build_auth_dialog(
            &app.app_state.auth_dialog,
            &auth_host_label,
            auth_env,
            tokens,
            |app: &mut DesktopApp| &mut app.app_state.auth_dialog,
            |app: &mut DesktopApp, action| {
                app.dispatch_input_no_tx(TickInput::AuthDialog(action));
            },
            &mut overlays,
        );
        if overlays.len() > overlays_before_dialog
            && let Some(container) = overlays.last_mut()
            && let Some(panel) = container.children.first_mut()
        {
            let owned = std::mem::replace(panel, el());
            *panel = owned.on_paste_handler(paste_handler.clone());
        }
    }

    // Overlay layer 7c: Fleet Batch Run Danger Guard pre-flight confirmation.
    if app.app_state.fleet_ui.pending_request.is_some() {
        fleet_view::build_fleet_confirm_overlay(app, tokens, &mut overlays);
    }

    // Overlay layer 8: Danger Guard Dialog (highest safety priority).
    danger_dialog::build_danger_dialog(
        &app.app_state.danger_dialog,
        tokens,
        |app: &mut DesktopApp, action| {
            app.dispatch_input_no_tx(TickInput::DangerDialog(action));
        },
        &mut overlays,
    );

    // Overlay layer 9: Pointer-anchored Context Menu.
    if let Some(menu) = app.app_state.shell_ui.context_menu.as_ref() {
        ui_overlays::build_context_menu_overlay(
            menu,
            app.last_window_size,
            tokens,
            |app: &mut DesktopApp, action, tx: &mut Tx| {
                app.execute_context_menu_action(action, tx);
            },
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.context_menu = None;
                app.app_state.shell_ui.context_menu_tab = None;
            },
            &mut overlays,
        );
    }

    // Overlay layer 10: Universal Secondary Delete Confirmation Modal.
    if let Some(confirm) = app.app_state.shell_ui.delete_confirm.as_ref() {
        ui_overlays::build_delete_confirm_overlay(
            confirm,
            tokens,
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.delete_confirm = None;
            },
            |app: &mut DesktopApp, tx: &mut Tx| {
                app.execute_pending_delete(tx);
            },
            &mut overlays,
        );
    }

    // Overlay layer 10b: Prod sync second-step strong delete confirmation.
    feature_sftp_browser::build_sftp_sync_delete_confirm_overlay(
        app,
        tokens,
        |app: &DesktopApp| &app.app_state.sftp,
        |app: &mut DesktopApp| &mut app.app_state.sftp,
        &mut overlays,
    );

    // Overlay layer 11: Safe Update Restart Confirmation Modal (above Settings).
    if let Some(restart_confirm) = app.app_state.shell_ui.update_restart_confirm.as_ref() {
        ui_overlays::build_update_restart_confirm_overlay(
            restart_confirm,
            tokens,
            |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(TickInput::CancelUpdateRestart, tx);
            },
            |app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(TickInput::ConfirmUpdateRestart, tx);
            },
            &mut overlays,
        );
    }

    // Overlay layer 12: Floating Bottom-Right Toast Stack (non-blocking; auto-dismissing except
    // Loading toasts which stay resident with a rotating Loader ring and transition in-place to
    // Success/Error on completion).
    build_toast_overlay(
        cx,
        &app.app_state,
        focused_host_id,
        focused_pane_showing_conn_canvas,
        tokens,
        &mut overlays,
    );

    let root = rune_kit::root(base, overlays);
    root.on_paste_handler(paste_handler)
}

#[inline(never)]
fn build_ai_selection_overlay(
    app: &DesktopApp,
    tokens: &EnvironmentTokens,
    overlays: &mut Vec<El>,
) {
    if app.app_state.has_blocking_modal() {
        return;
    }
    let Some(focused_pane_id) = app.app_state.focused_pane_id() else {
        return;
    };
    let Some(surface) = app.app_state.terminal(focused_pane_id) else {
        return;
    };
    if !surface.ai_popover_visible() {
        return;
    }
    let fill_command_handlers = surface
        .ai_popover_state()
        .commands
        .iter()
        .map(|command| {
            let command_text = command.clone();
            (
                command.clone(),
                TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::AiFillCommand {
                            pane_id: Some(focused_pane_id),
                            command: command_text.clone(),
                        }),
                        tx,
                    );
                }),
            )
        })
        .collect();
    let handlers = AiSelectionPopoverHandlers {
        on_explain: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::AiSelectionAction {
                    pane_id: focused_pane_id,
                    action: AiSelectionPopoverAction::Explain,
                },
                tx,
            );
        })),
        on_fix: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::AiSelectionAction {
                    pane_id: focused_pane_id,
                    action: AiSelectionPopoverAction::Fix,
                },
                tx,
            );
        })),
        on_attach: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::AiSelectionAction {
                    pane_id: focused_pane_id,
                    action: AiSelectionPopoverAction::AttachToAssistant,
                },
                tx,
            );
        })),
        on_close: Some(TxHandler::new(move |app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::AiSelectionAction {
                    pane_id: focused_pane_id,
                    action: AiSelectionPopoverAction::Close,
                },
                tx,
            );
        })),
        fill_command_handlers,
    };
    let mut popover_overlays = Vec::new();
    surface.build_ai_selection_popover_overlay(tokens, handlers, &mut popover_overlays);
    overlays.extend(popover_overlays);
}

pub(crate) fn build_environment_warning_stripe(tokens: &EnvironmentTokens) -> Option<El> {
    let theme_override = tokens.theme_override();
    let stripe_color = theme_override.warning_stripe_color?;
    Some(
        el().key(ENV_WARNING_STRIPE_KEY)
            .w_full()
            .h(theme_override.warning_stripe_height)
            .fill(stripe_color),
    )
}

fn build_environment_warning_bar(app: &DesktopApp, tokens: &EnvironmentTokens) -> Option<El> {
    let main_pane_id = if app.app_state.focused_pane_id().is_some_and(|pid| {
        app.app_state
            .workspace_layout
            .detached_window_for_pane(pid)
            .is_some()
    }) {
        app.app_state
            .workspace_layout
            .main_focused_pane_id()
            .or_else(|| app.app_state.focused_pane_id())
    } else {
        app.app_state.focused_pane_id()
    };
    build_environment_warning_bar_for_pane(app, main_pane_id, tokens)
}

pub(crate) fn build_environment_warning_bar_for_pane(
    app: &DesktopApp,
    pane_id: Option<PaneId>,
    tokens: &EnvironmentTokens,
) -> Option<El> {
    let theme_override = tokens.theme_override();
    let banner_text = theme_override.status_banner_text?;
    let focused_host = pane_id
        .and_then(|pid| app.host.summary_for_pane(pid))
        .map(|s| s.host_label.clone())
        .or_else(|| app.host.active_summary().map(|s| s.host_label.clone()))
        .unwrap_or_else(|| "未连接".to_owned());

    let badge = el()
        .key("vard-env-warning-badge")
        .px(5.5)
        .py(1.5)
        .radius(3.0)
        .fill(tokens.badge_bg)
        .child(
            text(tokens.badge_label)
                .font(TextStyle::new(9.5, 700.0).mono())
                .color(tokens.badge_fg),
        );

    let message = text(banner_text)
        .key("vard-env-warning-text")
        .font(TextStyle::new(11.0, 500.0))
        .color(theme_override.status_banner_fg)
        .truncate()
        .shrink();

    let host_cue = text(format!("当前聚焦：{focused_host}"))
        .font(TextStyle::new(10.5, 500.0).mono())
        .color(tokens.fg_secondary);

    Some(
        col()
            .key(ENV_WARNING_BAR_KEY)
            .role("status")
            .label(format!(
                "{} environment warning for {focused_host}",
                tokens.badge_label
            ))
            .w_full()
            .child(
                row()
                    .w_full()
                    .h(25.0)
                    .px(12.0)
                    .gap(8.0)
                    .items_center()
                    .fill(theme_override.status_banner_bg)
                    .child(badge)
                    .child(message)
                    .child(spacer())
                    .child(host_cue),
            )
            .child(
                el().w_full()
                    .h(1.0)
                    .fill(theme_override.status_banner_border),
            ),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_toast_card(
    key: &'static str,
    role: &'static str,
    a11y_label: String,
    badge_label: &str,
    message: String,
    accent: Color,
    border: Color,
    tone: crate::tick::ToastTone,
    extra_actions: Vec<El>,
    dismiss_btn: Option<El>,
    tokens: &EnvironmentTokens,
) -> El {
    let lead = match tone {
        crate::tick::ToastTone::Loading => Loader::new()
            .size(14.0)
            .color(accent)
            .essential(true)
            .build(&tokens.kit),
        crate::tick::ToastTone::Success => icon(&icons::CHECK_CIRCLE, 14.0).color(accent),
        crate::tick::ToastTone::Error => icon(&icons::ERROR_CIRCLE, 14.0).color(accent),
        crate::tick::ToastTone::Warning => icon(&icons::ALERT_TRIANGLE, 14.0).color(accent),
        crate::tick::ToastTone::Info => icon(&icons::INFO_CIRCLE, 14.0).color(accent),
    };

    let mut header = row()
        .w_full()
        .gap(7.0)
        .items_center()
        .child(lead)
        .child(
            el().px(5.5)
                .py(1.5)
                .radius(4.0)
                .fill(accent.alpha(0.16))
                .child(
                    text(badge_label.to_owned())
                        .font(TextStyle::new(9.5, 700.0).mono())
                        .color(accent)
                        .single_line(),
                ),
        )
        .child(spacer());

    for action in extra_actions {
        header = header.child(action);
    }
    if let Some(close) = dismiss_btn {
        header = header.child(close);
    }

    col()
        .key(key)
        .role(role)
        .label(a11y_label)
        .w_full()
        .px(12.0)
        .py(9.0)
        .gap(5.0)
        .radius(10.0)
        .fill(tokens.elevated_bg)
        .border(1.0, border)
        .clip_soft(10.0)
        .transition(Transition::opacity())
        .motion(tokens.kit.motion.overlay)
        .child(header)
        .child(
            text(message)
                .font(TextStyle::new(11.5, 400.0).lh(16.0))
                .color(tokens.terminal_fg)
                .w_full()
                .wrap(),
        )
}

fn toast_tone_colors(tone: crate::tick::ToastTone, tokens: &EnvironmentTokens) -> (Color, Color) {
    let dev = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
    match tone {
        crate::tick::ToastTone::Loading => (dev.dot, dev.dot.alpha(0.42)),
        crate::tick::ToastTone::Success => (tokens.ok_fg, tokens.ok_fg.alpha(0.38)),
        crate::tick::ToastTone::Error => (tokens.err_fg, tokens.err_fg.alpha(0.42)),
        crate::tick::ToastTone::Warning => (tokens.warn_fg, tokens.warn_fg.alpha(0.38)),
        crate::tick::ToastTone::Info => (dev.dot, tokens.border_strong),
    }
}

fn build_toast_overlay(
    cx: &Cx<DesktopApp>,
    state: &AppState,
    focused_host_id: Option<app_kernel::HostId>,
    focused_pane_showing_conn_canvas: bool,
    tokens: &EnvironmentTokens,
    overlays: &mut Vec<El>,
) {
    let mut toasts: Vec<El> = Vec::new();

    if let Some(status_toast) = build_status_toast(
        state,
        focused_host_id,
        focused_pane_showing_conn_canvas,
        tokens,
    ) {
        toasts.push(status_toast);
    }
    build_async_toasts(state, tokens, &mut toasts);
    if let Some(ergonomics_toast) = build_terminal_ergonomics_toast(state, tokens) {
        toasts.push(ergonomics_toast);
    }
    if let Some(rec_toast) = build_recording_toast(state, tokens) {
        toasts.push(rec_toast);
    }
    if let Some(ae_toast) = build_auto_expect_toast(state, tokens) {
        toasts.push(ae_toast);
    }

    if toasts.is_empty() {
        return;
    }

    let transfer_offset = if state.shell_ui.transfer_popover_open {
        cx.layout_size(feature_sftp_browser::SFTP_TRANSFER_POPOVER_KEY)
            .map(|sz| sz[1] + 10.0)
            .unwrap_or(168.0)
    } else {
        0.0
    };
    let bottom_pin = 34.0 + transfer_offset;

    let mut stack = col()
        .key(TOAST_REGION_KEY)
        .pin(None, None, Some(12.0), Some(bottom_pin))
        .w(340.0)
        .gap(8.0);
    for toast in toasts {
        stack = stack.child(toast);
    }
    overlays.push(stack);
}

fn build_async_toasts(state: &AppState, tokens: &EnvironmentTokens, out: &mut Vec<El>) {
    let mut has_updater_slot = false;
    let mut has_keygen_slot = false;
    let mut has_deploy_slot = false;

    for entry in &state.async_toasts {
        match entry.slot {
            crate::tick::ASYNC_TOAST_UPDATER_SLOT => has_updater_slot = true,
            crate::tick::ASYNC_TOAST_SSH_KEYGEN_SLOT => has_keygen_slot = true,
            crate::tick::ASYNC_TOAST_SSH_DEPLOY_SLOT => has_deploy_slot = true,
            _ => {}
        }
        let (accent, border) = toast_tone_colors(entry.tone, tokens);
        let dismiss_btn = if entry.tone == crate::tick::ToastTone::Loading {
            None
        } else {
            let slot = entry.slot;
            Some(
                el().key(format!("{}-dismiss", entry.key))
                    .role("button")
                    .label("关闭提示")
                    .size(20.0, 20.0)
                    .radius(4.0)
                    .items_center()
                    .justify_center()
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        app.app_state.dismiss_async_toast(slot);
                        tx.instant();
                    })
                    .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
            )
        };
        out.push(build_toast_card(
            entry.key,
            "status",
            format!("{} {}", entry.badge, entry.message),
            &entry.badge,
            entry.message.clone(),
            accent,
            border,
            entry.tone,
            Vec::new(),
            dismiss_btn,
            tokens,
        ));
    }

    // Fallback projection when in-flight flags are mutated directly (e.g. headless tests).
    if !has_updater_slot {
        let fallback_updater = if state.update_status.phase == app_kernel::UpdatePhase::Checking {
            Some(("检查更新", "正在检查最新版本...".to_owned()))
        } else if state.update_status.phase == app_kernel::UpdatePhase::Downloading {
            let msg = match state.update_status.total_bytes {
                Some(total) if total > 0 => {
                    let pct = ((state.update_status.downloaded_bytes as f64 / total as f64) * 100.0)
                        .clamp(0.0, 100.0)
                        .round() as u32;
                    format!("正在下载更新包（{pct}%）...")
                }
                _ => "正在下载更新包...".to_owned(),
            };
            Some(("下载更新", msg))
        } else if state.update_status.phase == app_kernel::UpdatePhase::Verifying {
            Some(("校验更新", "正在校验更新包完整性...".to_owned()))
        } else {
            None
        };
        if let Some((badge, message)) = fallback_updater {
            let (accent, border) = toast_tone_colors(crate::tick::ToastTone::Loading, tokens);
            out.push(build_toast_card(
                ASYNC_LOADING_TOAST_KEY,
                "status",
                format!("{badge} {message}"),
                badge,
                message,
                accent,
                border,
                crate::tick::ToastTone::Loading,
                Vec::new(),
                None,
                tokens,
            ));
        }
    }
    if !has_deploy_slot && state.shell_ui.ssh_key_manager.deploy_in_flight {
        let (accent, border) = toast_tone_colors(crate::tick::ToastTone::Loading, tokens);
        out.push(build_toast_card(
            crate::tick::ASYNC_TOAST_SSH_DEPLOY_KEY,
            "status",
            "部署公钥 正在向远端主机部署 SSH 公钥...".to_owned(),
            "部署公钥",
            "正在向远端主机部署 SSH 公钥...".to_owned(),
            accent,
            border,
            crate::tick::ToastTone::Loading,
            Vec::new(),
            None,
            tokens,
        ));
    }
    if !has_keygen_slot && state.shell_ui.ssh_key_manager.keygen_in_flight {
        let (accent, border) = toast_tone_colors(crate::tick::ToastTone::Loading, tokens);
        out.push(build_toast_card(
            crate::tick::ASYNC_TOAST_SSH_KEYGEN_KEY,
            "status",
            "生成密钥 正在生成 Ed25519 SSH 密钥对...".to_owned(),
            "生成密钥",
            "正在生成 Ed25519 SSH 密钥对...".to_owned(),
            accent,
            border,
            crate::tick::ToastTone::Loading,
            Vec::new(),
            None,
            tokens,
        ));
    }
}

fn build_status_toast(
    state: &AppState,
    focused_host_id: Option<app_kernel::HostId>,
    focused_pane_showing_conn_canvas: bool,
    tokens: &EnvironmentTokens,
) -> Option<El> {
    let mut parts: Vec<String> = Vec::new();
    let mut is_error = false;
    let mut is_reconnecting = false;
    let mut is_connecting = false;
    let mut show_manual_retry = false;

    if state.workspace_layout.tabs.is_empty()
        && state.last_transport_error.is_none()
        && state.total_backpressure_drops() == 0
        && state.status_toast_resolved.is_none()
    {
        return None;
    }

    let drops = state.total_backpressure_drops();
    match state.transport_state {
        TransportSessionState::Connected => {}
        TransportSessionState::Connecting => {
            if !focused_pane_showing_conn_canvas {
                parts.push("正在连接 SSH 主机...".to_owned());
                is_connecting = true;
            }
        }
        TransportSessionState::Disconnected => {
            if !focused_pane_showing_conn_canvas && !state.status_toast_dismissed {
                parts.push("连接已断开".to_owned());
                is_error = true;
                show_manual_retry = true;
            }
        }
        TransportSessionState::Reconnecting { attempt } => {
            parts.push(format!("正在自动重连（第 {attempt} 次尝试）..."));
            is_reconnecting = true;
            show_manual_retry = true;
        }
    }

    if !focused_pane_showing_conn_canvas
        && (!state.status_toast_dismissed || is_reconnecting || is_connecting)
        && let Some(err) = state.last_transport_error.as_deref()
    {
        parts.push(ssh_core::localize_ssh_error_message(err));
        if !is_reconnecting {
            is_error = true;
        }
    }

    if drops > 0 && !state.status_toast_dismissed {
        parts.push(format!("PTY 背压限流：已丢弃 {drops} 条"));
    }

    if parts.is_empty() {
        if let Some(resolved) = state.status_toast_resolved.as_ref() {
            let (accent, border) = toast_tone_colors(resolved.tone, tokens);
            let dismiss_btn = el()
                .key("vard-status-toast-dismiss-btn")
                .role("button")
                .label("关闭状态提示")
                .size(20.0, 20.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .hover_fill(tokens.hover_bg)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.status_toast_resolved = None;
                    tx.instant();
                })
                .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted));
            return Some(build_toast_card(
                STATUS_BANNER_KEY,
                "status",
                format!("{} {}", resolved.badge, resolved.message),
                &resolved.badge,
                resolved.message.clone(),
                accent,
                border,
                resolved.tone,
                Vec::new(),
                Some(dismiss_btn),
                tokens,
            ));
        }
        return None;
    }

    let dev = EnvironmentTokens::badge_for(Environment::Dev, tokens.dark);
    let (accent, border, badge_lbl, tone) = if is_reconnecting {
        (
            tokens.warn_fg,
            tokens.warn_fg.alpha(0.38),
            "断线重连",
            crate::tick::ToastTone::Loading,
        )
    } else if is_error {
        (
            tokens.err_fg,
            tokens.err_fg.alpha(0.42),
            "已断开",
            crate::tick::ToastTone::Error,
        )
    } else if is_connecting {
        (
            dev.dot,
            dev.dot.alpha(0.42),
            "连接中",
            crate::tick::ToastTone::Loading,
        )
    } else {
        (
            tokens.warn_fg,
            tokens.warn_fg.alpha(0.35),
            "流控提示",
            crate::tick::ToastTone::Warning,
        )
    };

    let mut actions = Vec::new();
    if show_manual_retry && let Some(host_id) = focused_host_id {
        let retry_btn = el()
            .key(RECONNECT_NOW_BUTTON_KEY)
            .role("button")
            .label("立即重连")
            .h(20.0)
            .px(8.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .fill(accent.alpha(0.16))
            .border(1.0, accent.alpha(0.45))
            .hover_fill(accent.alpha(0.24))
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                tx.instant();
                app.dispatch_input(
                    TickInput::Command(AppCommand::ReconnectHost { host_id }),
                    tx,
                );
            })
            .child(
                text("立即重连")
                    .font(TextStyle::new(10.0, 600.0))
                    .color(accent)
                    .single_line(),
            );
        actions.push(retry_btn);
    }

    let dismiss_btn = if tone == crate::tick::ToastTone::Loading {
        None
    } else {
        Some(
            el().key("vard-status-toast-dismiss-btn")
                .role("button")
                .label("关闭状态提示")
                .size(20.0, 20.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .hover_fill(tokens.hover_bg)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.status_toast_dismissed = true;
                    app.app_state.status_toast_non_loading_since = None;
                    tx.instant();
                })
                .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
        )
    };

    let msg = parts.join(" · ");
    Some(build_toast_card(
        STATUS_BANNER_KEY,
        "status",
        format!("{badge_lbl} {msg}"),
        badge_lbl,
        msg,
        accent,
        border,
        tone,
        actions,
        dismiss_btn,
        tokens,
    ))
}

fn build_auto_expect_toast(state: &AppState, tokens: &EnvironmentTokens) -> Option<El> {
    let notice = state.auto_expect_notice.as_ref()?;
    let (badge_label, tone, accent, border) = if notice.rate_limited {
        (
            "自动应答限流",
            crate::tick::ToastTone::Warning,
            tokens.warn_fg,
            tokens.warn_fg.alpha(0.38),
        )
    } else {
        (
            "自动应答",
            crate::tick::ToastTone::Success,
            tokens.ok_fg,
            tokens.ok_fg.alpha(0.35),
        )
    };

    let dismiss_btn = el()
        .key(AUTO_EXPECT_DISMISS_BTN_KEY)
        .role("button")
        .label("关闭自动应答提示")
        .size(20.0, 20.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            tx.instant();
            app.dispatch_input(TickInput::Command(AppCommand::DismissAutoExpectNotice), tx);
        })
        .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted));

    let msg = format!(
        "窗格 #{} [{}]: {}",
        notice.pane_id.0, notice.rule_id, notice.summary
    );
    Some(build_toast_card(
        AUTO_EXPECT_NOTICE_KEY,
        "status",
        format!("Auto-Expect notice: {}", notice.summary),
        badge_label,
        msg,
        accent,
        border,
        tone,
        Vec::new(),
        Some(dismiss_btn),
        tokens,
    ))
}

fn build_recording_toast(state: &AppState, tokens: &EnvironmentTokens) -> Option<El> {
    let toast = state.shell_ui.recording_toast.as_ref()?;
    let (badge_label, summary_prefix, path, copied, tone, accent, border) = match toast {
        ui_overlays::RecordingToastState::Started { path, copied, .. } => (
            "正在录制",
            "会话录像写入中：",
            path.clone(),
            *copied,
            crate::tick::ToastTone::Info,
            tokens.err_fg,
            Color::srgb(0xEF4444).alpha(0.38),
        ),
        ui_overlays::RecordingToastState::Stopped { path, copied, .. } => (
            "录制已保存",
            "会话录像已保存至：",
            path.clone(),
            *copied,
            crate::tick::ToastTone::Success,
            tokens.ok_fg,
            tokens.ok_fg.alpha(0.35),
        ),
    };

    let copy_path = path.clone();
    let copy_btn = el()
        .key(ui_overlays::RECORDING_NOTICE_COPY_BTN_KEY)
        .role("button")
        .label("复制录像文件路径")
        .h(20.0)
        .px(7.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_strong)
        .hover_fill(tokens.hover_bg)
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            tx.copy(copy_path.clone());
            if let Some(
                ui_overlays::RecordingToastState::Started { copied, .. }
                | ui_overlays::RecordingToastState::Stopped { copied, .. },
            ) = app.app_state.shell_ui.recording_toast.as_mut()
            {
                *copied = true;
            }
            tx.instant();
        })
        .child(
            text(if copied {
                "已复制路径"
            } else {
                "复制路径"
            })
            .font(TextStyle::new(10.0, 600.0))
            .color(tokens.terminal_fg)
            .single_line(),
        );

    let dismiss_btn = el()
        .key(ui_overlays::RECORDING_NOTICE_DISMISS_BTN_KEY)
        .role("button")
        .label("关闭录制提示")
        .size(20.0, 20.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.app_state.shell_ui.recording_toast = None;
            tx.instant();
        })
        .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted));

    Some(build_toast_card(
        ui_overlays::RECORDING_NOTICE_BANNER_KEY,
        "status",
        format!("{badge_label} {path}"),
        badge_label,
        format!("{summary_prefix}{path}"),
        accent,
        border,
        tone,
        vec![copy_btn],
        Some(dismiss_btn),
        tokens,
    ))
}

fn build_terminal_ergonomics_toast(state: &AppState, tokens: &EnvironmentTokens) -> Option<El> {
    let notice = state.terminal_notice.as_ref()?;
    let tone = match notice.tone {
        crate::tick::TerminalNoticeTone::Info => crate::tick::ToastTone::Info,
        crate::tick::TerminalNoticeTone::Success => crate::tick::ToastTone::Success,
        crate::tick::TerminalNoticeTone::Error => crate::tick::ToastTone::Error,
        crate::tick::TerminalNoticeTone::Loading => crate::tick::ToastTone::Loading,
        crate::tick::TerminalNoticeTone::Consent | crate::tick::TerminalNoticeTone::Warning => {
            crate::tick::ToastTone::Warning
        }
    };
    let (accent, border) = toast_tone_colors(tone, tokens);

    let dismiss_btn = if tone == crate::tick::ToastTone::Loading {
        None
    } else {
        Some(
            el().key(ui_overlays::TERMINAL_ERGONOMICS_NOTICE_DISMISS_BTN_KEY)
                .role("button")
                .label("关闭终端提示")
                .size(20.0, 20.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .hover_fill(tokens.hover_bg)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::DismissTerminalErgonomicsNotice),
                        tx,
                    );
                    tx.instant();
                })
                .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
        )
    };

    let mut actions = Vec::new();
    if let Some(request_id) = state.osc52_consent_id() {
        actions.push(
            el().key("vard-osc52-read-approve-btn")
                .role("button")
                .label("允许一次性读取剪贴板")
                .h(20.0)
                .px(8.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::ApproveOsc52ClipboardRead { request_id }),
                        tx,
                    );
                    tx.instant();
                })
                .child(
                    text("允许一次")
                        .font(TextStyle::new(10.0, 600.0))
                        .color(accent)
                        .single_line(),
                ),
        );
    }

    Some(build_toast_card(
        ui_overlays::TERMINAL_ERGONOMICS_NOTICE_BANNER_KEY,
        "status",
        format!("{} {}", notice.badge, notice.message),
        &notice.badge,
        notice.message.clone(),
        accent,
        border,
        tone,
        actions,
        dismiss_btn,
        tokens,
    ))
}

fn translate_rune_mods(mods: Mods) -> TerminalModifiers {
    TerminalModifiers {
        ctrl: mods.ctrl,
        alt: mods.alt,
        shift: mods.shift,
        super_key: mods.logo,
    }
}

fn translate_pointer_button(button: PointerButton) -> Option<MouseButton> {
    match button {
        PointerButton::Primary => Some(MouseButton::Left),
        PointerButton::Middle => Some(MouseButton::Middle),
        PointerButton::Secondary => Some(MouseButton::Right),
        _ => None,
    }
}

fn submit_settings_master_password(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.shell_ui.vault_security.in_flight {
        return;
    }
    let new_pw = app
        .app_state
        .shell_ui
        .vault_security
        .new_password_edit
        .text
        .clone();
    let confirm_pw = app
        .app_state
        .shell_ui
        .vault_security
        .confirm_password_edit
        .text
        .clone();
    if let Err(msg) = ui_overlays::validate_master_password(&new_pw, &confirm_pw) {
        app.app_state.shell_ui.vault_security.validation_error = Some(msg.to_owned());
        app.app_state.shell_ui.vault_security.status_notice = None;
        return;
    }
    app.app_state.shell_ui.vault_security.clear_form();
    app.dispatch_input(
        TickInput::Command(AppCommand::SwitchVaultToArgon2 {
            password: app_kernel::RedactedString::new(new_pw),
        }),
        tx,
    );
}

fn disable_settings_master_password(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.shell_ui.vault_security.in_flight {
        return;
    }
    app.app_state.shell_ui.vault_security.clear_form();
    app.dispatch_input(TickInput::Command(AppCommand::SwitchVaultToKeyring), tx);
}

fn refresh_ssh_key_manager(app: &mut DesktopApp, tx: &mut Tx) {
    app.app_state.shell_ui.ssh_key_manager.key_error = None;
    app.app_state.shell_ui.ssh_key_manager.known_hosts_error = None;
    app.dispatch_input(TickInput::Command(AppCommand::RefreshSshKeyManager), tx);
}

fn submit_generate_ed25519_key(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.shell_ui.ssh_key_manager.keygen_in_flight {
        return;
    }
    let filename = app
        .app_state
        .shell_ui
        .ssh_key_manager
        .key_filename_edit
        .text
        .trim()
        .to_owned();
    let filename = if filename.is_empty() {
        "id_ed25519_vard".to_owned()
    } else {
        filename
    };
    let comment = {
        let c = app
            .app_state
            .shell_ui
            .ssh_key_manager
            .key_comment_edit
            .text
            .trim()
            .to_owned();
        (!c.is_empty()).then_some(c)
    };
    let passphrase = {
        let p = app
            .app_state
            .shell_ui
            .ssh_key_manager
            .key_passphrase_edit
            .text
            .clone();
        (!p.is_empty()).then(|| app_kernel::RedactedString::new(p))
    };
    app.app_state
        .shell_ui
        .ssh_key_manager
        .clear_sensitive_inputs();
    app.app_state.shell_ui.ssh_key_manager.key_notice = None;
    app.app_state.shell_ui.ssh_key_manager.key_error = None;
    app.dispatch_input(
        TickInput::Command(AppCommand::GenerateEd25519Key {
            filename,
            comment,
            passphrase,
        }),
        tx,
    );
}

fn copy_ssh_public_key(
    app: &mut DesktopApp,
    key_name: String,
    public_key_openssh: String,
    tx: &mut Tx,
) {
    tx.copy(public_key_openssh);
    app.app_state.shell_ui.ssh_key_manager.key_error = None;
    app.app_state.shell_ui.ssh_key_manager.key_notice =
        Some(format!("已复制公钥「{key_name}」到剪贴板。"));
}

fn deploy_ssh_public_key(
    app: &mut DesktopApp,
    host_id: app_kernel::HostId,
    public_key_openssh: String,
    tx: &mut Tx,
) {
    if app.app_state.shell_ui.ssh_key_manager.deploy_in_flight {
        return;
    }
    app.app_state.shell_ui.ssh_key_manager.key_notice = None;
    app.app_state.shell_ui.ssh_key_manager.key_error = None;
    app.dispatch_input(
        TickInput::Command(AppCommand::DeployPublicKeyToHost {
            host_id,
            public_key_openssh,
        }),
        tx,
    );
}

fn cycle_ssh_key_deploy_host(app: &mut DesktopApp, _tx: &mut Tx) {
    let hosts = app.host.host_summaries();
    if hosts.is_empty() {
        app.app_state
            .shell_ui
            .ssh_key_manager
            .selected_deploy_host_id = None;
        return;
    }
    let next_idx = app
        .app_state
        .shell_ui
        .ssh_key_manager
        .selected_deploy_host_id
        .and_then(|id| hosts.iter().position(|h| h.host_id == id))
        .map(|idx| (idx + 1) % hosts.len())
        .unwrap_or(0);
    app.app_state
        .shell_ui
        .ssh_key_manager
        .selected_deploy_host_id = Some(hosts[next_idx].host_id);
}

fn request_delete_known_host(
    app: &mut DesktopApp,
    line_number: usize,
    host_pattern: String,
    fingerprint: String,
    is_hashed: bool,
    tx: &mut Tx,
) {
    tx.instant();
    app.app_state.shell_ui.delete_confirm = Some(ui_overlays::known_host_delete_confirm_state(
        line_number,
        host_pattern,
        fingerprint,
        is_hashed,
    ));
}

fn open_local_plugin_archive_picker(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.shell_ui.plugin_settings_ui.install_in_flight
        || app
            .app_state
            .shell_ui
            .plugin_settings_ui
            .uninstall_in_flight
    {
        return;
    }
    app.app_state.shell_ui.plugin_settings_ui.manager_error = None;
    app.app_state.shell_ui.plugin_settings_ui.manager_notice = None;
    let options = rune::FileDialogOptions {
        title: "选择本地插件包（.zip 或 plugin.json）".to_owned(),
        ..Default::default()
    }
    .filter("Vard 插件包", &["zip", "json"])
    .add_to_recent(false);
    tx.open_file::<DesktopApp>(options, |app: &mut DesktopApp, result, tx| match result {
        Ok(Some(path)) => {
            if app.app_state.vault_status.lock_state.is_unlocked() {
                app.dispatch_input(
                    TickInput::Command(AppCommand::InstallLocalPlugin { source_path: path }),
                    tx,
                );
            }
        }
        Ok(None) => {}
        Err(_) => {
            if app.app_state.vault_status.lock_state.is_unlocked() {
                app.app_state.shell_ui.plugin_settings_ui.manager_error =
                    Some("无法打开文件选择框，请稍后重试。".to_owned());
            }
        }
    });
}

fn open_local_plugin_folder_picker(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.shell_ui.plugin_settings_ui.install_in_flight
        || app
            .app_state
            .shell_ui
            .plugin_settings_ui
            .uninstall_in_flight
    {
        return;
    }
    app.app_state.shell_ui.plugin_settings_ui.manager_error = None;
    app.app_state.shell_ui.plugin_settings_ui.manager_notice = None;
    let options = rune::FileDialogOptions {
        title: "选择本地插件目录（包含 plugin.json）".to_owned(),
        ..Default::default()
    }
    .add_to_recent(false);
    tx.open_folder::<DesktopApp>(options, |app: &mut DesktopApp, result, tx| match result {
        Ok(Some(path)) => {
            if app.app_state.vault_status.lock_state.is_unlocked() {
                app.dispatch_input(
                    TickInput::Command(AppCommand::InstallLocalPlugin { source_path: path }),
                    tx,
                );
            }
        }
        Ok(None) => {}
        Err(_) => {
            if app.app_state.vault_status.lock_state.is_unlocked() {
                app.app_state.shell_ui.plugin_settings_ui.manager_error =
                    Some("无法打开目录选择框，请稍后重试。".to_owned());
            }
        }
    });
}

fn open_plugin_trust_dialog(
    app: &mut DesktopApp,
    dialog: ui_overlays::PluginTrustDialogState,
    tx: &mut Tx,
) {
    tx.instant();
    app.app_state.shell_ui.plugin_trust_dialog = Some(dialog);
}

fn request_uninstall_plugin(
    app: &mut DesktopApp,
    plugin_id: String,
    plugin_name: String,
    root_dir_display: String,
    tx: &mut Tx,
) {
    tx.instant();
    app.app_state.shell_ui.delete_confirm = Some(ui_overlays::plugin_uninstall_confirm_state(
        plugin_id,
        plugin_name,
        root_dir_display,
    ));
}

pub(crate) fn build_broadcast_banner(
    app: &DesktopApp,
    tab_id: TabId,
    pane_ids: &[PaneId],
    tokens: &EnvironmentTokens,
) -> El {
    let selected = app.app_state.broadcast_targets_for_tab(tab_id);
    let has_prod = selected.iter().any(|pid| {
        app.host
            .summary_for_pane(*pid)
            .is_some_and(|s| s.environment == Environment::Prod)
    });
    let (banner_bg, banner_border, banner_fg, title_text) = if has_prod {
        (
            tokens.err_bg,
            Color::srgb(0xEF4444).alpha(0.55),
            tokens.err_fg,
            format!(
                "生产环境广播警告 · 已选中 {}/{} 个窗格",
                selected.len(),
                pane_ids.len()
            ),
        )
    } else {
        (
            tokens.switch_on_bg.alpha(0.14),
            tokens.switch_on_bg.alpha(0.45),
            tokens.switch_on_bg,
            format!(
                "多窗格广播输入 · 已选中 {}/{} 个窗格",
                selected.len(),
                pane_ids.len()
            ),
        )
    };

    let mut chips = row().gap(5.0).items_center().grow(1.0).min_w(0.0);
    for &pid in pane_ids {
        let is_selected = selected.contains(&pid);
        let summary = app.host.summary_for_pane(pid);
        let host_label = summary.map(|s| s.host_label.as_str()).unwrap_or("窗格");
        let is_prod_pane = summary.is_some_and(|s| s.environment == Environment::Prod);
        let chip_label = if is_selected {
            if is_prod_pane {
                format!("✓ [prod] {host_label}")
            } else {
                format!("✓ {host_label}")
            }
        } else {
            host_label.to_owned()
        };
        chips = chips.child(
            el().key(ui_overlays::broadcast_pane_chip_key(pid))
                .role("button")
                .label(format!("切换广播目标 {host_label}"))
                .h(22.0)
                .px(7.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(if is_selected {
                    if is_prod_pane {
                        Color::srgb(0xEF4444).alpha(0.24)
                    } else {
                        tokens.active_bg
                    }
                } else {
                    tokens.chrome_bg
                })
                .border(
                    1.0,
                    if is_selected && is_prod_pane {
                        Color::srgb(0xEF4444).alpha(0.6)
                    } else {
                        tokens.border_strong
                    },
                )
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::SetBroadcastPaneTarget {
                            pane_id: pid,
                            enabled: !is_selected,
                        }),
                        tx,
                    );
                    tx.instant();
                })
                .child(
                    text(chip_label)
                        .font(TextStyle::new(10.5, if is_selected { 600.0 } else { 400.0 }).mono())
                        .color(if is_selected && is_prod_pane {
                            tokens.err_fg
                        } else if is_selected {
                            tokens.terminal_fg
                        } else {
                            tokens.fg_muted
                        })
                        .single_line(),
                ),
        );
    }

    row()
        .key(ui_overlays::BROADCAST_BANNER_KEY)
        .w_full()
        .h(32.0)
        .px(10.0)
        .gap(8.0)
        .items_center()
        .fill(banner_bg)
        .border(1.0, banner_border)
        .child(
            text(title_text)
                .font(TextStyle::new(11.0, 600.0))
                .color(banner_fg)
                .single_line(),
        )
        .child(chips)
        .child(
            el().key(ui_overlays::BROADCAST_SELECT_ALL_BTN_KEY)
                .role("button")
                .label("广播全选")
                .h(22.0)
                .px(8.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(
                        TickInput::Command(AppCommand::SetBroadcastAllPanesInTab { enabled: true }),
                        tx,
                    );
                    tx.instant();
                })
                .child(
                    text("全选")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        )
        .child(
            el().key(ui_overlays::BROADCAST_EXIT_BTN_KEY)
                .role("button")
                .label("退出广播")
                .h(22.0)
                .px(8.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.dispatch_input(TickInput::Command(AppCommand::ToggleTabBroadcast), tx);
                    tx.instant();
                })
                .child(
                    text("退出广播")
                        .font(TextStyle::new(10.5, 600.0))
                        .color(banner_fg)
                        .single_line(),
                ),
        )
}

fn open_vault_backup_export_modal(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.shell_ui.vault_backup.in_flight
        || !app.app_state.vault_status.lock_state.is_unlocked()
    {
        return;
    }
    app.app_state.shell_ui.vault_security.backup_error = None;
    app.app_state.shell_ui.vault_security.backup_notice = None;
    app.app_state.shell_ui.vault_backup.open_export();
    tx.focus_when_shown_in(ui_overlays::VAULT_BACKUP_PASSWORD_KEY, "input", false);
}

fn open_client_import_xshell_picker(app: &mut DesktopApp, tx: &mut Tx) {
    open_client_import_folder_picker(app, tx, vault_core::ClientImportSource::Xshell);
}

fn open_client_import_finalshell_picker(app: &mut DesktopApp, tx: &mut Tx) {
    open_client_import_folder_picker(app, tx, vault_core::ClientImportSource::FinalShell);
}

fn open_client_import_folder_picker(
    app: &mut DesktopApp,
    tx: &mut Tx,
    source: vault_core::ClientImportSource,
) {
    if !app.app_state.vault_status.lock_state.is_unlocked() {
        return;
    }
    let title = match source {
        vault_core::ClientImportSource::Xshell => "选择 Xshell 会话目录（包含 .xsh 文件）",
        vault_core::ClientImportSource::FinalShell => {
            "选择 FinalShell 连接目录（包含 conn 文件夹）"
        }
    };
    let options = rune::FileDialogOptions {
        title: title.to_owned(),
        ..Default::default()
    }
    .add_to_recent(false);
    tx.open_folder::<DesktopApp>(
        options,
        move |app: &mut DesktopApp, result, tx| match result {
            Ok(Some(path)) => {
                app.dispatch_input(
                    TickInput::ClientImport(crate::client_import::ClientImportInput::StartParse {
                        source,
                        root_dir: path,
                    }),
                    tx,
                );
            }
            Ok(None) => {}
            Err(_) => {
                if app.app_state.vault_status.lock_state.is_unlocked() {
                    app.app_state.shell_ui.client_import.error =
                        Some("无法打开目录选择器，请稍后重试。".to_owned());
                    app.app_state.shell_ui.client_import.open = true;
                    tx.instant();
                }
            }
        },
    );
}

fn open_vault_backup_import_picker(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.shell_ui.vault_backup.in_flight
        || !app.app_state.vault_status.lock_state.is_unlocked()
    {
        return;
    }
    app.app_state.shell_ui.vault_security.backup_error = None;
    app.app_state.shell_ui.vault_security.backup_notice = None;
    let options = rune::FileDialogOptions {
        title: "选择加密备份文件".to_owned(),
        ..Default::default()
    }
    .filter("Vard 加密备份", &["bak"])
    .add_to_recent(false);
    tx.open_file::<DesktopApp>(options, |app: &mut DesktopApp, result, tx| match result {
        Ok(Some(path)) => {
            if app.app_state.vault_status.lock_state.is_unlocked() {
                app.app_state
                    .shell_ui
                    .vault_backup
                    .open_import(path.to_string_lossy().into_owned());
                tx.focus_when_shown_in(ui_overlays::VAULT_BACKUP_PASSWORD_KEY, "input", false);
            }
        }
        Ok(None) => {}
        Err(_) => {
            if app.app_state.vault_status.lock_state.is_unlocked() {
                app.app_state.shell_ui.vault_security.backup_error =
                    Some("无法打开文件选择框，请稍后重试。".to_owned());
            }
        }
    });
}

fn pick_vault_backup_path(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.shell_ui.vault_backup.in_flight
        || !app.app_state.vault_status.lock_state.is_unlocked()
    {
        return;
    }
    match app.app_state.shell_ui.vault_backup.open_kind {
        Some(ui_overlays::VaultBackupModalKind::Export) => {
            let options = rune::FileDialogOptions {
                title: "保存加密备份".to_owned(),
                file_name: Some(ui_overlays::default_backup_filename()),
                ..Default::default()
            }
            .filter("Vard 加密备份", &["bak"])
            .add_to_recent(false);
            tx.save_file::<DesktopApp>(options, |app: &mut DesktopApp, result, _tx| match result {
                Ok(Some(path)) => {
                    if app.app_state.vault_status.lock_state.is_unlocked() {
                        app.app_state.shell_ui.vault_backup.path =
                            Some(path.to_string_lossy().into_owned());
                        app.app_state.shell_ui.vault_backup.error = None;
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    if app.app_state.vault_status.lock_state.is_unlocked() {
                        app.app_state.shell_ui.vault_backup.error =
                            Some("无法打开保存对话框，请稍后重试。".to_owned());
                    }
                }
            });
        }
        Some(ui_overlays::VaultBackupModalKind::Import) => {
            let options = rune::FileDialogOptions {
                title: "选择加密备份文件".to_owned(),
                ..Default::default()
            }
            .filter("Vard 加密备份", &["bak"])
            .add_to_recent(false);
            tx.open_file::<DesktopApp>(options, |app: &mut DesktopApp, result, _tx| match result {
                Ok(Some(path)) => {
                    if app.app_state.vault_status.lock_state.is_unlocked() {
                        app.app_state.shell_ui.vault_backup.path =
                            Some(path.to_string_lossy().into_owned());
                        app.app_state.shell_ui.vault_backup.error = None;
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    if app.app_state.vault_status.lock_state.is_unlocked() {
                        app.app_state.shell_ui.vault_backup.error =
                            Some("无法打开文件选择框，请稍后重试。".to_owned());
                    }
                }
            });
        }
        None => {}
    }
}

fn submit_vault_backup_modal(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.shell_ui.vault_backup.in_flight {
        return;
    }
    let Some(kind) = app.app_state.shell_ui.vault_backup.open_kind else {
        return;
    };
    let path = app
        .app_state
        .shell_ui
        .vault_backup
        .path
        .clone()
        .unwrap_or_default();

    match kind {
        ui_overlays::VaultBackupModalKind::Export => {
            if let Err(msg) = ui_overlays::validate_backup_export_password(
                &app.app_state.shell_ui.vault_backup.password_edit.text,
                &app.app_state
                    .shell_ui
                    .vault_backup
                    .confirm_password_edit
                    .text,
            ) {
                app.app_state.shell_ui.vault_backup.error = Some(msg.to_owned());
                return;
            }
            if path.trim().is_empty() {
                app.app_state.shell_ui.vault_backup.error =
                    Some("请先选择备份文件保存路径。".to_owned());
                return;
            }
            let password = app_kernel::RedactedString::new(std::mem::take(
                &mut app.app_state.shell_ui.vault_backup.password_edit.text,
            ));
            app.app_state.shell_ui.vault_backup.clear_sensitive_inputs();
            app.app_state.shell_ui.vault_backup.error = None;
            tx.instant();
            app.dispatch_input(
                TickInput::Command(AppCommand::ExportEncryptedBackup { path, password }),
                tx,
            );
        }
        ui_overlays::VaultBackupModalKind::Import => {
            if path.trim().is_empty() {
                app.app_state.shell_ui.vault_backup.error =
                    Some("请选择要恢复的备份文件。".to_owned());
                return;
            }
            if app
                .app_state
                .shell_ui
                .vault_backup
                .password_edit
                .text
                .is_empty()
            {
                app.app_state.shell_ui.vault_backup.error = Some("请输入备份密码。".to_owned());
                return;
            }
            let mode = app.app_state.shell_ui.vault_backup.import_mode;
            let password = app_kernel::RedactedString::new(std::mem::take(
                &mut app.app_state.shell_ui.vault_backup.password_edit.text,
            ));
            app.app_state.shell_ui.vault_backup.clear_sensitive_inputs();
            app.app_state.shell_ui.vault_backup.error = None;
            tx.instant();
            app.dispatch_input(
                TickInput::Command(AppCommand::ImportEncryptedBackup {
                    path,
                    password,
                    mode,
                }),
                tx,
            );
        }
    }
}

fn submit_vault_unlock(app: &mut DesktopApp, tx: &mut Tx) {
    if app.app_state.vault_unlock_in_flight {
        return;
    }
    if let Some(cmd) = tick::take_vault_unlock_command(&mut app.app_state) {
        tx.instant();
        app.dispatch_input(TickInput::Command(cmd), tx);
    }
}

pub(crate) fn build_vault_lock_screen(
    app: &DesktopApp,
    cx: &mut Cx<DesktopApp>,
    tokens: &EnvironmentTokens,
) -> El {
    let status = &app.app_state.vault_status;
    let is_keyring_mode = matches!(
        status.lock_state,
        VaultLockState::Locked {
            mode: app_kernel::VaultUnlockMode::Keyring
        }
    );
    let is_fallback = matches!(
        status.lock_state,
        VaultLockState::KeyringUnavailableFallbackRequired { .. }
    );

    let (title, subtitle, submit_a11y_label, submit_text) = match &status.lock_state {
        VaultLockState::KeyringUnavailableFallbackRequired { reason } => (
            "系统钥匙串不可用",
            format!("请设置主密码以初始化并解锁凭据库（{reason}）。"),
            "设置主密码并解锁凭据库",
            "设置主密码并解锁",
        ),
        VaultLockState::Locked {
            mode: app_kernel::VaultUnlockMode::Keyring,
        } => (
            "凭据库已锁定",
            "使用系统钥匙串快速解锁主机与凭据。".to_owned(),
            "通过系统钥匙串解锁",
            "通过系统钥匙串解锁",
        ),
        VaultLockState::Locked {
            mode: app_kernel::VaultUnlockMode::Argon2id,
        }
        | VaultLockState::Unlocked { .. } => (
            "凭据库已锁定",
            "输入主密码以解锁主机与凭据。".to_owned(),
            "解锁凭据库",
            "解锁凭据库",
        ),
    };

    let mut card_content = col()
        .w_full()
        .px(24.0)
        .py(22.0)
        .gap(14.0)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .child(
                    el().size(28.0, 28.0)
                        .radius(6.0)
                        .fill(Color::srgb(0x131317))
                        .border(1.0, Color::srgb(0x3F3F46))
                        .items_center()
                        .justify_center()
                        .child(icon(&icons::BRAND_MARK, 16.0).color(Color::srgb(0xF4F4F5))),
                )
                .child(
                    text(title)
                        .key("vault-lock-title")
                        .font(TextStyle::new(15.0, 600.0))
                        .color(tokens.terminal_fg),
                ),
        )
        .child(
            text(subtitle)
                .key("vault-lock-subtitle")
                .font(TextStyle::new(12.0, 400.0).lh(17.0))
                .color(tokens.fg_secondary)
                .wrap(),
        );

    if !is_keyring_mode {
        let placeholder = if is_fallback {
            "设置新主密码..."
        } else {
            "输入主密码..."
        };
        card_content = card_content.child(
            row()
                .key(VAULT_PASSWORD_BOX_KEY)
                .w_full()
                .h(36.0)
                .px(12.0)
                .gap(8.0)
                .items_center()
                .radius(7.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_strong)
                .child(icon(&icons::LOCK, 13.0).color(tokens.fg_muted))
                .child(
                    el().w(0.0).grow(1.0).min_w(0.0).child(
                        TextInput::new(&app.app_state.vault_password_edit)
                            .label("主密码")
                            .placeholder(placeholder)
                            .secure()
                            .plain()
                            .width(None)
                            .height(28.0)
                            .text_style(TextStyle::new(12.5, 500.0).mono().lh(18.0))
                            .on_edit(|app: &mut DesktopApp| &mut app.app_state.vault_password_edit)
                            .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                                app.app_state.vault_password_input =
                                    app_kernel::RedactedString::new(
                                        app.app_state.vault_password_edit.text.clone(),
                                    );
                            })
                            .on_submit(|app: &mut DesktopApp, tx: &mut Tx| {
                                submit_vault_unlock(app, tx);
                            })
                            .build(&tokens.kit),
                    ),
                ),
        );
    }

    if let Some(err) = &status.last_error {
        card_content = card_content.child(
            el().w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(err.clone())
                        .key(VAULT_LOCK_ERROR_KEY)
                        .font(TextStyle::new(11.5, 500.0))
                        .color(tokens.err_fg)
                        .wrap(),
                ),
        );
    }

    let unlocking = app.app_state.vault_unlock_in_flight;
    let loading_text = if is_keyring_mode {
        "正在通过系统钥匙串解锁..."
    } else if is_fallback {
        "正在初始化凭据库..."
    } else {
        "正在验证主密码..."
    };

    let mut unlock_btn = el()
        .key(VAULT_UNLOCK_SUBMIT_BTN_KEY)
        .role("button")
        .label(if unlocking {
            loading_text
        } else {
            submit_a11y_label
        })
        .disabled(unlocking)
        .w_full()
        .h(34.0)
        .radius(7.0)
        .items_center()
        .justify_center()
        .fill(tokens.btn_primary_bg)
        .opacity(if unlocking { 0.78 } else { 1.0 });

    if unlocking {
        unlock_btn = unlock_btn.child(
            row()
                .gap(8.0)
                .items_center()
                .justify_center()
                .child(
                    el().key(VAULT_UNLOCK_SPINNER_KEY).child(
                        Spinner::new()
                            .size(13.0)
                            .color(tokens.btn_primary_fg)
                            .build(&tokens.kit),
                    ),
                )
                .child(
                    text(loading_text)
                        .font(TextStyle::new(12.0, 600.0))
                        .color(tokens.btn_primary_fg),
                ),
        );
    } else {
        unlock_btn = unlock_btn
            .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                submit_vault_unlock(app, tx);
            })
            .child(
                text(submit_text)
                    .font(TextStyle::new(12.0, 600.0))
                    .color(tokens.btn_primary_fg),
            );
    }

    card_content = card_content.child(unlock_btn);

    if is_keyring_mode {
        card_content = card_content.child(
            text("如需主密码保护，可在「设置 → Vault 与安全」中启用。")
                .key(VAULT_LOCK_SETTINGS_HINT_KEY)
                .font(TextStyle::new(11.0, 400.0).lh(16.0))
                .color(tokens.fg_muted)
                .wrap(),
        );
    }

    let card = col()
        .key(VAULT_LOCK_SCREEN_KEY)
        .w_full()
        .max_w(420.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(
            col()
                .key("vault-lock-screen-scroll")
                .w_full()
                .shrink()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(card_content),
        );

    let chrome = cx.chrome_insets();
    let titlebar = row()
        .w_full()
        .h(36.0)
        .pl(12.0 + chrome.leading)
        .pr(12.0 + chrome.trailing)
        .gap(7.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .window_drag()
        .child(icon(&icons::BRAND_MARK, 14.0).color(tokens.terminal_fg))
        .child(
            text("Vard")
                .font(TextStyle::new(12.0, 600.0).mono())
                .color(tokens.fg_secondary),
        );

    col()
        .key("vard-root")
        .w_full()
        .h_full()
        .fill(tokens.surface_bg)
        .child(titlebar)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .py(16.0)
                .px(16.0)
                .items_center()
                .justify_center()
                .child(card),
        )
}

fn translate_rune_key(event: &KeyEvent) -> Option<(TerminalKey, TerminalModifiers)> {
    let mut mods = translate_rune_mods(event.mods);

    let key = match &event.key {
        Key::Text(s) => TerminalKey::Text(s.clone()),
        Key::Command(ch) => {
            if !cfg!(target_os = "macos") {
                mods.ctrl = true;
            } else {
                mods.super_key = true;
            }
            TerminalKey::Text(ch.to_string())
        }
        Key::Enter => TerminalKey::Enter,
        Key::Backspace => TerminalKey::Backspace,
        Key::Delete => TerminalKey::Delete,
        Key::Tab => TerminalKey::Tab,
        Key::Escape => TerminalKey::Escape,
        Key::Up => TerminalKey::Up,
        Key::Down => TerminalKey::Down,
        Key::Right => TerminalKey::Right,
        Key::Left => TerminalKey::Left,
        Key::Home => TerminalKey::Home,
        Key::End => TerminalKey::End,
        Key::PageUp => TerminalKey::PageUp,
        Key::PageDown => TerminalKey::PageDown,
        Key::Insert => TerminalKey::Insert,
        Key::Function(n) => TerminalKey::F(*n),
        _ => return None,
    };
    Some((key, mods))
}

/// Builds the Rune `AppSpec` for both interactive window execution and headless `--snap`/`--tree`.
pub fn app_spec() -> AppSpec<DesktopApp> {
    AppSpec {
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        scenes: headless_scenes::HEADLESS_SCENES,
        ..AppSpec::new("Vard", WINDOW_SIZE, DesktopApp::new, view)
    }
}

/// Normalizes Vard-specific headless scene aliases (`--headless-scene <name>` or
/// `--headless-scene=<name>`) into Rune's native `--scene <name>` flag while preserving every
/// other CLI argument verbatim.
pub fn normalize_cli_args(raw: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = raw.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--headless-scene" {
            out.push("--scene".to_owned());
            if let Some(scene) = iter.next() {
                out.push(scene);
            }
        } else if let Some(scene) = arg.strip_prefix("--headless-scene=") {
            out.push("--scene".to_owned());
            out.push(scene.to_owned());
        } else {
            out.push(arg);
        }
    }
    out
}

/// Returns `true` when normalized CLI arguments request a Rune headless/non-windowed run
/// (`--snap`, `--tree`, `--script`, `--scene`, `--list-scenes`, etc.), allowing `run_native` to
/// stay completely isolated from the host user's OS Keyring, `~/.ssh/config`, and layout files.
pub fn is_headless_cli_invocation(args: &[String]) -> bool {
    args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--snap"
                | "--tree"
                | "--script"
                | "--scene"
                | "--list-scenes"
                | "--plan"
                | "--html"
                | "--strip"
                | "--frames"
                | "--video"
                | "--help"
                | "-h"
        ) || arg.starts_with("--snap=")
            || arg.starts_with("--tree=")
            || arg.starts_with("--script=")
            || arg.starts_with("--scene=")
    })
}

/// Runs Vard desktop using explicit CLI arguments (without `argv[0]`), returning `Ok(())` on clean
/// completion or a formatted error message on CLI / headless / window startup failure.
pub fn run_native_with_args(raw_args: impl IntoIterator<Item = String>) -> Result<(), String> {
    let args = normalize_cli_args(raw_args);
    if let Some(bench_mode) = bench::parse_bench_mode(&args)? {
        return bench::run_bench_mode(bench_mode);
    }
    let headless = is_headless_cli_invocation(&args);
    let plugin_launch = PluginLaunchConfig::parse_from(&args, |var| std::env::var(var).ok());

    let spec = AppSpec {
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        scenes: headless_scenes::HEADLESS_SCENES,
        ..AppSpec::new("Vard", WINDOW_SIZE, DesktopApp::new_loopback, view)
    };

    if !headless {
        let _ = rune::set_app_icon(VARD_APP_ICON_PNG);
    }

    let app = App::new(spec)
        .centered()
        .color_scheme(ColorScheme::System)
        .titlebar(Titlebar::new(36.0).controls(true).own_frame(true))
        .on_key_capture(on_key_capture)
        .on_focus(secondary_window::main_on_focus)
        .init(move || {
            if headless {
                DesktopApp::new_loopback().with_plugin_launch(&plugin_launch)
            } else {
                let vault = VaultBootstrapConfig::os_default();
                let mut app = if let Some(launch) = SshLaunchConfig::from_env_and_args() {
                    DesktopApp::new_ssh_with_vault(launch, vault)
                } else {
                    DesktopApp::new_workspace_with_vault(vault)
                }
                .with_plugin_launch(&plugin_launch)
                .with_native_multi_window(true)
                .with_native_restart(true)
                .with_boot_health_confirmation(true)
                .with_auto_update_check(true);
                app.host.enable_native_notifications();
                app.host.enable_sftp_system_editor_launcher();
                app.host.trigger_sftp_stale_sweep();
                app
            }
        })
        .args(args)
        .on_ime(on_ime);

    app.try_run()
}

/// Runs Vard desktop using the current process CLI arguments and returns a process exit code
/// (`0` on success, `2` on error). Called by both `vard-desktop` (`main.rs`) and the C ABI DLL
/// entry point (`vard_desktop_run_native`) used by `vard-desktop-thin`.
pub fn run_native_exit_code() -> i32 {
    let raw_args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned());
    match run_native_with_args(raw_args) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("vard-desktop: {err}");
            2
        }
    }
}

/// Launches the Vard native desktop application (or runs headless when passed `--snap`/`--tree`).
pub fn run_native() {
    let code = run_native_exit_code();
    if code != 0 {
        std::process::exit(code);
    }
}
