//! Vard desktop application shell (Tier 4).
//!
//! Aggregates `AppState` and `DesktopHost`, runs the unidirectional 4-phase tick loop on every
//! Rune frame (`Ingest -> Derive -> React -> Persist`), and renders the multi-**Tab**, arbitrarily
//! nested `SplitPane` + `SplitView` + tear-off `TabStrip` terminal workspace.

#![deny(unsafe_code)]

pub mod auth_dialog;
pub mod danger_dialog;
pub mod ffi;
pub mod headless_scenes;
pub mod host;
pub mod metrics_runtime;
pub mod plugin_launch;
pub mod reconnect_runtime;
pub mod session_bridge;
pub mod sftp_runtime;
pub mod ssh_launch;
pub mod tick;
pub mod tunnel_runtime;
pub mod vault_runtime;

pub use host::DesktopHost;
pub use plugin_launch::PluginLaunchConfig;
pub use ssh_launch::SshLaunchConfig;
pub use tick::AppState;

use std::path::PathBuf;

use app_kernel::{
    AppCommand, AppEvent, Environment, PaneId, SplitAxis, SplitNode, TabId, VaultHost,
    VaultLockState, WorkspaceHost,
};
use feature_host_explorer::{
    HostExplorerAction, build_host_editor_overlay, build_host_sidebar, build_quick_connect_overlay,
};
use feature_port_forward::{PortForwardAction, build_port_forward_panel};
use feature_snippets::SnippetsAction;
use feature_terminal_surface::{HoverCardHandlers, HoverLinkAction};
use rune::{
    App, AppSpec, Color, Cx, El, Icon, Ime, Key, KeyEvent, Mods, PasteHandler, Phase,
    PointerButton, TextStyle, Tx, TxHandler, Waker, col, el, row, text,
};
use rune_kit::shell::{
    SplitView, TabItem, TabOrientation, TabReorder, TabStrip, TabTearOut, TearOutSpec,
};
use rune_kit::{SplitAxis as KitSplitAxis, SplitPane};
use ssh_core::TransportSessionState;
use vt_core::{MouseButton, TerminalKey, TerminalModifiers};

use crate::tick::{FrameCtx, TickInput, run_tick};
use crate::vault_runtime::VaultBootstrapConfig;

const INITIAL_PANE_ID: PaneId = PaneId(1);
const WINDOW_SIZE: (f32, f32) = (960.0, 620.0);
pub const STATUS_BANNER_KEY: &str = "pane-status-banner";
pub const AUTO_EXPECT_NOTICE_KEY: &str = "vard-auto-expect-notice";
pub const AUTO_EXPECT_DISMISS_BTN_KEY: &str = "vard-auto-expect-dismiss-btn";
pub const ENV_WARNING_BAR_KEY: &str = "vard-env-warning-bar";
pub const ENV_WARNING_STRIPE_KEY: &str = "vard-env-warning-stripe";
pub const ENV_STATUS_CUE_KEY: &str = "vard-env-status-cue";
pub const RECONNECT_NOW_BUTTON_KEY: &str = "vard-reconnect-now-btn";
pub const TAB_STRIP_KEY: &str = "vard-tab-strip";
pub const WORKSPACE_BAR_KEY: &str = "vard-workspace-bar";
pub const NEW_TAB_BUTTON_KEY: &str = "vard-new-tab-btn";
pub const SPLIT_H_BUTTON_KEY: &str = "vard-split-h-btn";
pub const SPLIT_V_BUTTON_KEY: &str = "vard-split-v-btn";
pub const VAULT_LOCK_BUTTON_KEY: &str = "vard-vault-lock-btn";
pub const VARD_CONF_EXPORT_TOGGLE_KEY: &str = "vard-ssh-export-toggle-btn";
pub const VARD_CONF_INCLUDE_BANNER_KEY: &str = "vard-ssh-include-guidance";
pub const SFTP_TOGGLE_BUTTON_KEY: &str = "vard-sftp-toggle-btn";
pub const TUNNELS_TOGGLE_BUTTON_KEY: &str = "vard-tunnels-toggle-btn";
pub const SNIPPETS_TOGGLE_BUTTON_KEY: &str = "vard-snippets-toggle-btn";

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

/// Root Rune application state pairing `AppState` with the live `DesktopHost`.
pub struct DesktopApp {
    pub app_state: AppState,
    pub host: DesktopHost,
    last_now: f64,
    last_dark: bool,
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
        }
    }

    /// Creates a real `russh` SSH2 PTY Pane backed by `DesktopHost::connect_ssh` with an ephemeral
    /// in-memory Vault (safe for tests without touching OS Keyring or `~/.ssh/config`).
    pub fn new_ssh(launch: SshLaunchConfig) -> Self {
        let host = DesktopHost::connect_ssh(INITIAL_PANE_ID, launch);
        let mut app_state = AppState::from_layout(&host.workspace_layout());
        app_state.transport_state = TransportSessionState::Connecting;
        let env = host.summary().environment;
        app_state.active_tokens = app_kit::EnvironmentTokens::for_environment(env, true);
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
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
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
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
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
        }
    }

    /// Creates a real `russh` SSH2 PTY Pane paired with an explicit **Vault** bootstrap config.
    pub fn new_ssh_with_vault(launch: SshLaunchConfig, config: VaultBootstrapConfig) -> Self {
        let host = DesktopHost::connect_ssh_with_vault(INITIAL_PANE_ID, launch, config);
        let mut app_state = AppState::from_layout(&host.workspace_layout());
        app_state.transport_state = TransportSessionState::Connecting;
        let env = host.summary().environment;
        app_state.active_tokens = app_kit::EnvironmentTokens::for_environment(env, true);
        app_state.vault_status = host.vault_status();
        Self {
            app_state,
            host,
            last_now: 0.0,
            last_dark: true,
        }
    }

    fn step_tick(&mut self, now_secs: f64, dark: bool) -> bool {
        self.last_now = now_secs;
        self.last_dark = dark;
        run_tick(
            &mut self.app_state,
            &mut self.host,
            &FrameCtx { now_secs, dark },
        )
    }

    fn dispatch_input(&mut self, input: TickInput, tx: &mut Tx) -> bool {
        let prev_env = self.app_state.active_tokens.environment;
        let prev_dark = self.app_state.active_tokens.dark;
        self.app_state.push_input(input);
        let changed = self.step_tick(self.last_now, self.last_dark);
        if self.app_state.needs_derive()
            || self.app_state.active_tokens.environment != prev_env
            || self.app_state.active_tokens.dark != prev_dark
        {
            tx.instant();
        }
        self.flush_platform_effects(tx);
        changed
    }

    fn dispatch_input_no_tx(&mut self, input: TickInput) -> bool {
        self.app_state.push_input(input);
        self.step_tick(self.last_now, self.last_dark)
    }

    fn flush_platform_effects(&mut self, tx: &mut Tx) {
        for event in self.host.drain_events() {
            match event {
                AppEvent::ClipboardCopyReady { text, .. } => {
                    tx.copy(text);
                }
                AppEvent::ClipboardPasteRequested { .. } => {
                    tx.request_paste();
                }
                AppEvent::OpenExternalUrlRequested { url } => {
                    let _ = tx.open_url(&url);
                }
                AppEvent::PaneSnapshotUpdated { .. }
                | AppEvent::PaneTitleChanged { .. }
                | AppEvent::PaneCwdChanged { .. }
                | AppEvent::PaneBell { .. }
                | AppEvent::PtyBackpressure { .. }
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
                | AppEvent::TabTornOff { .. }
                | AppEvent::TabReattached { .. }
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
                | AppEvent::CommandBatchDispatched { .. }
                | AppEvent::DangerGuardBlocked { .. }
                | AppEvent::DangerGuardConfirmed { .. }
                | AppEvent::DangerGuardCancelled { .. }
                | AppEvent::AutoExpectTriggered { .. }
                | AppEvent::AutoExpectRateLimited { .. }
                | AppEvent::SnippetSaved { .. }
                | AppEvent::SnippetDeleted { .. }
                | AppEvent::HostReconnectRequested { .. }
                | AppEvent::HostReconnected { .. } => {}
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

fn poll(app: &mut DesktopApp, now: f64, tx: &mut Tx) -> bool {
    let prev_env = app.app_state.active_tokens.environment;
    let prev_dark = app.app_state.active_tokens.dark;
    let changed = app.step_tick(now, app.last_dark);
    if app.app_state.active_tokens.environment != prev_env
        || app.app_state.active_tokens.dark != prev_dark
    {
        tx.instant();
    }
    app.flush_platform_effects(tx);
    changed
}

pub fn on_key(app: &mut DesktopApp, event: &KeyEvent, tx: &mut Tx) -> bool {
    let Some((key, mods)) = translate_rune_key(event) else {
        return false;
    };
    app.dispatch_input(TickInput::Key { key, mods }, tx);
    app.app_state.last_key_handled()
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

fn build_workspace_tab_bar(
    app: &DesktopApp,
    cx: &mut Cx<DesktopApp>,
    tokens: &app_kit::EnvironmentTokens,
    overlays: &mut Vec<El>,
) -> El {
    let layout = &app.app_state.workspace_layout;
    let can_close = layout.tabs.len() > 1;
    let active_id = tab_item_id(layout.active_tab_id);

    let tab_items: Vec<TabItem<'_, DesktopApp>> = layout
        .tabs
        .iter()
        .map(|tab| {
            let pane_count = tab.pane_ids().len();
            let label = if pane_count > 1 {
                format!("{} ({pane_count})", tab.title)
            } else {
                tab.title.clone()
            };
            TabItem::new(tab_item_id(tab.id), label).closable(can_close)
        })
        .collect();

    let new_tab_btn = el()
        .key(NEW_TAB_BUTTON_KEY)
        .role("button")
        .label("New Tab")
        .px(8.0)
        .py(4.0)
        .radius(5.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.35))
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::Command(AppCommand::CreateTab { title: None }),
                tx,
            );
        })
        .child(
            text("+")
                .font(TextStyle::new(12.5, 700.0).mono())
                .color(tokens.terminal_fg),
        );

    let strip = TabStrip::new(TAB_STRIP_KEY, TabOrientation::Horizontal)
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
        .build_layered(&tokens.kit, overlays);

    let focused_pane = app.app_state.focused_pane_id().unwrap_or(INITIAL_PANE_ID);

    let split_h_btn = el()
        .key(SPLIT_H_BUTTON_KEY)
        .role("button")
        .label("Split Horizontal")
        .px(7.0)
        .py(4.0)
        .radius(5.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.35))
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            let target = app.app_state.focused_pane_id().unwrap_or(focused_pane);
            app.dispatch_input(
                TickInput::Command(AppCommand::SplitPane {
                    pane_id: target,
                    axis: SplitAxis::Horizontal,
                }),
                tx,
            );
        })
        .child(
            text("Split |")
                .font(TextStyle::new(11.0, 600.0).mono())
                .color(tokens.terminal_fg),
        );

    let split_v_btn = el()
        .key(SPLIT_V_BUTTON_KEY)
        .role("button")
        .label("Split Vertical")
        .px(7.0)
        .py(4.0)
        .radius(5.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.35))
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            let target = app.app_state.focused_pane_id().unwrap_or(focused_pane);
            app.dispatch_input(
                TickInput::Command(AppCommand::SplitPane {
                    pane_id: target,
                    axis: SplitAxis::Vertical,
                }),
                tx,
            );
        })
        .child(
            text("Split —")
                .font(TextStyle::new(11.0, 600.0).mono())
                .color(tokens.terminal_fg),
        );

    let sftp_open = app.app_state.sftp.panel_open();
    let sftp_toggle_btn = el()
        .key(SFTP_TOGGLE_BUTTON_KEY)
        .role("button")
        .label("Toggle SFTP Browser")
        .px(7.0)
        .py(4.0)
        .radius(5.0)
        .fill(if sftp_open {
            tokens.badge_bg
        } else {
            tokens.header_bg
        })
        .border(1.0, tokens.accent_border.alpha(0.45))
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            tx.instant();
            app.dispatch_input(TickInput::Command(AppCommand::SftpTogglePanel), tx);
        })
        .child(
            text("SFTP")
                .font(TextStyle::new(11.0, 600.0).mono())
                .color(if sftp_open {
                    tokens.badge_fg
                } else {
                    tokens.terminal_fg
                }),
        );

    let tunnels_open = app.app_state.port_forward.is_panel_open();
    let active_tunnels = app.app_state.port_forward.active_tunnel_count();
    let tunnels_label = if active_tunnels > 0 {
        format!("Tunnels ({active_tunnels})")
    } else {
        "Tunnels".to_owned()
    };
    let tunnels_toggle_btn = el()
        .key(TUNNELS_TOGGLE_BUTTON_KEY)
        .role("button")
        .label("Toggle Port Forwarding Panel")
        .px(7.0)
        .py(4.0)
        .radius(5.0)
        .fill(if tunnels_open {
            tokens.badge_bg
        } else {
            tokens.header_bg
        })
        .border(1.0, tokens.accent_border.alpha(0.45))
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            tx.instant();
            app.dispatch_input(TickInput::Command(AppCommand::TunnelTogglePanel), tx);
        })
        .child(
            text(tunnels_label)
                .font(TextStyle::new(11.0, 600.0).mono())
                .color(if tunnels_open {
                    tokens.badge_fg
                } else {
                    tokens.terminal_fg
                }),
        );

    let snippets_open = app.app_state.snippets.panel_open();
    let snippets_toggle_btn = el()
        .key(SNIPPETS_TOGGLE_BUTTON_KEY)
        .role("button")
        .label("Toggle Snippets")
        .px(7.0)
        .py(4.0)
        .radius(5.0)
        .fill(if snippets_open {
            tokens.badge_bg
        } else {
            tokens.header_bg
        })
        .border(1.0, tokens.accent_border.alpha(0.45))
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            tx.instant();
            app.dispatch_input(TickInput::Command(AppCommand::ToggleSnippetsPanel), tx);
        })
        .child(
            text("Snippets")
                .font(TextStyle::new(11.0, 600.0).mono())
                .color(if snippets_open {
                    tokens.badge_fg
                } else {
                    tokens.terminal_fg
                }),
        );

    let export_enabled = app.app_state.vault_status.managed_export_enabled;
    let export_toggle_btn = el()
        .key(VARD_CONF_EXPORT_TOGGLE_KEY)
        .role("button")
        .label("Toggle Managed vard.conf Export")
        .px(7.0)
        .py(4.0)
        .radius(5.0)
        .fill(if export_enabled {
            tokens.accent_border.alpha(0.24)
        } else {
            tokens.header_bg
        })
        .border(
            1.0,
            if export_enabled {
                tokens.accent_border
            } else {
                tokens.accent_border.alpha(0.35)
            },
        )
        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
            let next = !app.app_state.vault_status.managed_export_enabled;
            app.dispatch_input(
                TickInput::Command(AppCommand::SetManagedSshConfigExport { enabled: next }),
                tx,
            );
        })
        .child(
            text(if export_enabled {
                "vard.conf: ON"
            } else {
                "vard.conf: OFF"
            })
            .font(TextStyle::new(10.5, 600.0).mono())
            .color(if export_enabled {
                tokens.terminal_fg
            } else {
                tokens.status_fg
            }),
        );

    let vault_lock_btn = el()
        .key(VAULT_LOCK_BUTTON_KEY)
        .role("button")
        .label("Lock Vault")
        .px(7.0)
        .py(4.0)
        .radius(5.0)
        .fill(tokens.header_bg)
        .border(1.0, tokens.accent_border.alpha(0.35))
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            app.dispatch_input(TickInput::Command(AppCommand::LockVault), tx);
        })
        .child(
            text("Lock")
                .font(TextStyle::new(10.5, 600.0).mono())
                .color(tokens.terminal_fg),
        );

    let env_status_cue = el()
        .key(ENV_STATUS_CUE_KEY)
        .role("status")
        .label(format!("Focused environment: {}", tokens.status_prompt))
        .px(7.0)
        .py(3.5)
        .radius(5.0)
        .fill(tokens.badge_bg)
        .border(1.0, tokens.focused_pane_border)
        .child(
            text(tokens.status_prompt)
                .font(TextStyle::new(10.0, 700.0).mono())
                .color(tokens.badge_fg),
        );

    let mut actions = row()
        .gap(6.0)
        .items_center()
        .child(env_status_cue)
        .child(split_h_btn)
        .child(split_v_btn)
        .child(sftp_toggle_btn)
        .child(tunnels_toggle_btn)
        .child(snippets_toggle_btn)
        .child(export_toggle_btn)
        .child(vault_lock_btn);

    for detached in &layout.detached_windows {
        for tab in &detached.tabs {
            let win_id = detached.id;
            let tab_id = tab.id;
            let chip = el()
                .key(format!("detached-tab-{}", tab_id.0))
                .role("button")
                .label(format!("Reattach {}", tab.title))
                .px(7.0)
                .py(4.0)
                .radius(5.0)
                .fill(tokens.badge_bg)
                .border(1.0, tokens.accent_border)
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
                        .font(TextStyle::new(11.0, 600.0).mono())
                        .color(tokens.badge_fg),
                );
            actions = actions.child(chip);
        }
    }

    row()
        .key(WORKSPACE_BAR_KEY)
        .w_full()
        .h(38.0)
        .px(4.0)
        .gap(8.0)
        .items_center()
        .fill(tokens.header_bg)
        .radius(6.0)
        .clip_soft(6.0)
        .child(
            el().key("vard-tab-strip-slot")
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .clip_soft(0.0)
                .child(strip),
        )
        .child(actions)
}

fn build_pane_element(
    app: &DesktopApp,
    pane_id: PaneId,
    tokens: &app_kit::EnvironmentTokens,
) -> El {
    let Some(surface) = app.app_state.terminal(pane_id) else {
        return el()
            .key(format!("missing-pane-{}", pane_id.0))
            .w_full()
            .h_full();
    };
    let summary = app
        .host
        .summary_for_pane(pane_id)
        .unwrap_or_else(|| app.host.summary());

    let viewport = surface
        .build_viewport(tokens)
        .pointer_buttons([PointerButton::Secondary, PointerButton::Middle])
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
                Phase::Down => TickInput::PanePointerDown {
                    pane_id,
                    x_pt: drag.x,
                    y_pt: drag.y,
                    button,
                    mods: translate_rune_mods(drag.press_mods()),
                },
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
            // Positive dy moves content down (scrolling up into scrollback history / WheelUp).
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

    surface.build_pane_frame(summary, tokens, viewport)
}

fn build_split_tree(app: &DesktopApp, node: &SplitNode, tokens: &app_kit::EnvironmentTokens) -> El {
    match node {
        SplitNode::Leaf(pane_id) => build_pane_element(app, *pane_id, tokens),
        SplitNode::Split {
            id,
            axis,
            ratio,
            first,
            second,
        } => {
            let split_id = *id;
            let first_el = build_split_tree(app, first, tokens);
            let second_el = build_split_tree(app, second, tokens);
            let kit_axis = match axis {
                SplitAxis::Horizontal => KitSplitAxis::Horizontal,
                SplitAxis::Vertical => KitSplitAxis::Vertical,
            };
            SplitPane::new(kit_axis, *ratio, first_el, second_el)
                .key(split_node_key(split_id))
                .min_sizes(120.0, 90.0)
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

pub fn view(app: &DesktopApp, cx: &mut Cx<DesktopApp>) -> El {
    let tokens = &app.app_state.active_tokens;

    let paste_handler = PasteHandler::new(|app: &mut DesktopApp, text: &str, tx: &mut Tx| {
        app.dispatch_input(TickInput::Paste(text.to_owned()), tx);
    });

    if !app.app_state.vault_status.lock_state.is_unlocked() {
        return build_vault_lock_screen(app).on_paste_handler(paste_handler);
    }

    let mut overlays = Vec::new();
    let tab_bar = build_workspace_tab_bar(app, cx, tokens, &mut overlays);

    let active_content = match app.app_state.workspace_layout.active_tab() {
        Some(tab) => build_split_tree(app, &tab.root, tokens),
        None => el().key("empty-workspace").w_full().h_full(),
    };

    let sidebar_el = build_host_sidebar(
        &app.app_state.host_explorer,
        tokens,
        |app: &DesktopApp| &app.app_state.host_explorer,
        |app: &mut DesktopApp, action: HostExplorerAction, tx: &mut Tx| {
            app.dispatch_input(TickInput::HostExplorer(action), tx);
        },
    );

    let sftp_panel = feature_sftp_browser::build_sftp_panel(
        app,
        tokens,
        |app: &DesktopApp| &app.app_state.sftp,
        |app: &mut DesktopApp| &mut app.app_state.sftp,
        |app: &mut DesktopApp, cmd: AppCommand, tx: &mut Tx| {
            app.dispatch_input(TickInput::Command(cmd), tx);
        },
    );

    let shell_main = SplitView::new(active_content)
        .sidebar(
            &app.app_state.host_explorer.sidebar_pane,
            |app: &mut DesktopApp| &mut app.app_state.host_explorer.sidebar_pane,
            sidebar_el,
        )
        .inspector(
            &app.app_state.sftp_inspector,
            |app: &mut DesktopApp| &mut app.app_state.sftp_inspector,
            sftp_panel,
        )
        .hide_sidebar_toggle()
        .titlebar(false)
        .flat_main(true)
        .no_background()
        .reduced_motion(true)
        .build(&tokens.kit);

    let mut base = col()
        .key("vard-root")
        .w_full()
        .h_full()
        .px(8.0)
        .py(8.0)
        .gap(6.0)
        .fill(tokens.surface_bg);

    if let Some(env_warning_bar) = build_environment_warning_bar(app, tokens) {
        base = base.child(env_warning_bar);
    }

    base = base.child(tab_bar);

    let focused_host_id = app
        .app_state
        .focused_pane_id()
        .and_then(|pid| app.host.summary_for_pane(pid))
        .map(|s| s.host_id)
        .or_else(|| Some(app.host.summary().host_id));
    if let Some(banner) = build_status_banner(&app.app_state, focused_host_id, tokens) {
        base = base.child(banner);
    }
    if let Some(ae_banner) = build_auto_expect_notice_banner(&app.app_state, tokens) {
        base = base.child(ae_banner);
    }
    if let Some(include_banner) = build_managed_include_guidance_banner(&app.app_state, tokens) {
        base = base.child(include_banner);
    }

    let metrics_panel = feature_metrics_bar::build_metrics_panel(
        app,
        |a: &DesktopApp| &a.app_state.metrics_bar,
        |a: &mut DesktopApp| &mut a.app_state.metrics_bar,
        tokens,
        TxHandler::new(|app: &mut DesktopApp, tx: &mut Tx| {
            let next = !app.app_state.metrics_bar.is_enabled();
            tx.instant();
            app.dispatch_input(TickInput::Command(AppCommand::SetMetricsEnabled(next)), tx);
        }),
    );

    let workspace_body = if app.app_state.snippets.panel_open() {
        let snippets_panel = feature_snippets::build_snippets_panel(
            app,
            tokens,
            |a: &DesktopApp| &a.app_state.snippets,
            |a: &mut DesktopApp| &mut a.app_state.snippets,
            |a: &mut DesktopApp, action: SnippetsAction, tx: &mut Tx| {
                a.dispatch_input(TickInput::Snippets(action), tx);
            },
        );
        row()
            .key("vard-workspace-body")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .gap(6.0)
            .child(
                el().key("vard-shell-main-slot")
                    .w(0.0)
                    .grow(1.0)
                    .min_w(0.0)
                    .h_full()
                    .min_h(0.0)
                    .child(shell_main),
            )
            .child(snippets_panel)
    } else {
        el().key("vard-workspace-body")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .child(shell_main)
    };

    let mut base = base.child(workspace_body);
    if app.app_state.port_forward.is_panel_open() {
        let port_forward_panel = build_port_forward_panel(
            &app.app_state.port_forward,
            tokens,
            |app: &mut DesktopApp, action: PortForwardAction, tx: &mut Tx| {
                tx.instant();
                app.dispatch_input(TickInput::PortForward(action), tx);
            },
        );
        base = base.child(port_forward_panel);
    }
    let base = base.child(metrics_panel);

    if !app.app_state.danger_dialog.is_open()
        && !app.app_state.auth_dialog.is_open()
        && !app.app_state.sftp.is_diff_modal_open()
        && !app.app_state.host_explorer.is_modal_open()
        && let Some(focused_pane_id) = app.app_state.focused_pane_id()
        && let Some(surface) = app.app_state.terminal(focused_pane_id)
    {
        let mut hover_overlays = Vec::new();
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

    if !app.app_state.danger_dialog.is_open() && !app.app_state.auth_dialog.is_open() {
        build_quick_connect_overlay(
            &app.app_state.host_explorer,
            tokens,
            |app: &mut DesktopApp, action: HostExplorerAction, tx: &mut Tx| {
                app.dispatch_input(TickInput::HostExplorer(action), tx);
            },
            &mut overlays,
        );
        build_host_editor_overlay(
            &app.app_state.host_explorer,
            tokens,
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
    }

    if !app.app_state.danger_dialog.is_open() {
        let auth_host_label = app
            .app_state
            .auth_dialog
            .active_host_id()
            .map(|hid| app.host.resolve_host_label(hid))
            .unwrap_or_else(|| app.host.summary().host_label.clone());
        let overlays_before_dialog = overlays.len();
        auth_dialog::build_auth_dialog(
            &app.app_state.auth_dialog,
            &auth_host_label,
            tokens,
            |app: &mut DesktopApp, action| {
                app.dispatch_input_no_tx(TickInput::AuthDialog(action));
            },
            &mut overlays,
        );
        // Rune scopes root paste dispatch to the active modal panel while a modal Dialog is open;
        // install the same paste handler on the dialog's modal panel so secret prompts accept paste.
        if overlays.len() > overlays_before_dialog
            && let Some(container) = overlays.last_mut()
            && let Some(panel) = container.children.first_mut()
        {
            let owned = std::mem::replace(panel, el());
            *panel = owned.on_paste_handler(paste_handler.clone());
        }
    }

    danger_dialog::build_danger_dialog(
        &app.app_state.danger_dialog,
        tokens,
        |app: &mut DesktopApp, action| {
            app.dispatch_input_no_tx(TickInput::DangerDialog(action));
        },
        &mut overlays,
    );

    // Always wrap in `rune_kit::root` so mounting overlays (such as `TabStrip` tear-out ghosts,
    // `HoverCard`, or `AuthDialog`) never alters root tree topology or cancels active pointer drags.
    let root = rune_kit::root(base, overlays);

    // Attach paste handler to the outermost root so clipboard paste works even while non-modal
    // overlays (such as `HoverCard` or `TabStrip` drag ghosts) are open.
    root.on_paste_handler(paste_handler)
}

fn build_environment_warning_bar(
    app: &DesktopApp,
    tokens: &app_kit::EnvironmentTokens,
) -> Option<El> {
    let theme_override = tokens.theme_override();
    let stripe_color = theme_override.warning_stripe_color?;
    let focused_host = app.host.summary().host_label.as_str();

    let mut bar = col()
        .key(ENV_WARNING_BAR_KEY)
        .role("status")
        .label(format!(
            "{} environment warning for {focused_host}",
            tokens.badge_label
        ))
        .w_full()
        .radius(6.0)
        .fill(theme_override.status_banner_bg)
        .border(1.0, theme_override.status_banner_border)
        .clip_soft(6.0)
        .child(
            el().key(ENV_WARNING_STRIPE_KEY)
                .w_full()
                .h(theme_override.warning_stripe_height)
                .fill(stripe_color),
        );

    if let Some(banner_text) = theme_override.status_banner_text {
        let badge = el()
            .key("vard-env-warning-badge")
            .px(6.0)
            .py(1.5)
            .radius(4.0)
            .fill(tokens.badge_bg)
            .border(1.0, tokens.focused_pane_border)
            .child(
                text(tokens.badge_label)
                    .font(TextStyle::new(10.0, 700.0).mono())
                    .color(tokens.badge_fg),
            );

        let message = text(format!("{banner_text} · Host: {focused_host}"))
            .key("vard-env-warning-text")
            .font(TextStyle::new(11.0, 700.0).mono().lh(15.0))
            .color(theme_override.status_banner_fg)
            .truncate()
            .shrink();

        bar = bar.child(
            row()
                .w_full()
                .px(10.0)
                .py(4.0)
                .gap(8.0)
                .items_center()
                .child(badge)
                .child(message),
        );
    }

    Some(bar)
}

fn build_status_banner(
    state: &AppState,
    focused_host_id: Option<app_kernel::HostId>,
    tokens: &app_kit::EnvironmentTokens,
) -> Option<El> {
    let mut parts: Vec<String> = Vec::new();
    let mut is_error = false;
    let mut is_reconnecting = false;
    let mut show_manual_retry = false;

    match state.transport_state {
        TransportSessionState::Connected => {}
        TransportSessionState::Connecting => {
            parts.push("Connecting to SSH host...".to_owned());
        }
        TransportSessionState::Disconnected => {
            parts.push("Disconnected".to_owned());
            is_error = true;
            show_manual_retry = true;
        }
        TransportSessionState::Reconnecting { attempt } => {
            parts.push(format!("Reconnecting (attempt {attempt})..."));
            is_reconnecting = true;
            show_manual_retry = true;
        }
    }

    if let Some(err) = state.last_transport_error.as_deref() {
        parts.push(err.to_owned());
        if !is_reconnecting {
            is_error = true;
        }
    }

    let drops = state.total_backpressure_drops();
    if drops > 0 {
        parts.push(format!("PTY backpressure: {drops} dropped"));
    }

    if parts.is_empty() {
        return None;
    }

    let (bg, border, fg) = if is_reconnecting {
        (
            Color::srgb(0x451A03),
            Color::srgb(0xF59E0B),
            Color::srgb(0xFEF3C7),
        )
    } else if is_error {
        (
            Color::srgb(0x450A0A),
            Color::srgb(0xEF4444),
            Color::srgb(0xFECACA),
        )
    } else {
        (tokens.header_bg, tokens.accent_border, tokens.terminal_fg)
    };

    let mut banner = row()
        .key(STATUS_BANNER_KEY)
        .w_full()
        .px(10.0)
        .py(5.0)
        .gap(10.0)
        .radius(6.0)
        .fill(bg)
        .border(1.0, border)
        .items_center()
        .child(
            el().grow(1.0).min_w(0.0).child(
                text(parts.join(" · "))
                    .font(TextStyle::new(11.5, 600.0).mono().lh(16.0))
                    .color(fg)
                    .truncate(),
            ),
        );

    if show_manual_retry && let Some(host_id) = focused_host_id {
        let retry_btn = el()
            .key(RECONNECT_NOW_BUTTON_KEY)
            .role("button")
            .label("Reconnect Now")
            .px(8.0)
            .py(3.0)
            .radius(5.0)
            .fill(border.alpha(0.22))
            .border(1.0, border)
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                tx.instant();
                app.dispatch_input(
                    TickInput::Command(AppCommand::ReconnectHost { host_id }),
                    tx,
                );
            })
            .child(
                text("Reconnect Now")
                    .font(TextStyle::new(11.0, 700.0).mono())
                    .color(fg),
            );
        banner = banner.child(retry_btn);
    }

    Some(banner)
}

fn build_auto_expect_notice_banner(
    state: &AppState,
    tokens: &app_kit::EnvironmentTokens,
) -> Option<El> {
    let notice = state.auto_expect_notice.as_ref()?;
    let (badge_label, bg, border, fg, badge_bg, badge_fg) = if notice.rate_limited {
        (
            "AUTO-EXPECT LIMIT",
            Color::srgb(0x451A03),
            Color::srgb(0xF59E0B),
            Color::srgb(0xFEF3C7),
            Color::srgb(0xD97706),
            Color::srgb(0xFFFFFF),
        )
    } else {
        (
            "AUTO-EXPECT",
            tokens.header_bg,
            tokens.accent_border,
            tokens.terminal_fg,
            tokens.badge_bg,
            tokens.badge_fg,
        )
    };

    let badge = el()
        .key("vard-auto-expect-badge")
        .px(6.0)
        .py(1.5)
        .radius(4.0)
        .fill(badge_bg)
        .child(
            text(badge_label)
                .font(TextStyle::new(10.0, 700.0).mono())
                .color(badge_fg),
        );

    let msg = text(format!(
        "Pane #{} [{}]: {}",
        notice.pane_id.0, notice.rule_id, notice.summary
    ))
    .key("vard-auto-expect-text")
    .font(TextStyle::new(11.5, 500.0).mono().lh(16.0))
    .color(fg)
    .truncate()
    .shrink();

    let dismiss_btn = el()
        .key(AUTO_EXPECT_DISMISS_BTN_KEY)
        .role("button")
        .label("Dismiss Auto-Expect Notice")
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(bg)
        .border(1.0, border.alpha(0.6))
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            tx.instant();
            app.dispatch_input(TickInput::Command(AppCommand::DismissAutoExpectNotice), tx);
        })
        .child(text("×").font(TextStyle::new(11.5, 700.0).mono()).color(fg));

    Some(
        row()
            .key(AUTO_EXPECT_NOTICE_KEY)
            .role("status")
            .label(format!("Auto-Expect notice: {}", notice.summary))
            .w_full()
            .px(10.0)
            .py(5.0)
            .gap(8.0)
            .radius(6.0)
            .fill(bg)
            .border(1.0, border)
            .items_center()
            .child(badge)
            .child(msg)
            .child(rune::spacer())
            .child(dismiss_btn),
    )
}

fn build_managed_include_guidance_banner(
    state: &AppState,
    tokens: &app_kit::EnvironmentTokens,
) -> Option<El> {
    if !state.vault_status.managed_export_enabled || state.vault_status.managed_include_configured {
        return None;
    }
    Some(
        row()
            .key(VARD_CONF_INCLUDE_BANNER_KEY)
            .w_full()
            .px(10.0)
            .py(5.0)
            .radius(6.0)
            .fill(tokens.header_bg)
            .border(1.0, tokens.accent_border.alpha(0.55))
            .items_center()
            .child(
                text(
                    "Managed export writes ~/.ssh/config.d/vard.conf. Add `Include config.d/vard.conf` to ~/.ssh/config manually (Vard never edits ~/.ssh/config).",
                )
                .font(TextStyle::new(11.0, 500.0).mono().lh(16.0))
                .color(tokens.terminal_fg)
                .truncate(),
            ),
    )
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

fn build_vault_lock_screen(app: &DesktopApp) -> El {
    let tokens = &app.app_state.active_tokens;
    let status = &app.app_state.vault_status;
    let (title, subtitle) = match &status.lock_state {
        VaultLockState::KeyringUnavailableFallbackRequired { reason } => (
            "OS Keyring Unavailable — Create Argon2id Master Password",
            format!("Fallback required ({reason}). Enter a new master password and press Enter."),
        ),
        VaultLockState::Locked { .. } | VaultLockState::Unlocked { .. } => (
            "Vard Vault Locked",
            "Enter your Argon2id master password and press Enter to unlock.".to_owned(),
        ),
    };

    let masked = if app.app_state.vault_password_input.is_empty() {
        "Master password...".to_owned()
    } else {
        "*".repeat(app.app_state.vault_password_input.expose().chars().count())
    };

    let mut card = col()
        .key("vault-lock-screen")
        .w(460.0)
        .px(20.0)
        .py(20.0)
        .gap(12.0)
        .radius(8.0)
        .fill(tokens.header_bg)
        .child(
            text(title)
                .key("vault-lock-title")
                .font(TextStyle::new(16.0, 700.0))
                .color(tokens.terminal_fg),
        )
        .child(
            text(subtitle)
                .key("vault-lock-subtitle")
                .font(TextStyle::new(12.0, 400.0))
                .color(tokens.status_fg),
        )
        .child(
            el().key("vault-password-box")
                .w_full()
                .px(12.0)
                .py(10.0)
                .radius(6.0)
                .fill(tokens.surface_bg)
                .child(
                    text(masked)
                        .font(TextStyle::new(13.0, 500.0).mono())
                        .color(tokens.terminal_fg),
                ),
        );

    if let Some(err) = &status.last_error {
        card = card.child(
            text(err.clone())
                .key("vault-lock-error")
                .font(TextStyle::new(12.0, 600.0))
                .color(tokens.badge_bg),
        );
    }

    col()
        .key("vard-root")
        .w_full()
        .h_full()
        .px(24.0)
        .py(24.0)
        .fill(tokens.surface_bg)
        .child(card)
}

fn translate_rune_key(event: &KeyEvent) -> Option<(TerminalKey, TerminalModifiers)> {
    let mut mods = translate_rune_mods(event.mods);

    let key = match &event.key {
        Key::Text(s) => TerminalKey::Text(s.clone()),
        Key::Command(ch) => {
            // On Windows/Linux, `Key::Command(c)` represents Ctrl+<c>; preserve Ctrl for PTY.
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
    let headless = is_headless_cli_invocation(&args);
    let plugin_launch = PluginLaunchConfig::parse_from(&args, |var| std::env::var(var).ok());

    let spec = AppSpec {
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        scenes: headless_scenes::HEADLESS_SCENES,
        ..AppSpec::new("Vard", WINDOW_SIZE, DesktopApp::new_loopback, view)
    };

    let app = App::new(spec)
        .init(move || {
            if headless {
                DesktopApp::new_loopback().with_plugin_launch(&plugin_launch)
            } else {
                let vault = VaultBootstrapConfig::os_default();
                let app = if let Some(launch) = SshLaunchConfig::from_env_and_args() {
                    DesktopApp::new_ssh_with_vault(launch, vault)
                } else {
                    let layout_path = vault.default_layout_path();
                    DesktopApp::new_restoring_layout(layout_path, Some(vault))
                }
                .with_plugin_launch(&plugin_launch);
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
