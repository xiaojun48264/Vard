//! Vard desktop application shell (Tier 4).
//!
//! Aggregates `AppState` and `DesktopHost`, runs the unidirectional 4-phase tick loop on every
//! Rune frame (`Ingest -> Derive -> React -> Persist`), and renders the single Milestone 1
//! terminal Pane via `feature-terminal-surface`.

#![forbid(unsafe_code)]

pub mod auth_dialog;
pub mod host;
pub mod session_bridge;
pub mod ssh_launch;
pub mod tick;
pub mod vault_runtime;

pub use host::DesktopHost;
pub use ssh_launch::SshLaunchConfig;
pub use tick::AppState;

use app_kernel::{AppEvent, Environment, PaneId, VaultHost, VaultLockState};
use feature_terminal_surface::{HoverCardHandlers, HoverLinkAction};
use rune::{
    App, AppSpec, Color, Cx, El, Ime, Key, KeyEvent, Mods, PasteHandler, Phase, PointerButton,
    TextStyle, Tx, TxHandler, Waker, col, el, row, text,
};
use ssh_core::TransportSessionState;
use vt_core::{MouseButton, TerminalKey, TerminalModifiers};

use crate::tick::{FrameCtx, TickInput, run_tick};
use crate::vault_runtime::VaultBootstrapConfig;

const INITIAL_PANE_ID: PaneId = PaneId(1);
const WINDOW_SIZE: (f32, f32) = (960.0, 620.0);
pub const STATUS_BANNER_KEY: &str = "pane-status-banner";

/// Root Rune application state pairing `AppState` with the live `DesktopHost`.
pub struct DesktopApp {
    pub app_state: AppState,
    pub host: DesktopHost,
    last_now: f64,
    last_dark: bool,
}

impl DesktopApp {
    pub fn new() -> Self {
        if let Some(launch) = SshLaunchConfig::from_env_and_args() {
            return Self::new_ssh(launch);
        }
        Self::new_loopback()
    }

    /// Creates the local loopback demo Pane (default when no `--ssh` host is provided).
    pub fn new_loopback() -> Self {
        let mut app_state = AppState::new(INITIAL_PANE_ID);
        app_state.transport_state = TransportSessionState::Connected;
        Self {
            app_state,
            host: DesktopHost::new(INITIAL_PANE_ID, "local-dev", Environment::Dev),
            last_now: 0.0,
            last_dark: true,
        }
    }

    /// Creates a real `russh` SSH2 PTY Pane backed by `DesktopHost::connect_ssh` with an ephemeral
    /// in-memory Vault (safe for tests without touching OS Keyring or `~/.ssh/config`).
    pub fn new_ssh(launch: SshLaunchConfig) -> Self {
        let mut app_state = AppState::new(INITIAL_PANE_ID);
        app_state.transport_state = TransportSessionState::Connecting;
        app_state.active_tokens =
            app_kit::EnvironmentTokens::for_environment(launch.environment, true);
        Self {
            app_state,
            host: DesktopHost::connect_ssh(INITIAL_PANE_ID, launch),
            last_now: 0.0,
            last_dark: true,
        }
    }

    /// Creates a `DesktopApp` wired to an explicit **Vault** bootstrap configuration (used both
    /// by native launch with OS Keyring / `~/.ssh/config` and by deterministic Vault tests).
    pub fn new_with_vault(config: VaultBootstrapConfig) -> Self {
        let host =
            DesktopHost::new_with_vault(INITIAL_PANE_ID, "local-dev", Environment::Dev, config);
        let mut app_state = AppState::new(INITIAL_PANE_ID);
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
        let mut app_state = AppState::new(INITIAL_PANE_ID);
        app_state.transport_state = TransportSessionState::Connecting;
        app_state.active_tokens =
            app_kit::EnvironmentTokens::for_environment(launch.environment, true);
        let host = DesktopHost::connect_ssh_with_vault(INITIAL_PANE_ID, launch, config);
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
        self.app_state.push_input(input);
        let changed = self.step_tick(self.last_now, self.last_dark);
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
                | AppEvent::VaultUnlocked { .. }
                | AppEvent::VaultLocked { .. }
                | AppEvent::VaultUnlockFailed { .. }
                | AppEvent::VaultKeyringUnavailable { .. }
                | AppEvent::VaultPersisted
                | AppEvent::VardSshConfigPersisted { .. }
                | AppEvent::PersistFailed { .. } => {}
            }
        }
    }

    /// Drives one 4-phase tick directly (used by Rune headless integration tests).
    pub fn step_tick_for_test(&mut self, now_secs: f64) -> bool {
        self.step_tick(now_secs, self.last_dark)
    }
}

impl Default for DesktopApp {
    fn default() -> Self {
        Self::new()
    }
}

fn setup(app: &mut DesktopApp, waker: Waker) {
    app.host.set_waker(waker);
}

fn poll(app: &mut DesktopApp, now: f64, tx: &mut Tx) -> bool {
    let changed = app.step_tick(now, app.last_dark);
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

pub fn view(app: &DesktopApp, _cx: &mut Cx<DesktopApp>) -> El {
    let tokens = &app.app_state.active_tokens;

    let paste_handler = PasteHandler::new(|app: &mut DesktopApp, text: &str, tx: &mut Tx| {
        app.dispatch_input(TickInput::Paste(text.to_owned()), tx);
    });

    if !app.app_state.vault_status.lock_state.is_unlocked() {
        return build_vault_lock_screen(app).on_paste_handler(paste_handler);
    }

    let summary = app.host.summary();

    let viewport = app
        .app_state
        .terminal
        .build_viewport(tokens)
        .pointer_buttons([PointerButton::Secondary, PointerButton::Middle])
        .on_layout(|app: &mut DesktopApp, [x, y, w, h]| {
            app.app_state
                .push_input(TickInput::ViewportOrigin { x_pt: x, y_pt: y });
            app.dispatch_input_no_tx(TickInput::ViewportResized {
                width_pt: w,
                height_pt: h,
            });
        })
        .on_drag(|app: &mut DesktopApp, drag, tx: &mut Tx| {
            let Some(button) = translate_pointer_button(tx.button()) else {
                return;
            };
            let input = match drag.phase {
                Phase::Down => TickInput::PointerDown {
                    x_pt: drag.x,
                    y_pt: drag.y,
                    button,
                    mods: translate_rune_mods(drag.press_mods()),
                },
                Phase::Move => TickInput::PointerDrag {
                    x_pt: drag.x,
                    y_pt: drag.y,
                    button,
                    mods: translate_rune_mods(tx.mods()),
                },
                Phase::Up => TickInput::PointerUp {
                    x_pt: drag.x,
                    y_pt: drag.y,
                    button,
                    mods: translate_rune_mods(tx.mods()),
                    cancelled: drag.cancelled(),
                },
            };
            app.dispatch_input(input, tx);
        })
        .on_pointer_move_local(|app: &mut DesktopApp, ev, tx: &mut Tx| {
            app.dispatch_input(
                TickInput::PointerMove {
                    x_pt: ev.x,
                    y_pt: ev.y,
                    mods: translate_rune_mods(tx.mods()),
                },
                tx,
            );
        })
        .on_hover_change(|app: &mut DesktopApp, over, tx: &mut Tx| {
            if !over {
                app.dispatch_input(TickInput::PointerLeave, tx);
            }
        })
        .on_wheel(|app: &mut DesktopApp, ev, tx: &mut Tx| {
            // Positive dy moves content down (scrolling up into scrollback history / WheelUp).
            let lines = if ev.dy.abs() < 1.0 {
                0
            } else {
                (ev.dy / 16.0).round() as i32
            };
            if lines != 0 {
                app.dispatch_input(
                    TickInput::Wheel {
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

    let pane = app
        .app_state
        .terminal
        .build_pane_frame(summary, tokens, viewport);

    let mut base = col()
        .key("vard-root")
        .w_full()
        .h_full()
        .px(8.0)
        .py(8.0)
        .gap(6.0)
        .fill(tokens.surface_bg);

    if let Some(banner) = build_status_banner(&app.app_state, tokens) {
        base = base.child(banner);
    }

    let base = base.child(pane);

    let mut overlays = Vec::new();
    if !app.app_state.auth_dialog.is_open() {
        let mut hover_overlays = Vec::new();
        let hover_handlers = HoverCardHandlers {
            on_copy: Some(TxHandler::new(|app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(TickInput::HoverLinkAction(HoverLinkAction::CopyTarget), tx);
            })),
            on_open_url: Some(TxHandler::new(|app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(TickInput::HoverLinkAction(HoverLinkAction::OpenUrl), tx);
            })),
            on_insert_path: Some(TxHandler::new(|app: &mut DesktopApp, tx: &mut Tx| {
                app.dispatch_input(TickInput::HoverLinkAction(HoverLinkAction::InsertPath), tx);
            })),
        };
        app.app_state.terminal.build_hover_card_overlay(
            tokens,
            hover_handlers,
            &mut hover_overlays,
        );
        for overlay in hover_overlays {
            let overlay = overlay.on_hover_change(|app: &mut DesktopApp, over, tx: &mut Tx| {
                app.dispatch_input(TickInput::HoverCardHovered(over), tx);
            });
            overlays.push(overlay);
        }
    }

    let overlays_before_dialog = overlays.len();
    auth_dialog::build_auth_dialog(
        &app.app_state.auth_dialog,
        &summary.host_label,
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

    let root = if overlays.is_empty() {
        base
    } else {
        rune_kit::root(base, overlays)
    };

    // Attach paste handler to the outermost root so clipboard paste works even while non-modal
    // overlays (such as `HoverCard`) are open.
    root.on_paste_handler(paste_handler)
}

fn build_status_banner(state: &AppState, tokens: &app_kit::EnvironmentTokens) -> Option<El> {
    let mut parts: Vec<String> = Vec::new();
    let mut is_error = false;

    match state.transport_state {
        TransportSessionState::Connected => {}
        TransportSessionState::Connecting => {
            parts.push("Connecting to SSH host...".to_owned());
        }
        TransportSessionState::Disconnected => {
            parts.push("Disconnected".to_owned());
            is_error = true;
        }
        TransportSessionState::Reconnecting { attempt } => {
            parts.push(format!("Reconnecting (attempt {attempt})..."));
        }
    }

    if let Some(err) = state.last_transport_error.as_deref() {
        parts.push(err.to_owned());
        is_error = true;
    }

    let drops = state.terminal.backpressure_drops();
    if drops > 0 {
        parts.push(format!("PTY backpressure: {drops} dropped"));
    }

    if parts.is_empty() {
        return None;
    }

    let (bg, border, fg) = if is_error {
        (
            Color::srgb(0x450A0A),
            Color::srgb(0xEF4444),
            Color::srgb(0xFECACA),
        )
    } else {
        (tokens.header_bg, tokens.accent_border, tokens.terminal_fg)
    };

    Some(
        row()
            .key(STATUS_BANNER_KEY)
            .w_full()
            .px(10.0)
            .py(5.0)
            .radius(6.0)
            .fill(bg)
            .border(1.0, border)
            .items_center()
            .child(
                text(parts.join(" · "))
                    .font(TextStyle::new(11.5, 600.0).mono().lh(16.0))
                    .color(fg),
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
        ..AppSpec::new("Vard", WINDOW_SIZE, DesktopApp::new, view)
    }
}

/// Launches the Vard native desktop application (or runs headless when passed `--snap`/`--tree`).
pub fn run_native() {
    let spec = AppSpec {
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        ..AppSpec::new(
            "Vard",
            WINDOW_SIZE,
            || {
                let vault = VaultBootstrapConfig::os_default();
                if let Some(launch) = SshLaunchConfig::from_env_and_args() {
                    DesktopApp::new_ssh_with_vault(launch, vault)
                } else {
                    DesktopApp::new_with_vault(vault)
                }
            },
            view,
        )
    };
    App::new(spec).on_ime(on_ime).run();
}
