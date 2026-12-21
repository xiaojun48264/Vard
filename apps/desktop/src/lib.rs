//! Vard desktop application shell (Tier 4).
//!
//! Aggregates `AppState` and `DesktopHost`, runs the unidirectional 4-phase tick loop on every
//! Rune frame (`Ingest -> Derive -> React -> Persist`), and renders the single Milestone 1
//! terminal Pane via `feature-terminal-surface`.

#![forbid(unsafe_code)]

pub mod host;
pub mod tick;
pub mod vault_runtime;

pub use host::DesktopHost;
pub use tick::AppState;

use app_kernel::{Environment, PaneId, VaultHost, VaultLockState};
use rune::{AppSpec, Cx, El, Key, KeyEvent, TextStyle, Tx, Waker, col, el, text};
use vt_core::{TerminalKey, TerminalModifiers};

use crate::tick::{FrameCtx, TickInput, run_tick};
use crate::vault_runtime::VaultBootstrapConfig;

const INITIAL_PANE_ID: PaneId = PaneId(1);
const WINDOW_SIZE: (f32, f32) = (960.0, 620.0);

/// Root Rune application state pairing `AppState` with the live `DesktopHost`.
pub struct DesktopApp {
    pub app_state: AppState,
    pub host: DesktopHost,
    last_now: f64,
    last_dark: bool,
}

impl DesktopApp {
    pub fn new() -> Self {
        Self {
            app_state: AppState::new(INITIAL_PANE_ID),
            host: DesktopHost::new(INITIAL_PANE_ID, "local-dev", Environment::Dev),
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

fn poll(app: &mut DesktopApp, now: f64, _tx: &mut Tx) -> bool {
    app.step_tick(now, app.last_dark)
}

pub fn on_key(app: &mut DesktopApp, event: &KeyEvent, _tx: &mut Tx) -> bool {
    let Some((key, mods)) = translate_rune_key(event) else {
        return false;
    };
    app.app_state.push_input(TickInput::Key { key, mods });
    app.step_tick(app.last_now, app.last_dark);
    true
}

pub fn view(app: &DesktopApp, _cx: &mut Cx<DesktopApp>) -> El {
    let tokens = &app.app_state.active_tokens;

    if !app.app_state.vault_status.lock_state.is_unlocked() {
        return build_vault_lock_screen(app);
    }

    let summary = app.host.summary();

    let viewport = app
        .app_state
        .terminal
        .build_viewport(tokens)
        .on_layout(|app: &mut DesktopApp, [_x, _y, w, h]| {
            app.app_state.push_input(TickInput::ViewportResized {
                width_pt: w,
                height_pt: h,
            });
            app.step_tick(app.last_now, app.last_dark);
        })
        .on_wheel(|app: &mut DesktopApp, ev, _tx: &mut Tx| {
            // Positive dy moves content down (scrolling up into scrollback history).
            let lines = if ev.dy.abs() < 1.0 {
                0
            } else {
                (ev.dy / 16.0).round() as i32
            };
            if lines != 0 {
                app.app_state.push_input(TickInput::ScrollLines(lines));
                app.step_tick(app.last_now, app.last_dark);
                true
            } else {
                false
            }
        });

    let pane = app
        .app_state
        .terminal
        .build_pane_frame(summary, tokens, viewport);

    col()
        .key("vard-root")
        .w_full()
        .h_full()
        .px(8.0)
        .py(8.0)
        .fill(tokens.surface_bg)
        .child(pane)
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
        "*".repeat(app.app_state.vault_password_input.len())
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
    let mut mods = TerminalModifiers {
        ctrl: event.mods.ctrl,
        alt: event.mods.alt,
        shift: event.mods.shift,
        super_key: event.mods.logo,
    };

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
            || DesktopApp::new_with_vault(VaultBootstrapConfig::os_default()),
            view,
        )
    };
    rune::run(spec);
}
