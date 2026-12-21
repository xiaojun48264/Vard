//! Vard desktop application shell (Tier 4).
//!
//! Aggregates `AppState` and `DesktopHost`, runs the unidirectional 4-phase tick loop on every
//! Rune frame (`Ingest -> Derive -> React -> Persist`), and renders the single Milestone 1
//! terminal Pane via `feature-terminal-surface`.

#![forbid(unsafe_code)]

pub mod auth_dialog;
pub mod host;
pub mod ssh_launch;
pub mod tick;

pub use host::DesktopHost;
pub use ssh_launch::SshLaunchConfig;
pub use tick::AppState;

use app_kernel::{Environment, PaneId};
use rune::{AppSpec, Cx, El, Key, KeyEvent, Tx, Waker, col};
use vt_core::{TerminalKey, TerminalModifiers};

use crate::tick::{FrameCtx, TickInput, run_tick};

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
        if let Some(launch) = SshLaunchConfig::from_env_and_args() {
            return Self::new_ssh(launch);
        }
        Self::new_loopback()
    }

    /// Creates the local loopback demo Pane (default when no `--ssh` target is provided).
    pub fn new_loopback() -> Self {
        Self {
            app_state: AppState::new(INITIAL_PANE_ID),
            host: DesktopHost::new(INITIAL_PANE_ID, "local-dev", Environment::Dev),
            last_now: 0.0,
            last_dark: true,
        }
    }

    /// Creates a real `russh` SSH2 PTY Pane backed by `DesktopHost::connect_ssh`.
    pub fn new_ssh(launch: SshLaunchConfig) -> Self {
        let mut app_state = AppState::new(INITIAL_PANE_ID);
        app_state.active_tokens =
            app_kit::EnvironmentTokens::for_environment(launch.environment, true);
        Self {
            app_state,
            host: DesktopHost::connect_ssh(INITIAL_PANE_ID, launch),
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

    let base = col()
        .key("vard-root")
        .w_full()
        .h_full()
        .px(8.0)
        .py(8.0)
        .fill(tokens.surface_bg)
        .child(pane);

    let mut overlays = Vec::new();
    auth_dialog::build_auth_dialog(
        &app.app_state.auth_dialog,
        &summary.host_label,
        tokens,
        |app: &mut DesktopApp, action| {
            app.app_state.push_input(TickInput::AuthDialog(action));
            app.step_tick(app.last_now, app.last_dark);
        },
        &mut overlays,
    );

    if overlays.is_empty() {
        base
    } else {
        rune_kit::root(base, overlays)
    }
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
    rune::run(app_spec());
}
