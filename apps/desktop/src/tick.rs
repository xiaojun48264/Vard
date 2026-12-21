//! Strict unidirectional 4-phase tick loop (`Ingest -> Derive -> React -> Persist`).
//!
//! Designed for deterministic unit testing via Fake `*Host` adapters without booting GPU or Tokio
//! (`docs/architecture.md` §5, §8).

use std::collections::VecDeque;

use app_kernel::{
    AppCommand, AppEvent, Environment, PaneId, PersistTarget, PtySendResult, RedactedString,
    TerminalHost, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode, WorkspaceHost,
};
use app_kit::EnvironmentTokens;
use feature_terminal_surface::TerminalSurfaceState;
use vt_core::{PtyOutbound, TerminalKey, TerminalModifiers, VtControl};

/// Default persistence debounce window (`docs/architecture.md` §5 Phase 4).
pub const PERSIST_DEBOUNCE_SECS: f64 = 0.5;

/// Per-frame timing and appearance context passed into `run_tick`.
#[derive(Clone, Copy, Debug)]
pub struct FrameCtx {
    pub now_secs: f64,
    pub dark: bool,
}

/// UI inputs buffered before `phase_react` runs.
#[derive(Clone, Debug, PartialEq)]
pub enum TickInput {
    Key {
        key: TerminalKey,
        mods: TerminalModifiers,
    },
    ScrollLines(i32),
    ViewportResized {
        width_pt: f32,
        height_pt: f32,
    },
    SetVisible(bool),
    Command(AppCommand),
}

/// Tier-4 host seam required by the 4-phase tick loop and central `AppCommand` router.
///
/// Keeping `send_vt_control` and `try_send_pty` here (rather than on Tier-2 `TerminalHost`)
/// guarantees features route all side-effecting PTY/VT traffic through `AppCommand`.
pub trait TickHost: TerminalHost + WorkspaceHost + VaultHost {
    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool;
    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult;
    fn pop_command(&mut self) -> Option<AppCommand>;
    fn take_layout_dirty(&mut self) -> bool;
    /// Schedules asynchronous background persistence (never performs sync I/O on the UI thread).
    fn schedule_async_persist(&mut self);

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

    /// Non-blocking Vault `Ingest` hook (persist completions + auto-lock evaluation).
    fn ingest_vault(&mut self, _now_secs: f64) -> bool {
        false
    }

    /// Refreshes Vault idle timer on user activity while unlocked.
    fn record_vault_activity(&mut self, _now_secs: f64) {}

    /// Executes a Vault lifecycle `AppCommand` during `React`.
    fn handle_vault_command(&mut self, _cmd: AppCommand, _now_secs: f64) -> bool {
        false
    }
}

/// Root desktop state aggregating `app-kernel` derived state and Tier-2 feature slices.
#[derive(Debug)]
pub struct AppState {
    pub terminal: TerminalSurfaceState,
    pub active_tokens: EnvironmentTokens,
    pub vault_status: VaultStatusProjection,
    pub vault_password_input: RedactedString,
    pending_inputs: VecDeque<TickInput>,
    layout_dirty_since: Option<f64>,
    vault_dirty_since: Option<f64>,
    vard_ssh_config_dirty_since: Option<f64>,
}

impl AppState {
    pub fn new(pane_id: PaneId) -> Self {
        Self {
            terminal: TerminalSurfaceState::new(pane_id),
            active_tokens: EnvironmentTokens::for_environment(Environment::Dev, true),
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
                last_error: None,
            },
            vault_password_input: RedactedString::default(),
            pending_inputs: VecDeque::new(),
            layout_dirty_since: None,
            vault_dirty_since: None,
            vard_ssh_config_dirty_since: None,
        }
    }

    pub fn push_input(&mut self, input: TickInput) {
        self.pending_inputs.push_back(input);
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
    let mut changed = state.terminal.ingest(host);
    changed |= host.ingest_vault(frame.now_secs);
    let latest_vault = host.vault_status();
    if state.vault_status != latest_vault {
        state.vault_status = latest_vault;
        changed = true;
    }
    changed
}

/// Phase 2 (`Derive`): pure computation of UI projections and focused-Pane environment tokens.
pub fn phase_derive(state: &mut AppState, host: &mut dyn TickHost, frame: &FrameCtx) -> bool {
    let focused_environment = host
        .focused_pane()
        .and_then(|id| host.pane_summary(id))
        .map(|s| s.environment)
        .unwrap_or(Environment::Dev);

    if state.active_tokens.environment != focused_environment
        || state.active_tokens.dark != frame.dark
    {
        state.active_tokens = EnvironmentTokens::for_environment(focused_environment, frame.dark);
        true
    } else {
        false
    }
}

/// Phase 3 (`React`): process inputs, emit `VtControl` / non-blocking `try_send` PTY traffic,
/// and route queued `AppCommand`s deterministically.
pub fn phase_react(state: &mut AppState, host: &mut dyn TickHost, frame: &FrameCtx) -> bool {
    let mut changed = false;
    let vault_unlocked = state.vault_status.lock_state.is_unlocked();

    while let Some(input) = state.pending_inputs.pop_front() {
        match input {
            TickInput::Key { key, mods } => {
                if !vault_unlocked {
                    changed |= react_vault_lock_key(state, host, &key, mods);
                } else {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.terminal.react_key(&key, mods, host);
                }
            }
            TickInput::ScrollLines(delta) => {
                if vault_unlocked {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.terminal.react_scroll_lines(delta, host);
                }
            }
            TickInput::ViewportResized {
                width_pt,
                height_pt,
            } => {
                changed |= state
                    .terminal
                    .react_viewport_resize(width_pt, height_pt, host);
            }
            TickInput::SetVisible(visible) => {
                changed |= state.terminal.react_set_visible(visible, host);
            }
            TickInput::Command(cmd) => {
                host.push_command(cmd);
                changed = true;
            }
        }
    }

    while let Some(cmd) = host.pop_command() {
        changed |= route_command(state, host, cmd, frame.now_secs);
    }

    changed
}

fn react_vault_lock_key(
    state: &mut AppState,
    host: &mut dyn TickHost,
    key: &TerminalKey,
    mods: TerminalModifiers,
) -> bool {
    if mods.ctrl || mods.alt || mods.super_key {
        return false;
    }
    match key {
        TerminalKey::Text(text) => {
            state.vault_password_input.push_str(text);
            true
        }
        TerminalKey::Backspace => state.vault_password_input.pop().is_some(),
        TerminalKey::Escape => {
            let had_input = !state.vault_password_input.is_empty();
            state.vault_password_input.clear();
            had_input
        }
        TerminalKey::Enter => {
            let password = std::mem::take(&mut state.vault_password_input);
            let cmd = match state.vault_status.lock_state {
                VaultLockState::KeyringUnavailableFallbackRequired { .. } => {
                    AppCommand::InitializeVaultArgon2 { password }
                }
                VaultLockState::Locked { .. } | VaultLockState::Unlocked { .. } => {
                    AppCommand::UnlockVaultWithPassword { password }
                }
            };
            host.push_command(cmd);
            true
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
    if host.try_send_pty(pane_id, outbound) == PtySendResult::Full {
        state.terminal.record_backpressure_drop();
        host.emit_event(AppEvent::PtyBackpressure { pane_id });
    }
}

fn route_command(
    state: &mut AppState,
    host: &mut dyn TickHost,
    cmd: AppCommand,
    now_secs: f64,
) -> bool {
    match cmd {
        AppCommand::FocusPane(pane_id) => {
            host.set_focused_pane(pane_id);
            state
                .terminal
                .set_focused(state.terminal.pane_id() == pane_id);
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
        AppCommand::SetPaneVisibility { pane_id, visible } => {
            let _ = host.send_vt_control(pane_id, VtControl::SetVisible(visible));
            true
        }
        AppCommand::SendPtyBytes { pane_id, bytes } => {
            send_pty_nonblocking(state, host, pane_id, PtyOutbound::Bytes(bytes));
            true
        }
        AppCommand::SendPtySignal { pane_id, signal } => {
            send_pty_nonblocking(state, host, pane_id, PtyOutbound::Signal(signal));
            true
        }
        AppCommand::UpdatePaneTitle { pane_id, title } => {
            host.update_pane_title(pane_id, title.clone());
            host.emit_event(AppEvent::PaneTitleChanged { pane_id, title });
            true
        }
        AppCommand::UpdatePaneCwd { pane_id, cwd } => {
            host.update_pane_cwd(pane_id, cwd.clone());
            host.emit_event(AppEvent::PaneCwdChanged { pane_id, cwd });
            true
        }
        AppCommand::RingBell { pane_id } => {
            if state.terminal.pane_id() == pane_id {
                state.terminal.record_bell();
            }
            host.emit_event(AppEvent::PaneBell { pane_id });
            true
        }
        cmd @ (AppCommand::UnlockVaultWithPassword { .. }
        | AppCommand::InitializeVaultArgon2 { .. }
        | AppCommand::LockVault
        | AppCommand::SwitchVaultToArgon2 { .. }
        | AppCommand::SwitchVaultToKeyring
        | AppCommand::ReloadSshConfig
        | AppCommand::ExportManagedSshConfig) => {
            if matches!(cmd, AppCommand::LockVault) {
                state.vault_password_input.clear();
            }
            let handled = host.handle_vault_command(cmd, now_secs);
            state.vault_status = host.vault_status();
            handled
        }
    }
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
