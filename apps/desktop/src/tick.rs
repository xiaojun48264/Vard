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
use feature_terminal_surface::{HoverLinkAction, TerminalSurfaceState};
use ssh_core::{AuthChallenge, SshEvent, TransportSessionState};
use vt_core::{GridPos, MouseButton, PtyOutbound, TerminalKey, TerminalModifiers, VtControl};

use crate::auth_dialog::{AuthDialogAction, AuthDialogState};

/// Default persistence debounce window (`docs/architecture.md` §5 Phase 4).
pub const PERSIST_DEBOUNCE_SECS: f64 = 0.5;
/// Bounded UI-side retry queue capacity when `tx_pty_input` returns `PtySendResult::Full`.
pub const PENDING_PTY_OUTBOUND_CAPACITY: usize = 64;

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
    ViewportOrigin {
        x_pt: f32,
        y_pt: f32,
    },
    ViewportResized {
        width_pt: f32,
        height_pt: f32,
    },
    SetVisible(bool),
    Paste(String),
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
    Command(AppCommand),
}

/// Tier-4 host seam required by the 4-phase tick loop and central `AppCommand` router.
///
/// Keeping `send_vt_control` and `try_send_pty` here (rather than on Tier-2 `TerminalHost`)
/// guarantees features route all side-effecting PTY/VT traffic through `AppCommand`.
pub trait TickHost: TerminalHost + WorkspaceHost + VaultHost {
    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool;
    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult;
    fn request_copy_selection(&mut self, pane_id: PaneId, start: GridPos, end: GridPos) -> bool;
    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)>;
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
    /// Updates the Pane's connected indicator in workspace metadata.
    fn set_pane_connected(&mut self, _pane_id: PaneId, _connected: bool) {}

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
    pub auth_dialog: AuthDialogState,
    pub transport_state: TransportSessionState,
    pub last_transport_error: Option<String>,
    pub vault_status: VaultStatusProjection,
    pub vault_password_input: RedactedString,
    pending_inputs: VecDeque<TickInput>,
    pending_pty_outbound: VecDeque<(PaneId, PtyOutbound)>,
    last_key_handled: bool,
    layout_dirty_since: Option<f64>,
    vault_dirty_since: Option<f64>,
    vard_ssh_config_dirty_since: Option<f64>,
}

impl AppState {
    pub fn new(pane_id: PaneId) -> Self {
        Self {
            terminal: TerminalSurfaceState::new(pane_id),
            active_tokens: EnvironmentTokens::for_environment(Environment::Dev, true),
            auth_dialog: AuthDialogState::default(),
            transport_state: TransportSessionState::Disconnected,
            last_transport_error: None,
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
            pending_pty_outbound: VecDeque::new(),
            last_key_handled: false,
            layout_dirty_since: None,
            vault_dirty_since: None,
            vard_ssh_config_dirty_since: None,
        }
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
    for (pane_id, text) in host.drain_completed_copies() {
        if !text.is_empty() {
            host.emit_event(AppEvent::ClipboardCopyReady { pane_id, text });
            changed = true;
        }
    }

    for challenge in host.drain_auth_challenges() {
        changed |= state.auth_dialog.enqueue(challenge);
    }

    let pane_id = state.terminal.pane_id();
    for event in host.drain_ssh_events() {
        changed = true;
        match event {
            SshEvent::StateChanged {
                state: next_state, ..
            } => {
                state.transport_state = next_state;
                host.set_pane_connected(pane_id, next_state == TransportSessionState::Connected);
                if next_state == TransportSessionState::Connected {
                    state.last_transport_error = None;
                }
            }
            SshEvent::Error { message, .. } => {
                state.last_transport_error = Some(message);
            }
            SshEvent::ChannelClosed { .. } => {
                host.set_pane_connected(pane_id, false);
            }
        }
    }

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
    let mut changed = flush_pending_pty_outbound(state, host);
    let vault_unlocked = state.vault_status.lock_state.is_unlocked();

    while let Some(input) = state.pending_inputs.pop_front() {
        match input {
            TickInput::Key { key, mods } => {
                let handled = if !vault_unlocked {
                    react_vault_lock_key(state, host, &key, mods)
                } else if state.auth_dialog.is_open() {
                    host.record_vault_activity(frame.now_secs);
                    state.auth_dialog.handle_key(&key, mods)
                } else {
                    host.record_vault_activity(frame.now_secs);
                    state.terminal.react_key(&key, mods, host)
                };
                state.last_key_handled = handled;
                changed |= handled;
            }
            TickInput::ScrollLines(delta) => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.terminal.react_scroll_lines(delta, host);
                }
            }
            TickInput::ViewportOrigin { x_pt, y_pt } => {
                state.terminal.set_viewport_origin(x_pt, y_pt);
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
            TickInput::Paste(text) => {
                if !vault_unlocked {
                    changed |= append_vault_password_text(state, &text);
                } else if state.auth_dialog.is_open() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.auth_dialog.handle_paste(&text);
                } else {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.terminal.react_paste(&text, host);
                }
            }
            TickInput::ImePreedit { text, cursor_range } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    changed |= state.terminal.react_ime_preedit(text, cursor_range);
                }
            }
            TickInput::ImeCommit(text) => {
                if !vault_unlocked {
                    changed |= append_vault_password_text(state, &text);
                } else if state.auth_dialog.is_open() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.auth_dialog.handle_ime_commit(&text);
                } else {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.terminal.react_ime_commit(&text, host);
                }
            }
            TickInput::ImeCancel => {
                changed |= state.terminal.react_ime_cancel();
            }
            TickInput::PointerDown {
                x_pt,
                y_pt,
                button,
                mods,
            } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state
                        .terminal
                        .react_pointer_down(x_pt, y_pt, button, mods, host);
                }
            }
            TickInput::PointerDrag {
                x_pt,
                y_pt,
                button,
                mods,
            } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    changed |= state
                        .terminal
                        .react_pointer_drag(x_pt, y_pt, button, mods, host);
                }
            }
            TickInput::PointerUp {
                x_pt,
                y_pt,
                button,
                mods,
                cancelled,
            } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    changed |= state
                        .terminal
                        .react_pointer_up(x_pt, y_pt, button, mods, cancelled, host);
                }
            }
            TickInput::PointerMove { x_pt, y_pt, mods } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    changed |= state.terminal.react_pointer_move(x_pt, y_pt, mods, host);
                }
            }
            TickInput::Wheel {
                x_pt,
                y_pt,
                delta_lines,
                mods,
            } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state
                        .terminal
                        .react_wheel(x_pt, y_pt, delta_lines, mods, host);
                }
            }
            TickInput::PointerSelectStart { x_pt, y_pt } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    changed |= state.terminal.react_pointer_select_start(x_pt, y_pt);
                }
            }
            TickInput::PointerSelectMove { x_pt, y_pt } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    changed |= state.terminal.react_pointer_select_move(x_pt, y_pt);
                }
            }
            TickInput::PointerSelectEnd {
                x_pt,
                y_pt,
                cancelled,
            } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    changed |= state
                        .terminal
                        .react_pointer_select_end(x_pt, y_pt, cancelled);
                }
            }
            TickInput::PointerHover { x_pt, y_pt } => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    changed |= state.terminal.react_pointer_hover(x_pt, y_pt);
                }
            }
            TickInput::PointerLeave => {
                changed |= state.terminal.react_pointer_leave();
            }
            TickInput::HoverCardHovered(hovered) => {
                state.terminal.set_hover_card_hovered(hovered);
                if !hovered {
                    changed |= state.terminal.react_pointer_leave();
                }
            }
            TickInput::HoverLinkAction(action) => {
                if vault_unlocked && !state.auth_dialog.is_open() {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.terminal.react_hover_card_action(action, host);
                }
            }
            TickInput::AuthDialog(action) => {
                if vault_unlocked {
                    host.record_vault_activity(frame.now_secs);
                    changed |= state.auth_dialog.apply_action(action);
                }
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

fn flush_pending_pty_outbound(state: &mut AppState, host: &mut dyn TickHost) -> bool {
    let mut changed = false;
    while let Some((pane_id, outbound)) = state.pending_pty_outbound.pop_front() {
        match host.try_send_pty(pane_id, outbound.clone()) {
            PtySendResult::Sent => {
                changed = true;
            }
            PtySendResult::Full => {
                state.pending_pty_outbound.push_front((pane_id, outbound));
                break;
            }
            PtySendResult::Disconnected => {
                state
                    .pending_pty_outbound
                    .retain(|(queued_pane, _)| *queued_pane != pane_id);
                host.emit_event(AppEvent::PtyDisconnected { pane_id });
                changed = true;
            }
        }
    }
    changed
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
    pushed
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
        TerminalKey::Text(text) => append_vault_password_text(state, text),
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
            host.emit_event(AppEvent::PtyDisconnected { pane_id });
        }
    }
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
        AppCommand::CopySelection {
            pane_id,
            start,
            end,
        } => host.request_copy_selection(pane_id, start, end),
        AppCommand::CopyText { pane_id, text } => {
            host.emit_event(AppEvent::ClipboardCopyReady { pane_id, text });
            true
        }
        AppCommand::RequestClipboardPaste { pane_id } => {
            host.emit_event(AppEvent::ClipboardPasteRequested { pane_id });
            true
        }
        AppCommand::OpenExternalUrl { url } => {
            host.emit_event(AppEvent::OpenExternalUrlRequested { url });
            true
        }
        AppCommand::RequestQuickConnect => {
            host.emit_event(AppEvent::QuickConnectRequested);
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
