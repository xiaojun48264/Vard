//! Non-blocking modal `AuthChallenge` dialog state and `rune-kit` view builder (`docs/architecture.md` §4.4).
//!
//! Bridges `ssh-core`'s `oneshot::Sender<AuthResponse>` into the unidirectional 4-phase tick loop:
//! - Enqueued during `Ingest` (non-blocking).
//! - Traps keyboard input during `React` so secrets/confirmations never leak into the remote PTY.
//! - `HostKeyMismatch` renders a red warning alert (`Dialog::alert`) that defaults to safe
//!   disconnect (`Reject`), requiring an explicit two-step arm + confirm to send
//!   `AuthResponse::ConfirmHostKeyOverride`.
//! - Dropping/cancelling a challenge drops its `oneshot::Sender`, aborting the handshake cleanly.

use std::collections::VecDeque;
use std::fmt;

use app_kernel::HostId;
use app_kit::EnvironmentTokens;
use rune::{Color, El, TextStyle, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Dialog};
use ssh_core::{AuthChallenge, AuthChallengeKind, AuthResponse};
use tokio::sync::oneshot;
use vt_core::{TerminalKey, TerminalModifiers};

pub const AUTH_DIALOG_KEY: &str = "auth-challenge";
pub const AUTH_DIALOG_PANEL_KEY: &str = "auth-challenge-dialog";

/// User actions dispatched from the `AuthChallenge` modal dialog during `React`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthDialogAction {
    /// Accepts an active `HostKeyTofu` challenge (ignored for `HostKeyMismatch`).
    AcceptTofu,
    /// Step 1 of overriding a `HostKeyMismatch` warning.
    ArmMismatchOverride,
    /// Step 2 of overriding a `HostKeyMismatch` warning (only effective once armed).
    ConfirmMismatchOverride,
    /// Submits the entered secret for `Passphrase` / `KeyboardInteractive` / `Totp`.
    SubmitSecret,
    /// Rejects the active challenge and aborts the handshake safely.
    Reject,
    /// Cancels and drops any active or queued challenges belonging to `HostId` (e.g. Pane closed).
    CancelForHost(HostId),
}

#[derive(Debug)]
struct ActiveChallenge {
    host_id: HostId,
    kind: AuthChallengeKind,
    reply: Option<oneshot::Sender<AuthResponse>>,
}

impl ActiveChallenge {
    fn from_challenge(challenge: AuthChallenge) -> Self {
        Self {
            host_id: challenge.host_id,
            kind: challenge.kind,
            reply: Some(challenge.reply),
        }
    }

    fn send_reply(&mut self, response: AuthResponse) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(response);
        }
    }
}

/// Modal state slice held in `AppState` managing pending SSH `AuthChallenge` prompts.
#[derive(Default)]
pub struct AuthDialogState {
    active: Option<ActiveChallenge>,
    queued: VecDeque<AuthChallenge>,
    secret_input: String,
    mismatch_override_armed: bool,
}

impl fmt::Debug for AuthDialogState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthDialogState")
            .field("active", &self.active)
            .field("queued_len", &self.queued.len())
            .field("secret_input", &"<redacted>")
            .field("mismatch_override_armed", &self.mismatch_override_armed)
            .finish()
    }
}

impl AuthDialogState {
    pub fn is_open(&self) -> bool {
        self.active.is_some()
    }

    pub fn active_kind(&self) -> Option<&AuthChallengeKind> {
        self.active.as_ref().map(|a| &a.kind)
    }

    pub fn active_host_id(&self) -> Option<HostId> {
        self.active.as_ref().map(|a| a.host_id)
    }

    pub fn secret_len(&self) -> usize {
        self.secret_input.chars().count()
    }

    pub fn mismatch_override_armed(&self) -> bool {
        self.mismatch_override_armed
    }

    /// Enqueues a newly ingested `AuthChallenge`, promoting it immediately if idle.
    pub fn enqueue(&mut self, challenge: AuthChallenge) -> bool {
        if self.active.is_none() {
            self.activate(challenge);
        } else {
            self.queued.push_back(challenge);
        }
        true
    }

    /// Applies an explicit dialog action during `React`.
    pub fn apply_action(&mut self, action: AuthDialogAction) -> bool {
        match action {
            AuthDialogAction::AcceptTofu => {
                let is_tofu = matches!(
                    self.active.as_ref().map(|a| &a.kind),
                    Some(AuthChallengeKind::HostKeyTofu { .. })
                );
                if !is_tofu {
                    return false;
                }
                self.finish_active(AuthResponse::Accept);
                true
            }
            AuthDialogAction::ArmMismatchOverride => {
                let is_mismatch = matches!(
                    self.active.as_ref().map(|a| &a.kind),
                    Some(AuthChallengeKind::HostKeyMismatch { .. })
                );
                if !is_mismatch || self.mismatch_override_armed {
                    return false;
                }
                self.mismatch_override_armed = true;
                true
            }
            AuthDialogAction::ConfirmMismatchOverride => {
                let is_mismatch = matches!(
                    self.active.as_ref().map(|a| &a.kind),
                    Some(AuthChallengeKind::HostKeyMismatch { .. })
                );
                if !is_mismatch || !self.mismatch_override_armed {
                    return false;
                }
                self.finish_active(AuthResponse::ConfirmHostKeyOverride);
                true
            }
            AuthDialogAction::SubmitSecret => {
                if !self.accepts_secret_text() {
                    return false;
                }
                let secret = std::mem::take(&mut self.secret_input);
                self.finish_active(AuthResponse::Secret(secret));
                true
            }
            AuthDialogAction::Reject => {
                if self.active.is_none() {
                    return false;
                }
                self.finish_active(AuthResponse::Reject);
                true
            }
            AuthDialogAction::CancelForHost(host_id) => {
                let before_queued = self.queued.len();
                self.queued.retain(|c| c.host_id != host_id);
                let removed_queued = self.queued.len() != before_queued;

                let removed_active = if self.active.as_ref().is_some_and(|a| a.host_id == host_id) {
                    // Drop the active challenge without sending a reply so the oneshot closes
                    // immediately and aborts the handshake.
                    self.active = None;
                    self.secret_input.clear();
                    self.mismatch_override_armed = false;
                    self.promote_next();
                    true
                } else {
                    false
                };
                removed_active || removed_queued
            }
        }
    }

    /// Traps keyboard events while the modal dialog is open so secrets/confirmations never leak
    /// into the remote PTY.
    pub fn handle_key(&mut self, key: &TerminalKey, mods: TerminalModifiers) -> bool {
        let Some(active) = self.active.as_ref() else {
            return false;
        };

        match key {
            TerminalKey::Escape => self.apply_action(AuthDialogAction::Reject),
            TerminalKey::Enter => match active.kind {
                AuthChallengeKind::HostKeyTofu { .. } => {
                    self.apply_action(AuthDialogAction::AcceptTofu)
                }
                // Safe default on MITM warning: Enter disconnects rather than overriding!
                AuthChallengeKind::HostKeyMismatch { .. } => {
                    self.apply_action(AuthDialogAction::Reject)
                }
                AuthChallengeKind::Passphrase { .. }
                | AuthChallengeKind::KeyboardInteractive { .. }
                | AuthChallengeKind::Totp => self.apply_action(AuthDialogAction::SubmitSecret),
            },
            TerminalKey::Backspace => {
                if self.accepts_secret_text() {
                    self.secret_input.pop().is_some()
                } else {
                    false
                }
            }
            TerminalKey::Text(text_input)
                if self.accepts_secret_text() && !mods.ctrl && !mods.alt && !mods.super_key =>
            {
                self.append_secret_text(text_input)
            }
            _ => false,
        }
    }

    /// Feeds pasted text into the active secret prompt (stripping control characters), or ignores
    /// it when the active challenge does not accept secret text.
    pub fn handle_paste(&mut self, text: &str) -> bool {
        self.append_secret_text(text)
    }

    /// Feeds committed IME text into the active secret prompt (stripping control characters), or
    /// ignores it when the active challenge does not accept secret text.
    pub fn handle_ime_commit(&mut self, text: &str) -> bool {
        self.append_secret_text(text)
    }

    fn append_secret_text(&mut self, text_input: &str) -> bool {
        if !self.accepts_secret_text() {
            return false;
        }
        let mut pushed = false;
        for ch in text_input.chars() {
            if !ch.is_control() {
                self.secret_input.push(ch);
                pushed = true;
            }
        }
        pushed
    }

    fn accepts_secret_text(&self) -> bool {
        matches!(
            self.active.as_ref().map(|a| &a.kind),
            Some(
                AuthChallengeKind::Passphrase { .. }
                    | AuthChallengeKind::KeyboardInteractive { .. }
                    | AuthChallengeKind::Totp
            )
        )
    }

    fn activate(&mut self, challenge: AuthChallenge) {
        self.secret_input.clear();
        self.mismatch_override_armed = false;
        self.active = Some(ActiveChallenge::from_challenge(challenge));
    }

    fn finish_active(&mut self, response: AuthResponse) {
        if let Some(mut active) = self.active.take() {
            active.send_reply(response);
        }
        self.secret_input.clear();
        self.mismatch_override_armed = false;
        self.promote_next();
    }

    fn promote_next(&mut self) {
        if self.active.is_none()
            && let Some(next) = self.queued.pop_front()
        {
            self.activate(next);
        }
    }
}

/// Builds the `rune-kit` modal `Dialog` for the active `AuthChallenge` (if any) into `layer`.
pub fn build_auth_dialog<S: 'static>(
    state: &AuthDialogState,
    host_label: &str,
    tokens: &EnvironmentTokens,
    on_action: impl Fn(&mut S, AuthDialogAction) + Copy + 'static,
    layer: &mut Vec<El>,
) {
    let Some(kind) = state.active_kind() else {
        return;
    };

    let body_style = TextStyle::new(13.0, 400.0).lh(19.0);
    let mono_style = TextStyle::new(12.0, 500.0).mono().lh(18.0);
    let label_style = TextStyle::new(11.5, 600.0).lh(16.0);
    let kit = &tokens.kit;

    match kind {
        AuthChallengeKind::HostKeyTofu { fingerprint } => {
            let fp_box = el()
                .key("auth-tofu-fingerprint")
                .w_full()
                .px(10.0)
                .py(8.0)
                .radius(6.0)
                .fill(tokens.terminal_bg)
                .border(1.0, tokens.accent_border)
                .child(
                    text(fingerprint.clone())
                        .font(mono_style)
                        .color(tokens.terminal_fg),
                );

            let footer = row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(spacer())
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Neutral)
                        .on_press(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                        .build(kit),
                )
                .child(
                    Button::new("Trust & Connect")
                        .variant(ButtonVariant::Contrast)
                        .on_press(move |s: &mut S| on_action(s, AuthDialogAction::AcceptTofu))
                        .build(kit),
                );

            Dialog::new(AUTH_DIALOG_KEY, "Verify Host Key (TOFU)")
                .open(true)
                .fit()
                .width(500.0)
                .body_padded(true)
                .description(format!(
                    "First connection to {host_label}. Confirm the SSH host fingerprint before saving it to known_hosts."
                ))
                .child(
                    col()
                        .w_full()
                        .gap(8.0)
                        .child(
                            text("Host SHA-256 Fingerprint")
                                .font(label_style)
                                .color(tokens.status_fg),
                        )
                        .child(fp_box),
                )
                .footer(footer)
                .on_close(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                .build(kit, layer);
        }
        AuthChallengeKind::HostKeyMismatch { expected, actual } => {
            let danger_border = Color::srgb(0xEF4444);
            let danger_bg = Color::srgb(0x450A0A);
            let danger_fg = Color::srgb(0xFECACA);

            let warning_banner = col()
                .key("auth-mismatch-banner")
                .w_full()
                .px(10.0)
                .py(8.0)
                .gap(4.0)
                .radius(6.0)
                .fill(danger_bg)
                .border(1.5, danger_border)
                .child(
                    text("REMOTE HOST IDENTIFICATION HAS CHANGED!")
                        .font(TextStyle::new(12.5, 700.0).lh(18.0))
                        .color(danger_fg),
                )
                .child(
                    text("Connection is blocked by default to protect against man-in-the-middle attacks.")
                        .font(body_style)
                        .color(danger_fg),
                );

            let fp_block = col()
                .w_full()
                .gap(6.0)
                .px(10.0)
                .py(8.0)
                .radius(6.0)
                .fill(tokens.terminal_bg)
                .border(1.0, danger_border)
                .child(
                    text(format!("Expected: {expected}"))
                        .font(mono_style)
                        .color(tokens.status_fg),
                )
                .child(
                    text(format!("Received: {actual}"))
                        .font(mono_style)
                        .color(danger_fg),
                );

            let override_btn = if state.mismatch_override_armed() {
                Button::new("Confirm Overwrite known_hosts")
                    .variant(ButtonVariant::Danger)
                    .on_press(move |s: &mut S| {
                        on_action(s, AuthDialogAction::ConfirmMismatchOverride)
                    })
                    .build(kit)
            } else {
                Button::new("Allow Override...")
                    .variant(ButtonVariant::Outline)
                    .on_press(move |s: &mut S| on_action(s, AuthDialogAction::ArmMismatchOverride))
                    .build(kit)
            };

            let footer = row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(override_btn)
                .child(spacer())
                .child(
                    Button::new("Disconnect (Safe)")
                        .variant(ButtonVariant::Contrast)
                        .on_press(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                        .build(kit),
                );

            Dialog::alert(AUTH_DIALOG_KEY, "Host Key Mismatch — Blocked")
                .open(true)
                .fit()
                .width(540.0)
                .body_padded(true)
                .description(format!(
                    "Host {host_label} presented an unexpected public key."
                ))
                .child(
                    col()
                        .w_full()
                        .gap(10.0)
                        .child(warning_banner)
                        .child(fp_block),
                )
                .footer(footer)
                .on_close(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                .build(kit, layer);
        }
        AuthChallengeKind::Passphrase { key_label } => {
            build_secret_dialog(
                state,
                format!("Unlock Private Key ({key_label})"),
                format!("Enter the passphrase for {key_label} to authenticate with {host_label}."),
                "Passphrase",
                tokens,
                on_action,
                layer,
            );
        }
        AuthChallengeKind::KeyboardInteractive { prompt } => {
            build_secret_dialog(
                state,
                format!("Authentication Prompt — {host_label}"),
                prompt.clone(),
                "Response",
                tokens,
                on_action,
                layer,
            );
        }
        AuthChallengeKind::Totp => {
            build_secret_dialog(
                state,
                format!("Two-Factor Verification — {host_label}"),
                "Enter your 6-digit TOTP verification code.".to_owned(),
                "TOTP Code",
                tokens,
                on_action,
                layer,
            );
        }
    }
}

fn build_secret_dialog<S: 'static>(
    state: &AuthDialogState,
    title: String,
    description: String,
    field_label: &str,
    tokens: &EnvironmentTokens,
    on_action: impl Fn(&mut S, AuthDialogAction) + Copy + 'static,
    layer: &mut Vec<El>,
) {
    let kit = &tokens.kit;
    let masked = if state.secret_len() == 0 {
        "Type secret and press Enter...".to_owned()
    } else {
        "•".repeat(state.secret_len())
    };
    let text_color = if state.secret_len() == 0 {
        tokens.status_fg
    } else {
        tokens.terminal_fg
    };

    let input_box = el()
        .key("auth-secret-input")
        .w_full()
        .px(10.0)
        .py(8.0)
        .radius(6.0)
        .fill(tokens.terminal_bg)
        .border(1.0, tokens.accent_border)
        .child(
            text(masked)
                .font(TextStyle::new(13.0, 500.0).mono().lh(18.0))
                .color(text_color),
        );

    let footer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(spacer())
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Neutral)
                .on_press(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                .build(kit),
        )
        .child(
            Button::new("Submit")
                .variant(ButtonVariant::Contrast)
                .on_press(move |s: &mut S| on_action(s, AuthDialogAction::SubmitSecret))
                .build(kit),
        );

    Dialog::new(AUTH_DIALOG_KEY, title)
        .open(true)
        .fit()
        .width(480.0)
        .body_padded(true)
        .description(description)
        .child(
            col()
                .w_full()
                .gap(6.0)
                .child(
                    text(field_label)
                        .font(TextStyle::new(11.5, 600.0).lh(16.0))
                        .color(tokens.status_fg),
                )
                .child(input_box),
        )
        .footer(footer)
        .on_close(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
        .build(kit, layer);
}
