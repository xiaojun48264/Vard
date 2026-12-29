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
use rune::{El, Key, KeyEvent, TextEdit, TextStyle, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Dialog, Spinner, TextInput};
use ssh_core::{AuthChallenge, AuthChallengeKind, AuthResponse};
use tokio::sync::oneshot;
use vt_core::{TerminalKey, TerminalModifiers};
use zeroize::{Zeroize, Zeroizing};

pub const AUTH_DIALOG_KEY: &str = "auth-challenge";
pub const AUTH_DIALOG_PANEL_KEY: &str = "auth-challenge-dialog";
pub const AUTH_FIDO2_TOUCH_BOX_KEY: &str = "auth-fido2-touch-box";
pub const AUTH_FIDO2_TOUCH_CANCEL_BTN_KEY: &str = "auth-fido2-touch-cancel-btn";
pub const AUTH_FIDO2_TOUCH_CONFIRM_BTN_KEY: &str = "auth-fido2-touch-confirm-btn";
pub const AUTH_AGENT_SIGN_BOX_KEY: &str = "auth-agent-sign-box";
pub const AUTH_AGENT_SIGN_ENV_BADGE_KEY: &str = "auth-agent-sign-env-badge";
pub const AUTH_AGENT_SIGN_REJECT_BTN_KEY: &str = "auth-agent-sign-reject-btn";
pub const AUTH_AGENT_SIGN_ONCE_BTN_KEY: &str = "auth-agent-sign-once-btn";
pub const AUTH_AGENT_SIGN_SESSION_BTN_KEY: &str = "auth-agent-sign-session-btn";

/// User actions dispatched from the `AuthChallenge` modal dialog during `React`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthDialogAction {
    /// Accepts an active `HostKeyTofu` challenge (ignored for `HostKeyMismatch`).
    AcceptTofu,
    /// Confirms an interactive `Fido2Touch` prompt (software/HID authenticator).
    AcceptFido2Touch,
    /// Approves exactly one forwarded-agent `AgentSignRequest` signature.
    ApproveAgentSignOnce,
    /// Approves all future forwarded-agent signatures for the key in this **Transport Session**.
    ApproveAgentSignSession,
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
    /// Keeps synthetic headless/UI-preview challenges open without leaking receivers.
    _preview_rx: Option<oneshot::Receiver<AuthResponse>>,
}

impl ActiveChallenge {
    fn from_challenge(challenge: AuthChallenge) -> Self {
        Self {
            host_id: challenge.host_id,
            kind: challenge.kind,
            reply: Some(challenge.reply),
            _preview_rx: None,
        }
    }

    fn preview(host_id: HostId, kind: AuthChallengeKind) -> Self {
        let (tx, rx) = oneshot::channel();
        Self {
            host_id,
            kind,
            reply: Some(tx),
            _preview_rx: Some(rx),
        }
    }

    fn is_closed(&self) -> bool {
        self.reply.as_ref().is_none_or(oneshot::Sender::is_closed)
    }

    fn send_reply(&mut self, response: AuthResponse) -> bool {
        self.reply
            .take()
            .is_some_and(|reply| reply.send(response).is_ok())
    }
}

/// Modal state slice held in `AppState` managing pending SSH `AuthChallenge` prompts.
#[derive(Default)]
pub struct AuthDialogState {
    active: Option<ActiveChallenge>,
    queued: VecDeque<AuthChallenge>,
    secret_input: Zeroizing<String>,
    secret_edit: TextEdit,
    mismatch_override_armed: bool,
    pub(crate) approval: Option<(HostId, app_kernel::audit::AuditKind)>,
}

impl Drop for AuthDialogState {
    fn drop(&mut self) {
        self.clear_secret_buffers();
    }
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

    /// Returns `true` while a forwarded SSH Agent signing confirmation is active. This modal has
    /// no text input, so every key must be trapped exclusively (Enter never approves; Esc rejects).
    pub fn is_agent_sign_request_open(&self) -> bool {
        matches!(
            self.active.as_ref().map(|a| &a.kind),
            Some(AuthChallengeKind::AgentSignRequest { .. })
        )
    }

    pub fn secret_len(&self) -> usize {
        self.secret_input.chars().count()
    }

    pub fn secret_edit(&self) -> &TextEdit {
        &self.secret_edit
    }

    pub fn secret_edit_mut(&mut self) -> &mut TextEdit {
        &mut self.secret_edit
    }

    pub fn sync_secret_from_edit(&mut self) {
        self.secret_input.zeroize();
        self.secret_input.push_str(&self.secret_edit.text);
    }

    fn clear_secret_buffers(&mut self) {
        self.secret_input.zeroize();
        self.secret_edit.text.zeroize();
        self.secret_edit.replace_text("");
    }

    /// Rejects all active and queued authentication challenges and zeroizes secret input buffers
    /// when the **Vault** locks so credentials never linger in memory or reappear after unlock.
    pub fn clear_on_vault_lock(&mut self) {
        if let Some(mut active) = self.active.take() {
            let _ = active.send_reply(AuthResponse::Reject);
        }
        while let Some(queued) = self.queued.pop_front() {
            let _ = queued.reply.send(AuthResponse::Reject);
        }
        self.clear_secret_buffers();
        self.mismatch_override_armed = false;
        self.approval = None;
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
            AuthDialogAction::AcceptFido2Touch => {
                let is_fido2_touch = matches!(
                    self.active.as_ref().map(|a| &a.kind),
                    Some(AuthChallengeKind::Fido2Touch { .. })
                );
                if !is_fido2_touch {
                    return false;
                }
                self.finish_active(AuthResponse::Accept);
                true
            }
            AuthDialogAction::ApproveAgentSignOnce | AuthDialogAction::ApproveAgentSignSession => {
                let is_agent_sign = matches!(
                    self.active.as_ref().map(|a| &a.kind),
                    Some(AuthChallengeKind::AgentSignRequest { .. })
                );
                if !is_agent_sign {
                    return false;
                }
                let response = match action {
                    AuthDialogAction::ApproveAgentSignSession => AuthResponse::ApproveSession,
                    _ => AuthResponse::Accept,
                };
                self.finish_active(response);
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
                if self.secret_edit.text != self.secret_input.as_str() {
                    self.sync_secret_from_edit();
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
                    self.clear_secret_buffers();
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
                AuthChallengeKind::Fido2Touch { .. } => {
                    self.apply_action(AuthDialogAction::AcceptFido2Touch)
                }
                // Safe default on MITM warning: Enter disconnects rather than overriding!
                AuthChallengeKind::HostKeyMismatch { .. } => {
                    self.apply_action(AuthDialogAction::Reject)
                }
                AuthChallengeKind::Passphrase { .. }
                | AuthChallengeKind::KeyboardInteractive { .. }
                | AuthChallengeKind::Totp
                | AuthChallengeKind::Fido2Pin { .. } => {
                    self.apply_action(AuthDialogAction::SubmitSecret)
                }
                // Enter must NEVER auto-approve a forwarded SSH Agent signature request.
                AuthChallengeKind::AgentSignRequest { .. } => true,
            },
            TerminalKey::Backspace => {
                if self.accepts_secret_text() {
                    let popped = self.secret_input.pop().is_some();
                    if popped {
                        self.secret_edit.text.zeroize();
                        self.secret_edit.replace_text(self.secret_input.as_str());
                    }
                    popped
                } else {
                    matches!(active.kind, AuthChallengeKind::AgentSignRequest { .. })
                }
            }
            TerminalKey::Text(text_input)
                if self.accepts_secret_text() && !mods.ctrl && !mods.alt && !mods.super_key =>
            {
                self.append_secret_text(text_input)
            }
            _ => matches!(active.kind, AuthChallengeKind::AgentSignRequest { .. }),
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
        if pushed {
            self.secret_edit.text.zeroize();
            self.secret_edit.replace_text(self.secret_input.as_str());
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
                    | AuthChallengeKind::Fido2Pin { .. }
            )
        )
    }

    /// Enqueues a synthetic UI-preview challenge whose receiver stays alive until dismissed
    /// (used by deterministic headless snapshot scenes so `purge_closed` does not auto-close them).
    pub fn enqueue_preview(&mut self, host_id: HostId, kind: AuthChallengeKind) -> bool {
        self.clear_secret_buffers();
        self.mismatch_override_armed = false;
        self.active = Some(ActiveChallenge::preview(host_id, kind));
        true
    }

    /// Purges expired or cancelled challenges whose `oneshot::Receiver` has already been dropped
    /// (for example, a timed-out `ForwardAgent` signing request), returning audit entries to log.
    pub fn purge_closed(&mut self) -> Vec<(HostId, app_kernel::audit::AuditKind)> {
        let mut audits = Vec::new();
        let mut retained = VecDeque::with_capacity(self.queued.len());
        while let Some(challenge) = self.queued.pop_front() {
            if challenge.reply.is_closed() {
                if matches!(challenge.kind, AuthChallengeKind::AgentSignRequest { .. }) {
                    audits.push((
                        challenge.host_id,
                        app_kernel::audit::AuditKind::AgentForwardRejected,
                    ));
                }
            } else {
                retained.push_back(challenge);
            }
        }
        self.queued = retained;

        while self.active.as_ref().is_some_and(ActiveChallenge::is_closed) {
            if let Some(active) = self.active.take()
                && matches!(active.kind, AuthChallengeKind::AgentSignRequest { .. })
            {
                audits.push((
                    active.host_id,
                    app_kernel::audit::AuditKind::AgentForwardRejected,
                ));
            }
            self.clear_secret_buffers();
            self.mismatch_override_armed = false;
            self.promote_next();
        }
        audits
    }

    fn activate(&mut self, challenge: AuthChallenge) {
        self.clear_secret_buffers();
        self.mismatch_override_armed = false;
        self.active = Some(ActiveChallenge::from_challenge(challenge));
    }

    fn finish_active(&mut self, response: AuthResponse) {
        if let Some(mut active) = self.active.take() {
            let planned_audit = match (&active.kind, &response) {
                (AuthChallengeKind::HostKeyTofu { .. }, AuthResponse::Accept) => Some((
                    active.host_id,
                    app_kernel::audit::AuditKind::KnownHostApproved,
                )),
                (
                    AuthChallengeKind::HostKeyMismatch { .. },
                    AuthResponse::ConfirmHostKeyOverride,
                ) => Some((
                    active.host_id,
                    app_kernel::audit::AuditKind::KnownHostOverride,
                )),
                (
                    AuthChallengeKind::AgentSignRequest { .. },
                    AuthResponse::Accept | AuthResponse::ApproveSession,
                ) => Some((
                    active.host_id,
                    app_kernel::audit::AuditKind::AgentForwardApproved,
                )),
                (AuthChallengeKind::AgentSignRequest { .. }, AuthResponse::Reject) => Some((
                    active.host_id,
                    app_kernel::audit::AuditKind::AgentForwardRejected,
                )),
                _ => None,
            };
            let delivered = active.send_reply(response);
            self.approval = if delivered {
                planned_audit
            } else if matches!(active.kind, AuthChallengeKind::AgentSignRequest { .. }) {
                Some((
                    active.host_id,
                    app_kernel::audit::AuditKind::AgentForwardRejected,
                ))
            } else {
                None
            };
        }
        self.clear_secret_buffers();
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
    environment: app_kernel::Environment,
    tokens: &EnvironmentTokens,
    get_mut: impl Fn(&mut S) -> &mut AuthDialogState + Copy + 'static,
    on_action: impl Fn(&mut S, AuthDialogAction) + Copy + 'static,
    layer: &mut Vec<El>,
) {
    let Some(kind) = state.active_kind() else {
        return;
    };

    let body_style = TextStyle::new(12.0, 400.0).lh(18.0);
    let mono_style = TextStyle::new(11.5, 400.0).mono().lh(17.0);
    let label_style = TextStyle::new(10.5, 500.0).mono().lh(15.0);
    let kit = &tokens.kit;

    match kind {
        AuthChallengeKind::HostKeyTofu { fingerprint } => {
            let fp_box = col()
                .key("auth-tofu-fingerprint")
                .w_full()
                .px(12.0)
                .py(10.0)
                .gap(6.0)
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    row()
                        .w_full()
                        .child(text("主机").font(label_style).color(tokens.fg_muted))
                        .child(spacer())
                        .child(
                            text(host_label.to_owned())
                                .font(mono_style)
                                .color(tokens.terminal_fg),
                        ),
                )
                .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                .child(
                    col()
                        .w_full()
                        .gap(2.0)
                        .child(
                            text("SHA-256 指纹")
                                .font(label_style)
                                .color(tokens.fg_muted),
                        )
                        .child(
                            text(fingerprint.clone())
                                .font(mono_style)
                                .color(tokens.terminal_fg)
                                .wrap(),
                        ),
                );

            let footer = row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(spacer())
                .child(
                    Button::new("拒绝连接")
                        .variant(ButtonVariant::Neutral)
                        .on_press(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                        .build(kit),
                )
                .child(
                    Button::new("信任并连接")
                        .variant(ButtonVariant::Contrast)
                        .on_press(move |s: &mut S| on_action(s, AuthDialogAction::AcceptTofu))
                        .build(kit),
                );

            Dialog::new(AUTH_DIALOG_KEY, "确认主机密钥")
                .open(true)
                .click_outside(false)
                .fit()
                .width(520.0)
                .body_padded(true)
                .body_scrollable(true)
                .description(format!("首次连接 {host_label}，请核对公钥指纹。"))
                .child(fp_box)
                .footer(footer)
                .on_close(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                .build(kit, layer);
        }
        AuthChallengeKind::HostKeyMismatch { expected, actual } => {
            let prod_b = EnvironmentTokens::badge_for(app_kernel::Environment::Prod, tokens.dark);

            let warning_banner = col()
                .key("auth-mismatch-banner")
                .w_full()
                .gap(6.0)
                .child(el().w_full().h(3.0).radius(2.0).fill(prod_b.dot))
                .child(
                    row().gap(6.0).items_center().child(
                        el().px(6.0).py(2.0).radius(4.0).fill(prod_b.bg).child(
                            text("主机指纹不匹配 · 硬阻断")
                                .font(TextStyle::new(9.5, 600.0).mono())
                                .color(prod_b.fg),
                        ),
                    ),
                )
                .child(
                    text("远端主机指纹已发生变化，连接已阻断。")
                        .font(body_style)
                        .color(tokens.fg_secondary)
                        .wrap(),
                );

            let fp_block = col()
                .w_full()
                .gap(8.0)
                .px(12.0)
                .py(10.0)
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, prod_b.dot.alpha(0.35))
                .child(
                    col()
                        .w_full()
                        .gap(2.0)
                        .child(
                            text("预期指纹 (known_hosts)")
                                .font(label_style)
                                .color(tokens.fg_muted),
                        )
                        .child(
                            text(expected.clone())
                                .font(mono_style)
                                .color(tokens.ok_fg)
                                .wrap(),
                        ),
                )
                .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                .child(
                    col()
                        .w_full()
                        .gap(2.0)
                        .child(
                            text("实际收到指纹")
                                .font(label_style)
                                .color(tokens.fg_muted),
                        )
                        .child(
                            text(actual.clone())
                                .font(mono_style)
                                .color(tokens.err_fg)
                                .wrap(),
                        ),
                );

            let override_btn = if state.mismatch_override_armed() {
                Button::new("确认覆盖 known_hosts")
                    .variant(ButtonVariant::Danger)
                    .on_press(move |s: &mut S| {
                        on_action(s, AuthDialogAction::ConfirmMismatchOverride)
                    })
                    .build(kit)
            } else {
                Button::new("解锁强制覆盖...")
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
                    Button::new("安全断开")
                        .variant(ButtonVariant::Contrast)
                        .on_press(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                        .build(kit),
                );

            Dialog::alert(AUTH_DIALOG_KEY, "主机指纹不匹配 — 连接已阻断")
                .open(true)
                .click_outside(false)
                .fit()
                .width(540.0)
                .body_padded(true)
                .body_scrollable(true)
                .description(format!(
                    "主机 {host_label} 返回了与本地记录不符的公钥指纹。"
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
                format!("解锁私钥 ({key_label})"),
                format!("请输入私钥 {key_label} 的口令以认证连接 {host_label}。"),
                "私钥口令",
                tokens,
                get_mut,
                on_action,
                layer,
            );
        }
        AuthChallengeKind::KeyboardInteractive { prompt } => {
            build_secret_dialog(
                state,
                format!("交互式身份验证 — {host_label}"),
                prompt.clone(),
                "验证响应",
                tokens,
                get_mut,
                on_action,
                layer,
            );
        }
        AuthChallengeKind::Totp => {
            build_secret_dialog(
                state,
                format!("双因素认证 (2FA) — {host_label}"),
                "请输入 6 位 TOTP 动态验证码。".to_owned(),
                "TOTP 验证码",
                tokens,
                get_mut,
                on_action,
                layer,
            );
        }
        AuthChallengeKind::Fido2Touch {
            device_label,
            application,
        } => {
            let touch_box = col()
                .key(AUTH_FIDO2_TOUCH_BOX_KEY)
                .w_full()
                .px(12.0)
                .py(12.0)
                .gap(8.0)
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .items_center()
                        .child(Spinner::new().size(16.0).build(kit))
                        .child(
                            text("请轻触硬件安全密钥以完成身份验证…")
                                .font(TextStyle::new(12.5, 600.0).lh(18.0))
                                .color(tokens.terminal_fg)
                                .wrap(),
                        ),
                )
                .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                .child(
                    row()
                        .w_full()
                        .child(text("安全密钥").font(label_style).color(tokens.fg_muted))
                        .child(spacer())
                        .child(
                            text(device_label.clone())
                                .font(mono_style)
                                .color(tokens.terminal_fg),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .child(text("应用标识").font(label_style).color(tokens.fg_muted))
                        .child(spacer())
                        .child(
                            text(application.clone())
                                .font(mono_style)
                                .color(tokens.fg_secondary),
                        ),
                );

            let footer = row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(spacer())
                .child(
                    Button::new("取消验证")
                        .variant(ButtonVariant::Neutral)
                        .on_press(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                        .build(kit)
                        .key(AUTH_FIDO2_TOUCH_CANCEL_BTN_KEY),
                )
                .child(
                    Button::new("确认已轻触")
                        .variant(ButtonVariant::Contrast)
                        .on_press(move |s: &mut S| on_action(s, AuthDialogAction::AcceptFido2Touch))
                        .build(kit)
                        .key(AUTH_FIDO2_TOUCH_CONFIRM_BTN_KEY),
                );

            Dialog::new(AUTH_DIALOG_KEY, format!("硬件安全密钥验证 — {host_label}"))
                .open(true)
                .click_outside(false)
                .fit()
                .width(500.0)
                .body_padded(true)
                .body_scrollable(true)
                .description(format!(
                    "正在使用 FIDO2/U2F 硬件密钥认证 {host_label}，请在设备上完成物理触控。"
                ))
                .child(touch_box)
                .footer(footer)
                .on_close(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                .build(kit, layer);
        }
        AuthChallengeKind::Fido2Pin { device_label } => {
            build_secret_dialog(
                state,
                format!("硬件安全密钥 PIN — {host_label}"),
                format!("请输入安全密钥 {device_label} 的 FIDO2 PIN 码以解锁签名权限。"),
                "安全密钥 PIN",
                tokens,
                get_mut,
                on_action,
                layer,
            );
        }
        AuthChallengeKind::AgentSignRequest {
            key_fingerprint,
            key_comment,
        } => {
            let env_badge = EnvironmentTokens::badge_for(environment, tokens.dark);
            let env_label = if environment == app_kernel::Environment::Prod {
                format!("{} · 生产环境", env_badge.label)
            } else {
                env_badge.label.to_owned()
            };
            let comment_text = key_comment
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .unwrap_or("无注释")
                .to_owned();

            let info_box = col()
                .key(AUTH_AGENT_SIGN_BOX_KEY)
                .w_full()
                .px(12.0)
                .py(10.0)
                .gap(8.0)
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .items_center()
                        .child(text("请求主机").font(label_style).color(tokens.fg_muted))
                        .child(spacer())
                        .child(
                            text(host_label.to_owned())
                                .font(mono_style)
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            el().key(AUTH_AGENT_SIGN_ENV_BADGE_KEY)
                                .px(6.0)
                                .py(1.5)
                                .radius(4.0)
                                .fill(env_badge.bg)
                                .child(
                                    text(env_label)
                                        .font(TextStyle::new(9.5, 600.0).mono())
                                        .color(env_badge.fg)
                                        .single_line(),
                                ),
                        ),
                )
                .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                .child(
                    col()
                        .w_full()
                        .gap(2.0)
                        .child(text("密钥指纹").font(label_style).color(tokens.fg_muted))
                        .child(
                            text(key_fingerprint.clone())
                                .font(mono_style)
                                .color(tokens.terminal_fg)
                                .wrap(),
                        ),
                )
                .child(
                    col()
                        .w_full()
                        .gap(2.0)
                        .child(text("密钥注释").font(label_style).color(tokens.fg_muted))
                        .child(
                            text(comment_text)
                                .font(mono_style)
                                .color(tokens.fg_secondary)
                                .wrap(),
                        ),
                );

            let footer = row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("拒绝")
                        .variant(ButtonVariant::Neutral)
                        .on_press(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                        .build(kit)
                        .key(AUTH_AGENT_SIGN_REJECT_BTN_KEY),
                )
                .child(spacer())
                .child(
                    Button::new("仅本次允许")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |s: &mut S| {
                            on_action(s, AuthDialogAction::ApproveAgentSignOnce)
                        })
                        .build(kit)
                        .key(AUTH_AGENT_SIGN_ONCE_BTN_KEY),
                )
                .child(
                    Button::new("本会话始终允许")
                        .variant(ButtonVariant::Contrast)
                        .on_press(move |s: &mut S| {
                            on_action(s, AuthDialogAction::ApproveAgentSignSession)
                        })
                        .build(kit)
                        .key(AUTH_AGENT_SIGN_SESSION_BTN_KEY),
                );

            Dialog::new(AUTH_DIALOG_KEY, "确认 SSH Agent 签名请求")
                .open(true)
                .click_outside(false)
                .fit()
                .width(520.0)
                .body_padded(true)
                .body_scrollable(true)
                .description(format!(
                    "远端主机 {host_label} 请求使用本机 SSH Agent 私钥签名。请核对请求来源与密钥后决定是否允许。"
                ))
                .child(info_box)
                .footer(footer)
                .on_close(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                .build(kit, layer);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_secret_dialog<S: 'static>(
    state: &AuthDialogState,
    title: String,
    description: String,
    field_label: &str,
    tokens: &EnvironmentTokens,
    get_mut: impl Fn(&mut S) -> &mut AuthDialogState + Copy + 'static,
    on_action: impl Fn(&mut S, AuthDialogAction) + Copy + 'static,
    layer: &mut Vec<El>,
) {
    let kit = &tokens.kit;
    let input_box = el().key("auth-secret-input").w_full().child(
        TextInput::new(state.secret_edit())
            .label(field_label)
            .placeholder("请输入后按回车提交...")
            .secure()
            .width(None)
            .height(34.0)
            .text_style(TextStyle::new(13.0, 500.0).mono().lh(18.0))
            .on_edit(move |s: &mut S| get_mut(s).secret_edit_mut())
            .on_change(move |s: &mut S, _tx: &mut Tx| {
                get_mut(s).sync_secret_from_edit();
            })
            .on_submit(move |s: &mut S, _tx: &mut Tx| {
                get_mut(s).sync_secret_from_edit();
                on_action(s, AuthDialogAction::SubmitSecret);
            })
            .on_key_preview(move |s: &mut S, ev: &KeyEvent, _tx: &mut Tx| {
                if ev.key == Key::Escape {
                    on_action(s, AuthDialogAction::Reject);
                    return true;
                }
                false
            })
            .build(kit),
    );

    let footer = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(spacer())
        .child(
            Button::new("取消")
                .variant(ButtonVariant::Neutral)
                .on_press(move |s: &mut S| on_action(s, AuthDialogAction::Reject))
                .build(kit),
        )
        .child(
            Button::new("提交")
                .variant(ButtonVariant::Contrast)
                .on_press(move |s: &mut S| on_action(s, AuthDialogAction::SubmitSecret))
                .build(kit),
        );

    Dialog::new(AUTH_DIALOG_KEY, title)
        .open(true)
        .click_outside(false)
        .fit()
        .width(480.0)
        .body_padded(true)
        .body_scrollable(true)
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
