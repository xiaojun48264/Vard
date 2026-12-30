//! Host Editor modal state for creating, editing, and overriding **Host** records through
//! `VaultHost` without ever modifying `~/.ssh/config` (`ADR-0002`).

use std::fmt;

use app_kernel::{
    Environment, GroupId, HostAuthMode, HostDraft, HostId, HostProxyMode, HostSource, HostSummary,
    RedactedString, SshCertSummary, totp_preview_at, validate_totp_base32,
};
use rune::TextEdit;
use rune_kit::ComboboxState;
use zeroize::Zeroize;

use crate::HostEditorField;

/// Live preview state for the Host Editor's built-in TOTP field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotpPreviewState {
    /// No TOTP secret is configured (or an existing secret is marked for explicit clearing on save).
    NotConfigured { pending_clear: bool },
    /// A valid Base32 secret (newly entered or persisted in Vault) yields a live 6-digit code.
    Ready {
        code: String,
        remaining_secs: u64,
        from_saved: bool,
    },
    /// Newly entered TOTP secret failed Base32 validation.
    Invalid(String),
}

#[derive(Clone, Default)]
pub struct HostEditorState {
    pub open: bool,
    pub editing_host_id: Option<HostId>,
    pub editing_source: Option<HostSource>,
    pub alias: String,
    pub label: String,
    pub hostname: String,
    pub port: String,
    pub user: String,
    pub environment: Environment,
    pub group_id: Option<GroupId>,
    pub group_combobox: ComboboxState,
    pub jump_chain: String,
    pub tags: String,
    pub auth_mode: HostAuthMode,
    pub has_saved_password: bool,
    pub has_saved_totp: bool,
    pub clear_totp_secret: bool,
    pub identity_file: String,
    pub certificate_file: String,
    pub certificate_preview: Option<SshCertSummary>,
    pub fido2_application: String,
    pub fido2_require_pin: bool,
    pub password: String,
    pub passphrase: String,
    pub totp_secret: String,
    pub saved_totp_preview: Option<(String, u64)>,
    pub live_totp_preview: Option<(String, u64)>,
    pub forward_agent: bool,
    pub export_to_ssh_config: bool,
    pub strict_danger_guard: bool,
    pub auto_expect: bool,
    pub auto_tmux_session: Option<String>,
    pub tmux_control_mode: bool,
    pub proxy_mode: HostProxyMode,
    pub proxy_host: String,
    pub proxy_port: String,
    pub proxy_username: String,
    pub proxy_password: String,
    pub has_saved_proxy_password: bool,
    pub clear_proxy_password: bool,
    pub proxy_command: String,
    pub advanced_expanded: bool,
    pub active_field: HostEditorField,
    pub validation_error: Option<String>,
    pub alias_edit: TextEdit,
    pub label_edit: TextEdit,
    pub hostname_edit: TextEdit,
    pub port_edit: TextEdit,
    pub user_edit: TextEdit,
    pub jump_chain_edit: TextEdit,
    pub tags_edit: TextEdit,
    pub password_edit: TextEdit,
    pub passphrase_edit: TextEdit,
    pub totp_secret_edit: TextEdit,
    pub auto_tmux_session_edit: TextEdit,
    pub proxy_host_edit: TextEdit,
    pub proxy_port_edit: TextEdit,
    pub proxy_username_edit: TextEdit,
    pub proxy_password_edit: TextEdit,
    pub proxy_command_edit: TextEdit,
    pub fido2_application_edit: TextEdit,
}

impl fmt::Debug for HostEditorState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostEditorState")
            .field("open", &self.open)
            .field("editing_host_id", &self.editing_host_id)
            .field("editing_source", &self.editing_source)
            .field("alias", &self.alias)
            .field("label", &self.label)
            .field("hostname", &self.hostname)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("environment", &self.environment)
            .field("group_id", &self.group_id)
            .field("auth_mode", &self.auth_mode)
            .field("has_saved_password", &self.has_saved_password)
            .field("has_saved_totp", &self.has_saved_totp)
            .field("clear_totp_secret", &self.clear_totp_secret)
            .field("password", &"[REDACTED]")
            .field("passphrase", &"[REDACTED]")
            .field("totp_secret", &"[REDACTED]")
            .field("forward_agent", &self.forward_agent)
            .field("strict_danger_guard", &self.strict_danger_guard)
            .field("auto_expect", &self.auto_expect)
            .field("auto_tmux_session", &self.auto_tmux_session)
            .field("tmux_control_mode", &self.tmux_control_mode)
            .field("proxy_mode", &self.proxy_mode)
            .field("proxy_host", &self.proxy_host)
            .field("proxy_port", &self.proxy_port)
            .field("proxy_username", &self.proxy_username)
            .field("proxy_password", &"[REDACTED]")
            .field("has_saved_proxy_password", &self.has_saved_proxy_password)
            .field("proxy_command", &self.proxy_command)
            .field("advanced_expanded", &self.advanced_expanded)
            .field("active_field", &self.active_field)
            .field("validation_error", &self.validation_error)
            .finish()
    }
}

impl Drop for HostEditorState {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl HostEditorState {
    pub fn open_new(&mut self, group_id: Option<GroupId>) {
        self.zeroize_secrets();
        *self = Self {
            open: true,
            editing_host_id: None,
            editing_source: None,
            alias: String::new(),
            label: String::new(),
            hostname: String::new(),
            port: "22".to_owned(),
            user: "root".to_owned(),
            environment: Environment::Dev,
            group_id,
            group_combobox: ComboboxState::default(),
            jump_chain: String::new(),
            tags: String::new(),
            auth_mode: HostAuthMode::Password,
            has_saved_password: false,
            has_saved_totp: false,
            clear_totp_secret: false,
            identity_file: String::new(),
            certificate_file: String::new(),
            certificate_preview: None,
            fido2_application: String::new(),
            fido2_require_pin: false,
            password: String::new(),
            passphrase: String::new(),
            totp_secret: String::new(),
            saved_totp_preview: None,
            live_totp_preview: None,
            forward_agent: false,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy_mode: HostProxyMode::Direct,
            proxy_host: String::new(),
            proxy_port: String::new(),
            proxy_username: String::new(),
            proxy_password: String::new(),
            has_saved_proxy_password: false,
            clear_proxy_password: false,
            proxy_command: String::new(),
            advanced_expanded: false,
            active_field: HostEditorField::Alias,
            validation_error: None,
            alias_edit: TextEdit::default(),
            label_edit: TextEdit::default(),
            hostname_edit: TextEdit::default(),
            port_edit: TextEdit::default(),
            user_edit: TextEdit::default(),
            jump_chain_edit: TextEdit::default(),
            tags_edit: TextEdit::default(),
            password_edit: TextEdit::default(),
            passphrase_edit: TextEdit::default(),
            totp_secret_edit: TextEdit::default(),
            auto_tmux_session_edit: TextEdit::default(),
            proxy_host_edit: TextEdit::default(),
            proxy_port_edit: TextEdit::default(),
            proxy_username_edit: TextEdit::default(),
            proxy_password_edit: TextEdit::default(),
            proxy_command_edit: TextEdit::default(),
            fido2_application_edit: TextEdit::default(),
        };
        self.sync_edits_from_strings();
    }

    pub fn open_existing(&mut self, host: &HostSummary) {
        self.zeroize_secrets();
        // Editing a read-only `~/.ssh/config` or plugin-provider host sets `editing_host_id: None`
        // so saving creates a Vault entry sharing the same alias (never modifying `~/.ssh/config`).
        let editing_host_id = if host.source.is_read_only() {
            None
        } else {
            Some(host.host_id)
        };
        *self = Self {
            open: true,
            editing_host_id,
            editing_source: Some(host.source.clone()),
            alias: host.alias.clone(),
            label: host.label.clone(),
            hostname: host.hostname.clone(),
            port: host.port.to_string(),
            user: host.user.clone().unwrap_or_default(),
            environment: host.environment,
            group_id: host.group_id,
            group_combobox: ComboboxState::default(),
            jump_chain: host.jump_chain.join(", "),
            tags: host.tags.join(", "),
            auth_mode: host.auth_mode,
            has_saved_password: host.has_saved_password,
            has_saved_totp: host.has_saved_totp,
            clear_totp_secret: false,
            identity_file: host.identity_file.clone().unwrap_or_default(),
            certificate_file: host.certificate_file.clone().unwrap_or_default(),
            certificate_preview: host.certificate.clone(),
            fido2_application: host.fido2_application.clone().unwrap_or_default(),
            fido2_require_pin: host.fido2_require_pin,
            password: String::new(),
            passphrase: String::new(),
            totp_secret: String::new(),
            saved_totp_preview: None,
            live_totp_preview: None,
            forward_agent: host.forward_agent,
            export_to_ssh_config: host.export_to_ssh_config,
            strict_danger_guard: host.strict_danger_guard,
            auto_expect: host.auto_expect,
            auto_tmux_session: host.auto_tmux_session.clone(),
            tmux_control_mode: host.tmux_control_mode,
            proxy_mode: host.proxy.mode,
            proxy_host: host.proxy.host.clone().unwrap_or_default(),
            proxy_port: host.proxy.port.map(|p| p.to_string()).unwrap_or_default(),
            proxy_username: host.proxy.username.clone().unwrap_or_default(),
            proxy_password: String::new(),
            has_saved_proxy_password: host.proxy.has_saved_password,
            clear_proxy_password: false,
            proxy_command: host.proxy.command.clone().unwrap_or_default(),
            advanced_expanded: false,
            active_field: HostEditorField::Label,
            validation_error: None,
            alias_edit: TextEdit::default(),
            label_edit: TextEdit::default(),
            hostname_edit: TextEdit::default(),
            port_edit: TextEdit::default(),
            user_edit: TextEdit::default(),
            jump_chain_edit: TextEdit::default(),
            tags_edit: TextEdit::default(),
            password_edit: TextEdit::default(),
            passphrase_edit: TextEdit::default(),
            totp_secret_edit: TextEdit::default(),
            auto_tmux_session_edit: TextEdit::default(),
            proxy_host_edit: TextEdit::default(),
            proxy_port_edit: TextEdit::default(),
            proxy_username_edit: TextEdit::default(),
            proxy_password_edit: TextEdit::default(),
            proxy_command_edit: TextEdit::default(),
            fido2_application_edit: TextEdit::default(),
        };
        self.sync_edits_from_strings();
    }

    pub fn sync_edits_from_strings(&mut self) {
        if self.alias_edit.text != self.alias {
            self.alias_edit.replace_text(&self.alias);
        }
        if self.label_edit.text != self.label {
            self.label_edit.replace_text(&self.label);
        }
        if self.hostname_edit.text != self.hostname {
            self.hostname_edit.replace_text(&self.hostname);
        }
        if self.port_edit.text != self.port {
            self.port_edit.replace_text(&self.port);
        }
        if self.user_edit.text != self.user {
            self.user_edit.replace_text(&self.user);
        }
        if self.jump_chain_edit.text != self.jump_chain {
            self.jump_chain_edit.replace_text(&self.jump_chain);
        }
        if self.tags_edit.text != self.tags {
            self.tags_edit.replace_text(&self.tags);
        }
        if self.password_edit.text != self.password {
            self.password_edit.replace_text(&self.password);
        }
        if self.passphrase_edit.text != self.passphrase {
            self.passphrase_edit.replace_text(&self.passphrase);
        }
        if self.totp_secret_edit.text != self.totp_secret {
            self.totp_secret_edit.replace_text(&self.totp_secret);
        }
        let tmux_str = self.auto_tmux_session.as_deref().unwrap_or("");
        if self.auto_tmux_session_edit.text != tmux_str {
            self.auto_tmux_session_edit.replace_text(tmux_str);
        }
        if self.proxy_host_edit.text != self.proxy_host {
            self.proxy_host_edit.replace_text(&self.proxy_host);
        }
        if self.proxy_port_edit.text != self.proxy_port {
            self.proxy_port_edit.replace_text(&self.proxy_port);
        }
        if self.proxy_username_edit.text != self.proxy_username {
            self.proxy_username_edit.replace_text(&self.proxy_username);
        }
        if self.proxy_password_edit.text != self.proxy_password {
            self.proxy_password_edit.replace_text(&self.proxy_password);
        }
        if self.proxy_command_edit.text != self.proxy_command {
            self.proxy_command_edit.replace_text(&self.proxy_command);
        }
        if self.fido2_application_edit.text != self.fido2_application {
            self.fido2_application_edit
                .replace_text(&self.fido2_application);
        }
    }

    pub fn sync_strings_from_edits(&mut self) {
        self.alias = self.alias_edit.text.clone();
        self.label = self.label_edit.text.clone();
        self.hostname = self.hostname_edit.text.clone();
        let filtered_port: String = self
            .port_edit
            .text
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if filtered_port != self.port_edit.text {
            self.port_edit.replace_text(&filtered_port);
        }
        self.port = filtered_port;
        self.user = self.user_edit.text.clone();
        self.jump_chain = self.jump_chain_edit.text.clone();
        self.tags = self.tags_edit.text.clone();
        self.password = self.password_edit.text.clone();
        self.passphrase = self.passphrase_edit.text.clone();
        self.totp_secret = self.totp_secret_edit.text.clone();
        if !self.totp_secret.trim().is_empty() {
            self.clear_totp_secret = false;
        }
        self.auto_tmux_session = (!self.auto_tmux_session_edit.text.is_empty())
            .then(|| self.auto_tmux_session_edit.text.clone());
        self.proxy_host = self.proxy_host_edit.text.clone();
        let filtered_proxy_port: String = self
            .proxy_port_edit
            .text
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if filtered_proxy_port != self.proxy_port_edit.text {
            self.proxy_port_edit.replace_text(&filtered_proxy_port);
        }
        self.proxy_port = filtered_proxy_port;
        self.proxy_username = self.proxy_username_edit.text.clone();
        self.proxy_password = self.proxy_password_edit.text.clone();
        if !self.proxy_password.is_empty() {
            self.clear_proxy_password = false;
        }
        self.proxy_command = self.proxy_command_edit.text.clone();
        self.fido2_application = self.fido2_application_edit.text.clone();
        self.validation_error = None;
    }

    pub fn edit_for(&self, field: HostEditorField) -> &TextEdit {
        match field {
            HostEditorField::Alias => &self.alias_edit,
            HostEditorField::Label => &self.label_edit,
            HostEditorField::Hostname => &self.hostname_edit,
            HostEditorField::Port => &self.port_edit,
            HostEditorField::User => &self.user_edit,
            HostEditorField::JumpChain => &self.jump_chain_edit,
            HostEditorField::Tags => &self.tags_edit,
            HostEditorField::Password => &self.password_edit,
            HostEditorField::Passphrase => &self.passphrase_edit,
            HostEditorField::TotpSecret => &self.totp_secret_edit,
            HostEditorField::AutoTmuxSession => &self.auto_tmux_session_edit,
            HostEditorField::ProxyHost => &self.proxy_host_edit,
            HostEditorField::ProxyPort => &self.proxy_port_edit,
            HostEditorField::ProxyUsername => &self.proxy_username_edit,
            HostEditorField::ProxyPassword => &self.proxy_password_edit,
            HostEditorField::ProxyCommand => &self.proxy_command_edit,
            HostEditorField::Fido2Application => &self.fido2_application_edit,
        }
    }

    pub fn edit_for_mut(&mut self, field: HostEditorField) -> &mut TextEdit {
        match field {
            HostEditorField::Alias => &mut self.alias_edit,
            HostEditorField::Label => &mut self.label_edit,
            HostEditorField::Hostname => &mut self.hostname_edit,
            HostEditorField::Port => &mut self.port_edit,
            HostEditorField::User => &mut self.user_edit,
            HostEditorField::JumpChain => &mut self.jump_chain_edit,
            HostEditorField::Tags => &mut self.tags_edit,
            HostEditorField::Password => &mut self.password_edit,
            HostEditorField::Passphrase => &mut self.passphrase_edit,
            HostEditorField::TotpSecret => &mut self.totp_secret_edit,
            HostEditorField::AutoTmuxSession => &mut self.auto_tmux_session_edit,
            HostEditorField::ProxyHost => &mut self.proxy_host_edit,
            HostEditorField::ProxyPort => &mut self.proxy_port_edit,
            HostEditorField::ProxyUsername => &mut self.proxy_username_edit,
            HostEditorField::ProxyPassword => &mut self.proxy_password_edit,
            HostEditorField::ProxyCommand => &mut self.proxy_command_edit,
            HostEditorField::Fido2Application => &mut self.fido2_application_edit,
        }
    }

    pub fn zeroize_secrets(&mut self) {
        self.password.zeroize();
        self.passphrase.zeroize();
        self.totp_secret.zeroize();
        self.proxy_password.zeroize();
        self.password_edit.text.zeroize();
        self.password_edit.clear();
        self.passphrase_edit.text.zeroize();
        self.passphrase_edit.clear();
        self.totp_secret_edit.text.zeroize();
        self.totp_secret_edit.clear();
        self.proxy_password_edit.text.zeroize();
        self.proxy_password_edit.clear();
    }

    pub fn clear_proxy_password(&mut self) -> bool {
        let had_input =
            !self.proxy_password.is_empty() || !self.proxy_password_edit.text.is_empty();
        let will_mark_clear = self.has_saved_proxy_password && !self.clear_proxy_password;
        if !had_input && !will_mark_clear {
            return false;
        }
        self.proxy_password.zeroize();
        self.proxy_password_edit.text.zeroize();
        self.proxy_password_edit.clear();
        if self.has_saved_proxy_password {
            self.clear_proxy_password = true;
        }
        self.validation_error = None;
        true
    }

    pub fn clear_totp(&mut self) -> bool {
        let had_input = !self.totp_secret.is_empty() || !self.totp_secret_edit.text.is_empty();
        let will_mark_clear = self.has_saved_totp && !self.clear_totp_secret;
        if !had_input && !will_mark_clear {
            return false;
        }
        self.totp_secret.zeroize();
        self.totp_secret_edit.text.zeroize();
        self.totp_secret_edit.clear();
        self.saved_totp_preview = None;
        self.live_totp_preview = None;
        if self.has_saved_totp {
            self.clear_totp_secret = true;
        }
        self.validation_error = None;
        true
    }

    /// Computes the live TOTP preview state at `unix_secs` without ever exposing persisted secrets.
    pub fn totp_preview_state(&self, unix_secs: u64) -> TotpPreviewState {
        if !self.totp_secret.trim().is_empty() {
            return match totp_preview_at(&self.totp_secret, unix_secs) {
                Ok((code, remaining_secs)) => TotpPreviewState::Ready {
                    code,
                    remaining_secs,
                    from_saved: false,
                },
                Err(err) => TotpPreviewState::Invalid(err),
            };
        }
        if self.has_saved_totp && !self.clear_totp_secret {
            if let Some((code, remaining_secs)) = &self.saved_totp_preview {
                return TotpPreviewState::Ready {
                    code: code.clone(),
                    remaining_secs: *remaining_secs,
                    from_saved: true,
                };
            }
            return TotpPreviewState::NotConfigured {
                pending_clear: false,
            };
        }
        TotpPreviewState::NotConfigured {
            pending_clear: self.has_saved_totp && self.clear_totp_secret,
        }
    }

    /// Returns `true` when this editor has a live TOTP preview (saved or newly entered).
    pub fn has_active_totp(&self) -> bool {
        (!self.totp_secret.trim().is_empty() && validate_totp_base32(&self.totp_secret).is_ok())
            || (self.has_saved_totp && !self.clear_totp_secret)
    }

    pub fn close(&mut self) {
        self.open = false;
        self.validation_error = None;
        self.group_combobox = ComboboxState::default();
        self.advanced_expanded = false;
        self.has_saved_totp = false;
        self.clear_totp_secret = false;
        self.has_saved_proxy_password = false;
        self.clear_proxy_password = false;
        self.saved_totp_preview = None;
        self.live_totp_preview = None;
        self.certificate_file.clear();
        self.certificate_preview = None;
        self.zeroize_secrets();
        self.auto_tmux_session_edit.clear();
        self.proxy_host_edit.clear();
        self.proxy_port_edit.clear();
        self.proxy_username_edit.clear();
        self.proxy_command_edit.clear();
        self.fido2_application_edit.clear();
        self.fido2_require_pin = false;
    }

    pub fn active_text_mut(&mut self) -> &mut String {
        match self.active_field {
            HostEditorField::Alias => &mut self.alias,
            HostEditorField::Label => &mut self.label,
            HostEditorField::Hostname => &mut self.hostname,
            HostEditorField::Port => &mut self.port,
            HostEditorField::User => &mut self.user,
            HostEditorField::JumpChain => &mut self.jump_chain,
            HostEditorField::Tags => &mut self.tags,
            HostEditorField::Password => &mut self.password,
            HostEditorField::Passphrase => &mut self.passphrase,
            HostEditorField::TotpSecret => &mut self.totp_secret,
            HostEditorField::AutoTmuxSession => {
                self.auto_tmux_session.get_or_insert_with(String::new)
            }
            HostEditorField::ProxyHost => &mut self.proxy_host,
            HostEditorField::ProxyPort => &mut self.proxy_port,
            HostEditorField::ProxyUsername => &mut self.proxy_username,
            HostEditorField::ProxyPassword => &mut self.proxy_password,
            HostEditorField::ProxyCommand => &mut self.proxy_command,
            HostEditorField::Fido2Application => &mut self.fido2_application,
        }
    }

    pub fn push_text(&mut self, input: &str) -> bool {
        let is_port = matches!(
            self.active_field,
            HostEditorField::Port | HostEditorField::ProxyPort
        );
        let buf = self.active_text_mut();
        let mut pushed = false;
        for ch in input.chars() {
            if ch.is_control() {
                continue;
            }
            if is_port && !ch.is_ascii_digit() {
                continue;
            }
            buf.push(ch);
            pushed = true;
        }
        if pushed {
            if self.active_field == HostEditorField::TotpSecret
                && !self.totp_secret.trim().is_empty()
            {
                self.clear_totp_secret = false;
            }
            self.validation_error = None;
            self.sync_edits_from_strings();
        }
        pushed
    }

    pub fn backspace(&mut self) -> bool {
        let popped = self.active_text_mut().pop().is_some();
        if popped {
            self.validation_error = None;
            self.sync_edits_from_strings();
        }
        popped
    }

    pub fn step_field(&mut self, reverse: bool) {
        const ORDER: [HostEditorField; 7] = [
            HostEditorField::Alias,
            HostEditorField::Label,
            HostEditorField::Hostname,
            HostEditorField::Port,
            HostEditorField::User,
            HostEditorField::JumpChain,
            HostEditorField::Tags,
        ];
        let idx = ORDER
            .iter()
            .position(|f| *f == self.active_field)
            .unwrap_or(0);
        let next = if reverse {
            (idx + ORDER.len() - 1) % ORDER.len()
        } else {
            (idx + 1) % ORDER.len()
        };
        self.active_field = ORDER[next];
    }

    pub fn to_draft(&self) -> Result<HostDraft, String> {
        let alias = self.alias.trim().to_owned();
        if alias.is_empty() {
            return Err("请输入主机别名".to_owned());
        }

        let is_read_only_override = self
            .editing_source
            .as_ref()
            .is_some_and(HostSource::is_read_only);

        let hostname = self.hostname.trim().to_owned();
        if hostname.is_empty() && !is_read_only_override {
            return Err("请输入主机地址或 IP".to_owned());
        }

        let port = if self.port.trim().is_empty() {
            if !is_read_only_override {
                return Err("请输入端口号".to_owned());
            }
            None
        } else {
            let parsed = self
                .port
                .trim()
                .parse::<u16>()
                .map_err(|_| "端口必须是 1 到 65535 之间的有效数字".to_owned())?;
            if parsed == 0 {
                return Err("端口号必须大于 0".to_owned());
            }
            Some(parsed)
        };

        let label = {
            let trimmed = self.label.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        let user = {
            let trimmed = self.user.trim();
            if trimmed.is_empty() && !is_read_only_override {
                return Err("请输入用户名".to_owned());
            }
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        let (
            identity_file,
            certificate_file,
            fido2_application,
            fido2_require_pin,
            password,
            passphrase,
        ) = match self.auth_mode {
            HostAuthMode::Password => {
                if self.password.is_empty() && !self.has_saved_password {
                    return Err("请输入登录密码，或切换为「询问密码」认证方式".to_owned());
                }
                let pw =
                    (!self.password.is_empty()).then(|| RedactedString::new(self.password.clone()));
                (None, None, None, false, pw, None)
            }
            HostAuthMode::PrivateKey => {
                let idf = {
                    let trimmed = self.identity_file.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                };
                let cert = {
                    let trimmed = self.certificate_file.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                };
                let pp = (!self.passphrase.is_empty())
                    .then(|| RedactedString::new(self.passphrase.clone()));
                (idf, cert, None, false, None, pp)
            }
            HostAuthMode::Fido2 => {
                let idf = self.identity_file.trim().to_owned();
                if idf.is_empty() {
                    return Err(
                        "请选择 OpenSSH 硬件安全密钥句柄文件（例如 id_ed25519_sk）".to_owned()
                    );
                }
                let cert = {
                    let trimmed = self.certificate_file.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                };
                let app = {
                    let trimmed = self.fido2_application.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                };
                let pp = (!self.passphrase.is_empty())
                    .then(|| RedactedString::new(self.passphrase.clone()));
                (Some(idf), cert, app, self.fido2_require_pin, None, pp)
            }
            HostAuthMode::PasswordPrompt | HostAuthMode::Agent => {
                (None, None, None, false, None, None)
            }
        };
        let jump_hops: Vec<String> = self
            .jump_chain
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let jump_chain = if jump_hops.is_empty() {
            None
        } else {
            Some(jump_hops)
        };
        let tags: Vec<String> = self
            .tags
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();

        let totp_trimmed = self.totp_secret.trim();
        let totp_secret = if totp_trimmed.is_empty() {
            None
        } else {
            validate_totp_base32(totp_trimmed)?;
            Some(RedactedString::new(totp_trimmed.to_owned()))
        };
        let clear_totp_secret = self.clear_totp_secret && totp_secret.is_none();

        let (
            proxy_host,
            proxy_port,
            proxy_username,
            proxy_password,
            clear_proxy_password,
            proxy_command,
        ) = match self.proxy_mode {
            HostProxyMode::Direct => (None, None, None, None, true, None),
            HostProxyMode::HttpConnect | HostProxyMode::Socks5 => {
                let phost = self.proxy_host.trim().to_owned();
                if phost.is_empty() {
                    return Err("请输入代理服务器地址".to_owned());
                }
                let pport = self
                    .proxy_port
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| "代理端口必须是 1 到 65535 之间的有效数字".to_owned())?;
                if pport == 0 {
                    return Err("代理端口号必须大于 0".to_owned());
                }
                let puser = {
                    let t = self.proxy_username.trim();
                    (!t.is_empty()).then(|| t.to_owned())
                };
                let ppw = (!self.proxy_password.is_empty())
                    .then(|| RedactedString::new(self.proxy_password.clone()));
                let clear_pw = self.clear_proxy_password && ppw.is_none();
                (Some(phost), Some(pport), puser, ppw, clear_pw, None)
            }
            HostProxyMode::ProxyCommand => {
                let cmd = self.proxy_command.trim().to_owned();
                if cmd.is_empty() {
                    return Err("请输入 ProxyCommand 命令模板（支持 %h / %p / %r）".to_owned());
                }
                (None, None, None, None, true, Some(cmd))
            }
        };

        Ok(HostDraft {
            host_id: self.editing_host_id,
            alias,
            label,
            hostname,
            port,
            user,
            environment: self.environment,
            group_id: self.group_id,
            tags,
            jump_chain,
            auth_mode: self.auth_mode,
            identity_file,
            certificate_file,
            fido2_application,
            fido2_require_pin,
            password,
            passphrase,
            totp_secret,
            clear_totp_secret,
            forward_agent: Some(self.forward_agent),
            export_to_ssh_config: self.export_to_ssh_config,
            strict_danger_guard: self.strict_danger_guard,
            auto_expect: self.auto_expect,
            auto_tmux_session: self
                .auto_tmux_session
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            tmux_control_mode: self.tmux_control_mode,
            proxy_mode: self.proxy_mode,
            proxy_host,
            proxy_port,
            proxy_username,
            proxy_password,
            clear_proxy_password,
            proxy_command,
        })
    }
}

/// Lightweight modal state for creating a new **Host** group inside the **Vault**.
#[derive(Clone, Debug, Default)]
pub struct GroupEditorState {
    pub open: bool,
    pub name: String,
    pub parent_id: Option<GroupId>,
    pub validation_error: Option<String>,
    pub name_edit: TextEdit,
}

impl GroupEditorState {
    pub fn open_new(&mut self, parent_id: Option<GroupId>) {
        *self = Self {
            open: true,
            name: String::new(),
            parent_id,
            validation_error: None,
            name_edit: TextEdit::default(),
        };
    }

    pub fn close(&mut self) {
        self.open = false;
        self.validation_error = None;
    }

    pub fn sync_from_edit(&mut self) {
        self.name = self.name_edit.text.clone();
        self.validation_error = None;
    }

    pub fn push_text(&mut self, input: &str) -> bool {
        let mut pushed = false;
        for ch in input.chars() {
            if !ch.is_control() {
                self.name.push(ch);
                pushed = true;
            }
        }
        if pushed {
            self.validation_error = None;
            self.name_edit.replace_text(&self.name);
        }
        pushed
    }

    pub fn backspace(&mut self) -> bool {
        let popped = self.name.pop().is_some();
        if popped {
            self.validation_error = None;
            self.name_edit.replace_text(&self.name);
        }
        popped
    }
}
