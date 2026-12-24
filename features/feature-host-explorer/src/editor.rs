//! Host Editor modal state for creating, editing, and overriding **Host** records through
//! `VaultHost` without ever modifying `~/.ssh/config` (`ADR-0002`).

use app_kernel::{
    Environment, GroupId, HostAuthMode, HostDraft, HostId, HostSource, HostSummary, RedactedString,
};
use rune::TextEdit;
use rune_kit::ComboboxState;

use crate::HostEditorField;

#[derive(Clone, Debug, Default)]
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
    pub identity_file: String,
    pub password: String,
    pub passphrase: String,
    pub export_to_ssh_config: bool,
    pub strict_danger_guard: bool,
    pub auto_expect: bool,
    pub auto_tmux_session: Option<String>,
    pub active_field: HostEditorField,
    pub validation_error: Option<String>,
    pub alias_edit: TextEdit,
    pub label_edit: TextEdit,
    pub hostname_edit: TextEdit,
    pub port_edit: TextEdit,
    pub user_edit: TextEdit,
    pub jump_chain_edit: TextEdit,
    pub tags_edit: TextEdit,
    pub identity_file_edit: TextEdit,
    pub password_edit: TextEdit,
    pub passphrase_edit: TextEdit,
}

impl HostEditorState {
    pub fn open_new(&mut self, group_id: Option<GroupId>) {
        *self = Self {
            open: true,
            editing_host_id: None,
            editing_source: None,
            alias: String::new(),
            label: String::new(),
            hostname: String::new(),
            port: "22".to_owned(),
            user: String::new(),
            environment: Environment::Dev,
            group_id,
            group_combobox: ComboboxState::default(),
            jump_chain: String::new(),
            tags: String::new(),
            auth_mode: HostAuthMode::Password,
            has_saved_password: false,
            identity_file: String::new(),
            password: String::new(),
            passphrase: String::new(),
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            active_field: HostEditorField::Alias,
            validation_error: None,
            alias_edit: TextEdit::default(),
            label_edit: TextEdit::default(),
            hostname_edit: TextEdit::default(),
            port_edit: TextEdit::default(),
            user_edit: TextEdit::default(),
            jump_chain_edit: TextEdit::default(),
            tags_edit: TextEdit::default(),
            identity_file_edit: TextEdit::default(),
            password_edit: TextEdit::default(),
            passphrase_edit: TextEdit::default(),
        };
        self.sync_edits_from_strings();
    }

    pub fn open_existing(&mut self, host: &HostSummary) {
        // Editing a read-only `~/.ssh/config` host sets `editing_host_id: None` so saving creates
        // a Vault override sharing the same alias (never modifying `~/.ssh/config`).
        let editing_host_id = match host.source {
            HostSource::SshConfigReadOnly => None,
            HostSource::Vault | HostSource::VaultOverridingSshConfig => Some(host.host_id),
        };
        *self = Self {
            open: true,
            editing_host_id,
            editing_source: Some(host.source),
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
            identity_file: host.identity_file.clone().unwrap_or_default(),
            password: String::new(),
            passphrase: String::new(),
            export_to_ssh_config: host.export_to_ssh_config,
            strict_danger_guard: host.strict_danger_guard,
            auto_expect: host.auto_expect,
            auto_tmux_session: host.auto_tmux_session.clone(),
            active_field: HostEditorField::Label,
            validation_error: None,
            alias_edit: TextEdit::default(),
            label_edit: TextEdit::default(),
            hostname_edit: TextEdit::default(),
            port_edit: TextEdit::default(),
            user_edit: TextEdit::default(),
            jump_chain_edit: TextEdit::default(),
            tags_edit: TextEdit::default(),
            identity_file_edit: TextEdit::default(),
            password_edit: TextEdit::default(),
            passphrase_edit: TextEdit::default(),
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
        if self.identity_file_edit.text != self.identity_file {
            self.identity_file_edit.replace_text(&self.identity_file);
        }
        if self.password_edit.text != self.password {
            self.password_edit.replace_text(&self.password);
        }
        if self.passphrase_edit.text != self.passphrase {
            self.passphrase_edit.replace_text(&self.passphrase);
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
        self.identity_file = self.identity_file_edit.text.clone();
        self.password = self.password_edit.text.clone();
        self.passphrase = self.passphrase_edit.text.clone();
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
            HostEditorField::IdentityFile => &self.identity_file_edit,
            HostEditorField::Password => &self.password_edit,
            HostEditorField::Passphrase => &self.passphrase_edit,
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
            HostEditorField::IdentityFile => &mut self.identity_file_edit,
            HostEditorField::Password => &mut self.password_edit,
            HostEditorField::Passphrase => &mut self.passphrase_edit,
        }
    }

    pub fn close(&mut self) {
        self.open = false;
        self.validation_error = None;
        self.group_combobox = ComboboxState::default();
        self.password.clear();
        self.passphrase.clear();
        self.password_edit.clear();
        self.passphrase_edit.clear();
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
            HostEditorField::IdentityFile => &mut self.identity_file,
            HostEditorField::Password => &mut self.password,
            HostEditorField::Passphrase => &mut self.passphrase,
        }
    }

    pub fn push_text(&mut self, input: &str) -> bool {
        let is_port = self.active_field == HostEditorField::Port;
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
        const ORDER: [HostEditorField; 8] = [
            HostEditorField::Alias,
            HostEditorField::Label,
            HostEditorField::Hostname,
            HostEditorField::Port,
            HostEditorField::User,
            HostEditorField::JumpChain,
            HostEditorField::Tags,
            HostEditorField::IdentityFile,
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
            return Err("Host alias is required".to_owned());
        }

        let hostname = self.hostname.trim().to_owned();
        if hostname.is_empty() && self.editing_source != Some(HostSource::SshConfigReadOnly) {
            return Err("Hostname or IP is required".to_owned());
        }

        let port = if self.port.trim().is_empty() {
            None
        } else {
            let parsed = self
                .port
                .trim()
                .parse::<u16>()
                .map_err(|_| "Port must be a valid number between 1 and 65535".to_owned())?;
            if parsed == 0 {
                return Err("Port must be greater than 0".to_owned());
            }
            Some(parsed)
        };

        let label = {
            let trimmed = self.label.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        let user = {
            let trimmed = self.user.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        let (identity_file, password, passphrase) = match self.auth_mode {
            HostAuthMode::Password => {
                if self.password.is_empty() && !self.has_saved_password {
                    return Err("请输入登录密码，或切换为「询问密码」认证方式".to_owned());
                }
                let pw =
                    (!self.password.is_empty()).then(|| RedactedString::new(self.password.clone()));
                (None, pw, None)
            }
            HostAuthMode::PrivateKey => {
                let idf = {
                    let trimmed = self.identity_file.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                };
                let pp = (!self.passphrase.is_empty())
                    .then(|| RedactedString::new(self.passphrase.clone()));
                (idf, None, pp)
            }
            HostAuthMode::PasswordPrompt | HostAuthMode::Agent => (None, None, None),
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
            password,
            passphrase,
            export_to_ssh_config: self.export_to_ssh_config,
            strict_danger_guard: self.strict_danger_guard,
            auto_expect: self.auto_expect,
            auto_tmux_session: self
                .auto_tmux_session
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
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
