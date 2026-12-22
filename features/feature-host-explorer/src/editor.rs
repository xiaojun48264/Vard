//! Host Editor modal state for creating, editing, and overriding **Host** records through
//! `VaultHost` without ever modifying `~/.ssh/config` (`ADR-0002`).

use app_kernel::{Environment, GroupId, HostDraft, HostId, HostSource, HostSummary};

use crate::HostEditorField;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
    pub jump_chain: String,
    pub tags: String,
    pub identity_file: String,
    pub export_to_ssh_config: bool,
    pub strict_danger_guard: bool,
    pub auto_expect: bool,
    pub auto_tmux_session: Option<String>,
    pub active_field: HostEditorField,
    pub validation_error: Option<String>,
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
            jump_chain: String::new(),
            tags: String::new(),
            identity_file: String::new(),
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            active_field: HostEditorField::Alias,
            validation_error: None,
        };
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
            jump_chain: host.jump_chain.join(", "),
            tags: host.tags.join(", "),
            identity_file: host.identity_file.clone().unwrap_or_default(),
            export_to_ssh_config: host.export_to_ssh_config,
            strict_danger_guard: host.strict_danger_guard,
            auto_expect: host.auto_expect,
            auto_tmux_session: host.auto_tmux_session.clone(),
            active_field: HostEditorField::Label,
            validation_error: None,
        };
    }

    pub fn close(&mut self) {
        self.open = false;
        self.validation_error = None;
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
        }
        pushed
    }

    pub fn backspace(&mut self) -> bool {
        let popped = self.active_text_mut().pop().is_some();
        if popped {
            self.validation_error = None;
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
        let identity_file = {
            let trimmed = self.identity_file.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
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
            identity_file,
            password: None,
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupEditorState {
    pub open: bool,
    pub name: String,
    pub parent_id: Option<GroupId>,
    pub validation_error: Option<String>,
}

impl GroupEditorState {
    pub fn open_new(&mut self, parent_id: Option<GroupId>) {
        *self = Self {
            open: true,
            name: String::new(),
            parent_id,
            validation_error: None,
        };
    }

    pub fn close(&mut self) {
        self.open = false;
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
        }
        pushed
    }

    pub fn backspace(&mut self) -> bool {
        let popped = self.name.pop().is_some();
        if popped {
            self.validation_error = None;
        }
        popped
    }
}
