//! Tier-2 port-forwarding **Tunnel** card list, CRUD editor, and live traffic monitor
//! (`feature-port-forward`).
//!
//! Architecture invariants:
//! - Red Line #1 / ADR-0003: Zero horizontal Cargo dependencies on any sibling `features/*` crate;
//!   owns its panel visibility, host filter, runtime status/traffic cache, and edit form state
//!   privately.
//! - Red Line #2 / ADR-0003: Interacts with host capabilities exclusively through
//!   `&mut dyn TunnelHost` (`VaultHost` CRUD + `AppCommand` / `AppEvent`).
//! - Red Line #4: Pure UI projection & `Ingest`/`Derive`/`React` logic with zero blocking I/O
//!   and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

pub mod view;

pub use view::{
    PORT_FORWARD_ADD_BTN_KEY, PORT_FORWARD_FILTER_BTN_KEY, PORT_FORWARD_FORM_CANCEL_BTN_KEY,
    PORT_FORWARD_FORM_CMD_PREVIEW_KEY, PORT_FORWARD_FORM_CONFLICT_WARN_KEY,
    PORT_FORWARD_FORM_COPY_CMD_BTN_KEY, PORT_FORWARD_FORM_FLOW_PREVIEW_KEY, PORT_FORWARD_FORM_KEY,
    PORT_FORWARD_FORM_SAVE_BTN_KEY, PORT_FORWARD_HEADER_KEY, PORT_FORWARD_LIST_KEY,
    PORT_FORWARD_PANEL_KEY, build_port_forward_panel, tunnel_card_key, tunnel_copy_btn_key,
    tunnel_delete_btn_key, tunnel_edit_btn_key, tunnel_kind_badge_key, tunnel_status_badge_key,
    tunnel_toggle_btn_key, tunnel_traffic_key,
};

use std::collections::{BTreeMap, HashMap};

use app_kernel::{
    AppCommand, AppEvent, HostId, PaneId, TunnelCardProjection, TunnelDraft, TunnelEvent,
    TunnelHost, TunnelId, TunnelKind, TunnelSpec, TunnelStatus, TunnelTrafficSnapshot,
};
use rune::TextEdit;
use vt_core::{TerminalKey, TerminalModifiers};

/// Editable field focus inside the `+ Tunnel` creation/edit form.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TunnelFormField {
    #[default]
    Name,
    BindAddr,
    BindPort,
    TargetHost,
    TargetPort,
}

impl TunnelFormField {
    fn next(self, kind: TunnelKind) -> Self {
        match (self, kind.requires_target()) {
            (Self::Name, _) => Self::BindAddr,
            (Self::BindAddr, _) => Self::BindPort,
            (Self::BindPort, true) => Self::TargetHost,
            (Self::BindPort, false) => Self::Name,
            (Self::TargetHost, _) => Self::TargetPort,
            (Self::TargetPort, _) => Self::Name,
        }
    }

    fn prev(self, kind: TunnelKind) -> Self {
        match (self, kind.requires_target()) {
            (Self::Name, true) => Self::TargetPort,
            (Self::Name, false) => Self::BindPort,
            (Self::BindAddr, _) => Self::Name,
            (Self::BindPort, _) => Self::BindAddr,
            (Self::TargetHost, _) => Self::BindPort,
            (Self::TargetPort, _) => Self::TargetHost,
        }
    }
}

/// Private UI form state for creating or editing a **Tunnel**.
#[derive(Clone, Debug)]
pub struct TunnelFormState {
    pub editing_id: Option<TunnelId>,
    pub host_id: Option<HostId>,
    pub kind: TunnelKind,
    pub name: String,
    pub bind_addr: String,
    pub bind_port: String,
    pub target_host: String,
    pub target_port: String,
    pub auto_start: bool,
    pub active_field: TunnelFormField,
    pub validation_error: Option<String>,
    pub name_edit: TextEdit,
    pub bind_addr_edit: TextEdit,
    pub bind_port_edit: TextEdit,
    pub target_host_edit: TextEdit,
    pub target_port_edit: TextEdit,
}

impl Default for TunnelFormState {
    fn default() -> Self {
        let mut s = Self {
            editing_id: None,
            host_id: None,
            kind: TunnelKind::Local,
            name: String::new(),
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: "8080".to_owned(),
            target_host: "127.0.0.1".to_owned(),
            target_port: "80".to_owned(),
            auto_start: false,
            active_field: TunnelFormField::Name,
            validation_error: None,
            name_edit: TextEdit::default(),
            bind_addr_edit: TextEdit::default(),
            bind_port_edit: TextEdit::default(),
            target_host_edit: TextEdit::default(),
            target_port_edit: TextEdit::default(),
        };
        s.sync_edits_from_strings();
        s
    }
}

impl TunnelFormState {
    fn for_new(host_id: Option<HostId>) -> Self {
        Self {
            host_id,
            ..Self::default()
        }
    }

    fn from_spec(spec: &TunnelSpec) -> Self {
        let mut s = Self {
            editing_id: Some(spec.id),
            host_id: Some(spec.host_id),
            kind: spec.kind,
            name: spec.name.clone(),
            bind_addr: spec.bind_addr.clone(),
            bind_port: spec.bind_port.to_string(),
            target_host: spec.target_host.clone().unwrap_or_default(),
            target_port: spec.target_port.map(|p| p.to_string()).unwrap_or_default(),
            auto_start: spec.auto_start,
            active_field: TunnelFormField::Name,
            validation_error: None,
            name_edit: TextEdit::default(),
            bind_addr_edit: TextEdit::default(),
            bind_port_edit: TextEdit::default(),
            target_host_edit: TextEdit::default(),
            target_port_edit: TextEdit::default(),
        };
        s.sync_edits_from_strings();
        s
    }

    pub fn sync_edits_from_strings(&mut self) {
        if self.name_edit.text != self.name {
            self.name_edit.replace_text(&self.name);
        }
        if self.bind_addr_edit.text != self.bind_addr {
            self.bind_addr_edit.replace_text(&self.bind_addr);
        }
        if self.bind_port_edit.text != self.bind_port {
            self.bind_port_edit.replace_text(&self.bind_port);
        }
        if self.target_host_edit.text != self.target_host {
            self.target_host_edit.replace_text(&self.target_host);
        }
        if self.target_port_edit.text != self.target_port {
            self.target_port_edit.replace_text(&self.target_port);
        }
    }

    pub fn sync_strings_from_edits(&mut self) {
        self.name = self.name_edit.text.clone();
        self.bind_addr = self.bind_addr_edit.text.clone();
        let bp: String = self
            .bind_port_edit
            .text
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if bp != self.bind_port_edit.text {
            self.bind_port_edit.replace_text(&bp);
        }
        self.bind_port = bp;
        self.target_host = self.target_host_edit.text.clone();
        let tp: String = self
            .target_port_edit
            .text
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if tp != self.target_port_edit.text {
            self.target_port_edit.replace_text(&tp);
        }
        self.target_port = tp;
        self.validation_error = None;
    }

    pub fn edit_for(&self, field: TunnelFormField) -> &TextEdit {
        match field {
            TunnelFormField::Name => &self.name_edit,
            TunnelFormField::BindAddr => &self.bind_addr_edit,
            TunnelFormField::BindPort => &self.bind_port_edit,
            TunnelFormField::TargetHost => &self.target_host_edit,
            TunnelFormField::TargetPort => &self.target_port_edit,
        }
    }

    pub fn edit_for_mut(&mut self, field: TunnelFormField) -> &mut TextEdit {
        match field {
            TunnelFormField::Name => &mut self.name_edit,
            TunnelFormField::BindAddr => &mut self.bind_addr_edit,
            TunnelFormField::BindPort => &mut self.bind_port_edit,
            TunnelFormField::TargetHost => &mut self.target_host_edit,
            TunnelFormField::TargetPort => &mut self.target_port_edit,
        }
    }

    fn to_draft(&self, fallback_host_id: Option<HostId>) -> Result<TunnelDraft, String> {
        let host_id = self
            .host_id
            .or(fallback_host_id)
            .ok_or_else(|| "请先选择或聚焦一台主机后再创建隧道".to_owned())?;

        let bind_port = self
            .bind_port
            .trim()
            .parse::<u16>()
            .map_err(|_| "监听端口必须是 0 到 65535 之间的有效数字".to_owned())?;

        let (target_host, target_port) = if self.kind.requires_target() {
            let port = self
                .target_port
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| "目标端口必须在 1 到 65535 之间".to_owned())?;
            (Some(self.target_host.trim().to_owned()), Some(port))
        } else {
            (None, None)
        };

        let draft = TunnelDraft {
            id: self.editing_id,
            host_id,
            name: self.name.trim().to_owned(),
            kind: self.kind,
            bind_addr: self.bind_addr.trim().to_owned(),
            bind_port,
            target_host,
            target_port,
            auto_start: self.auto_start,
        };
        draft.validate()?;
        Ok(draft)
    }

    fn active_buffer_mut(&mut self) -> &mut String {
        match self.active_field {
            TunnelFormField::Name => &mut self.name,
            TunnelFormField::BindAddr => &mut self.bind_addr,
            TunnelFormField::BindPort => &mut self.bind_port,
            TunnelFormField::TargetHost => &mut self.target_host,
            TunnelFormField::TargetPort => &mut self.target_port,
        }
    }

    /// Formats a live directional traffic flow preview for `-L`, `-R`, or `-D`.
    pub fn flow_preview(&self) -> String {
        let bind_addr = if self.bind_addr.trim().is_empty() {
            "127.0.0.1"
        } else {
            self.bind_addr.trim()
        };
        let bind_port = if self.bind_port.trim().is_empty() {
            "?"
        } else {
            self.bind_port.trim()
        };
        let target_host = if self.target_host.trim().is_empty() {
            "?"
        } else {
            self.target_host.trim()
        };
        let target_port = if self.target_port.trim().is_empty() {
            "?"
        } else {
            self.target_port.trim()
        };
        match self.kind {
            TunnelKind::Local => {
                format!(
                    "本机 {bind_addr}:{bind_port} ──▶ SSH 主机 ──▶ 远端 {target_host}:{target_port}"
                )
            }
            TunnelKind::Remote => {
                format!(
                    "远端 {bind_addr}:{bind_port} ──▶ SSH 主机 ──▶ 本机 {target_host}:{target_port}"
                )
            }
            TunnelKind::Dynamic => {
                format!("本机 SOCKS5 {bind_addr}:{bind_port} ──▶ SSH 主机 ──▶ 动态目标")
            }
        }
    }

    /// Returns a concise Chinese role description for the currently selected `TunnelKind`.
    pub fn mode_hint(&self) -> &'static str {
        match self.kind {
            TunnelKind::Local => "本地转发：将远端内网服务映射到本机端口访问",
            TunnelKind::Remote => "远程转发：将本机服务暴露给远端 SSH 主机访问",
            TunnelKind::Dynamic => "动态代理：在本机开启 SOCKS5 代理，无需填写目标主机",
        }
    }

    /// Formats a ready-to-copy equivalent OpenSSH `-L`/`-R`/`-D` **Tunnel** command preview.
    pub fn tunnel_command_preview(&self, host_target: Option<&HostSshTarget>) -> String {
        let bind_addr = if self.bind_addr.trim().is_empty() {
            "127.0.0.1".to_owned()
        } else {
            format_tunnel_addr(&self.bind_addr)
        };
        let bind_port = if self.bind_port.trim().is_empty() {
            "?"
        } else {
            self.bind_port.trim()
        };
        let target_host = if self.target_host.trim().is_empty() {
            "?".to_owned()
        } else {
            format_tunnel_addr(&self.target_host)
        };
        let target_port = if self.target_port.trim().is_empty() {
            "?"
        } else {
            self.target_port.trim()
        };
        let (port_flag, host_arg) = match host_target {
            Some(target) if !target.hostname.trim().is_empty() => {
                let raw_dest = match target
                    .user
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                {
                    Some(u) => format!("{u}@{}", target.hostname.trim()),
                    None => target.hostname.trim().to_owned(),
                };
                let escaped_dest =
                    quote_shell_token_if_needed(&raw_dest, &['.', '-', '_', '@', ':']);
                let p_flag = if target.port != 22 && target.port > 0 {
                    format!("-p {} ", target.port)
                } else {
                    String::new()
                };
                (p_flag, escaped_dest)
            }
            _ => (String::new(), "<主机>".to_owned()),
        };
        let (flag, raw_spec) = match self.kind {
            TunnelKind::Local => (
                "-L",
                format!("{bind_addr}:{bind_port}:{target_host}:{target_port}"),
            ),
            TunnelKind::Remote => (
                "-R",
                format!("{bind_addr}:{bind_port}:{target_host}:{target_port}"),
            ),
            TunnelKind::Dynamic => ("-D", format!("{bind_addr}:{bind_port}")),
        };
        let spec_arg = quote_shell_token_if_needed(&raw_spec, &['.', '-', '_', ':']);
        format!("ssh -N {port_flag}{flag} {spec_arg} -- {host_arg}")
    }
}

/// Resolved SSH connection target metadata for rendering a **Tunnel** CLI preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSshTarget {
    pub hostname: String,
    pub user: Option<String>,
    pub port: u16,
}

fn format_tunnel_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    let is_valid_ipv6 = match trimmed.split_once('%') {
        Some((addr, zone)) => {
            !zone.is_empty()
                && zone
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
                && addr.parse::<std::net::Ipv6Addr>().is_ok()
        }
        None => trimmed.parse::<std::net::Ipv6Addr>().is_ok(),
    };
    if is_valid_ipv6 {
        format!("[{trimmed}]")
    } else {
        trimmed.to_owned()
    }
}

fn quote_shell_token_if_needed(raw: &str, allowed_extra: &[char]) -> String {
    if !raw.is_empty()
        && raw
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || allowed_extra.contains(&ch))
    {
        raw.to_owned()
    } else {
        app_kernel::shell_single_quote(raw)
    }
}

/// UI interaction actions routed through `PortForwardState::react_action`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortForwardAction {
    TogglePanel,
    ToggleHostFilter,
    ToggleTunnel(TunnelId),
    CopyTunnelEndpoint(TunnelId),
    CopyFormProxyCommand,
    OpenCreateForm,
    OpenEditForm(TunnelId),
    CancelForm,
    SetFormKind(TunnelKind),
    FocusFormField(TunnelFormField),
    ToggleFormAutoStart,
    SubmitForm,
    SaveDraft(TunnelDraft),
    DeleteTunnel(TunnelId),
    SyncFormFromEdits,
}

/// Private Tier-2 UI state owned exclusively by `feature-port-forward` (`ADR-0003`).
#[derive(Debug)]
pub struct PortForwardState {
    panel_open: bool,
    filter_focused_host_only: bool,
    focused_host: Option<(HostId, String)>,
    specs: Vec<TunnelSpec>,
    host_labels: HashMap<HostId, String>,
    host_ssh_targets: HashMap<HostId, HostSshTarget>,
    statuses: BTreeMap<TunnelId, TunnelStatus>,
    effective_ports: BTreeMap<TunnelId, u16>,
    traffic: BTreeMap<TunnelId, TunnelTrafficSnapshot>,
    copied_tunnel_id: Option<TunnelId>,
    form_command_copied: bool,
    form_open: bool,
    form_focused: bool,
    editor: TunnelFormState,
}

impl Default for PortForwardState {
    fn default() -> Self {
        Self::new()
    }
}

impl PortForwardState {
    pub fn new() -> Self {
        Self {
            panel_open: false,
            filter_focused_host_only: false,
            focused_host: None,
            specs: Vec::new(),
            host_labels: HashMap::new(),
            host_ssh_targets: HashMap::new(),
            statuses: BTreeMap::new(),
            effective_ports: BTreeMap::new(),
            traffic: BTreeMap::new(),
            copied_tunnel_id: None,
            form_command_copied: false,
            form_open: false,
            form_focused: false,
            editor: TunnelFormState::default(),
        }
    }

    pub fn is_panel_open(&self) -> bool {
        self.panel_open
    }

    pub fn set_panel_open(&mut self, open: bool) -> bool {
        if self.panel_open == open {
            return false;
        }
        self.panel_open = open;
        if !open {
            self.form_open = false;
            self.form_focused = false;
        }
        true
    }

    pub fn toggle_panel(&mut self) -> bool {
        let next = !self.panel_open;
        self.set_panel_open(next)
    }

    pub fn is_form_open(&self) -> bool {
        self.form_open
    }

    /// Returns `true` while the Tunnel create/edit form is open AND actively focused.
    pub fn captures_input(&self) -> bool {
        self.panel_open && self.form_open && self.form_focused
    }

    /// Blurs keyboard/paste capture on the Tunnel form (e.g., when clicking back onto a terminal
    /// Pane) without discarding the user's draft fields.
    pub fn blur_form(&mut self) {
        self.form_focused = false;
    }

    pub fn filter_focused_host_only(&self) -> bool {
        self.filter_focused_host_only
    }

    pub fn focused_host(&self) -> Option<&(HostId, String)> {
        self.focused_host.as_ref()
    }

    pub fn editor(&self) -> &TunnelFormState {
        &self.editor
    }

    pub fn editor_mut(&mut self) -> &mut TunnelFormState {
        &mut self.editor
    }

    pub fn copied_tunnel_id(&self) -> Option<TunnelId> {
        self.copied_tunnel_id
    }

    pub fn form_command_copied(&self) -> bool {
        self.form_command_copied
    }

    pub fn editor_tunnel_command_preview(&self) -> String {
        let host_id = self
            .editor
            .host_id
            .or_else(|| self.focused_host.as_ref().map(|(id, _)| *id));
        let fallback_target = host_id
            .and_then(|id| self.host_labels.get(&id).cloned())
            .or_else(|| self.focused_host.as_ref().map(|(_, label)| label.clone()))
            .map(|hostname| HostSshTarget {
                hostname,
                user: None,
                port: 22,
            });
        let host_target = host_id
            .and_then(|id| self.host_ssh_targets.get(&id))
            .or(fallback_target.as_ref());
        self.editor.tunnel_command_preview(host_target)
    }

    /// Checks whether the form's local bind address/port (`-L` or `-D`) overlaps with another
    /// configured local-listening **Tunnel** so the user gets an immediate non-blocking warning.
    pub fn editor_local_port_conflict(&self) -> Option<String> {
        if matches!(self.editor.kind, TunnelKind::Remote) {
            return None;
        }
        let port = self.editor.bind_port.trim().parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        let addr = normalize_bind_addr(&self.editor.bind_addr);
        for spec in &self.specs {
            if self.editor.editing_id == Some(spec.id) {
                continue;
            }
            if matches!(spec.kind, TunnelKind::Remote) {
                continue;
            }
            let effective = self.effective_ports.get(&spec.id).copied();
            let port_matches = spec.bind_port == port || effective == Some(port);
            if !port_matches {
                continue;
            }
            if bind_addrs_overlap(&addr, &normalize_bind_addr(&spec.bind_addr)) {
                let running_tag = if self.status(spec.id).is_running_or_starting() {
                    "正在运行中的"
                } else {
                    "已配置的"
                };
                return Some(format!(
                    "提示：本地端口 {port} 与{running_tag}隧道「{}」冲突，同时启动将失败",
                    spec.name
                ));
            }
        }
        None
    }

    pub fn status(&self, tunnel_id: TunnelId) -> TunnelStatus {
        self.statuses
            .get(&tunnel_id)
            .cloned()
            .unwrap_or(TunnelStatus::Stopped)
    }

    pub fn traffic(&self, tunnel_id: TunnelId) -> TunnelTrafficSnapshot {
        self.traffic.get(&tunnel_id).copied().unwrap_or_default()
    }

    pub fn active_tunnel_count(&self) -> usize {
        self.specs
            .iter()
            .filter(|s| self.status(s.id).is_active())
            .count()
    }

    pub fn total_tunnel_count(&self) -> usize {
        self.specs.len()
    }

    /// Returns read-only card projections for visible **Tunnels** (honoring host filter).
    pub fn cards(&self) -> Vec<TunnelCardProjection> {
        let filter_host = if self.filter_focused_host_only {
            self.focused_host.as_ref().map(|(id, _)| *id)
        } else {
            None
        };

        self.specs
            .iter()
            .filter(|spec| filter_host.is_none_or(|hid| spec.host_id == hid))
            .map(|spec| self.project_card(spec))
            .collect()
    }

    pub fn card(&self, tunnel_id: TunnelId) -> Option<TunnelCardProjection> {
        self.specs
            .iter()
            .find(|spec| spec.id == tunnel_id)
            .map(|spec| self.project_card(spec))
    }

    fn project_card(&self, spec: &TunnelSpec) -> TunnelCardProjection {
        let host_label = self
            .host_labels
            .get(&spec.host_id)
            .cloned()
            .or_else(|| {
                self.focused_host
                    .as_ref()
                    .filter(|(id, _)| *id == spec.host_id)
                    .map(|(_, label)| label.clone())
            })
            .unwrap_or_else(|| format!("Host #{}", spec.host_id.0));

        TunnelCardProjection {
            spec: spec.clone(),
            host_label,
            effective_bind_port: self.effective_ports.get(&spec.id).copied(),
            status: self.status(spec.id),
            traffic: self.traffic(spec.id),
        }
    }

    /// Phase 1 (`Ingest`): non-blocking drain of `TunnelEvent`s updating status & traffic counters.
    pub fn ingest(&mut self, host: &mut dyn TunnelHost) -> bool {
        let events = host.drain_tunnel_events();
        if events.is_empty() {
            return false;
        }
        let mut changed = false;
        for event in events {
            match event {
                TunnelEvent::StatusChanged {
                    tunnel_id,
                    host_id,
                    status,
                    effective_bind_port,
                } => {
                    let prev_status = self.statuses.insert(tunnel_id, status.clone());
                    let prev_port = match effective_bind_port {
                        Some(p) => self.effective_ports.insert(tunnel_id, p),
                        None => self.effective_ports.remove(&tunnel_id),
                    };
                    if prev_status.as_ref() != Some(&status) || prev_port != effective_bind_port {
                        changed = true;
                    }
                    if matches!(status, TunnelStatus::Stopped) {
                        self.traffic.remove(&tunnel_id);
                    }
                    host.emit_tunnel_event(AppEvent::TunnelStatusChanged {
                        tunnel_id,
                        host_id,
                        status,
                    });
                }
                TunnelEvent::TrafficUpdated {
                    tunnel_id, traffic, ..
                } => {
                    let prev = self.traffic.insert(tunnel_id, traffic);
                    if prev != Some(traffic) {
                        changed = true;
                    }
                    host.emit_tunnel_event(AppEvent::TunnelTrafficUpdated { tunnel_id, traffic });
                }
            }
        }
        changed
    }

    /// Phase 2 (`Derive`): synchronizes configured **Tunnel** specs and **Host** labels from
    /// `VaultHost` and tracks the currently focused **Pane**'s **Host**.
    pub fn derive(&mut self, host: &mut dyn TunnelHost) -> bool {
        let mut changed = false;

        let next_focused = host.focused_tunnel_host();
        if self.focused_host != next_focused {
            self.focused_host = next_focused;
            changed = true;
        }

        let next_specs = host.tunnel_specs();
        if self.specs != next_specs {
            self.specs = next_specs;
            changed = true;
        }

        let summaries = host.host_summaries();
        let next_labels: HashMap<HostId, String> = summaries
            .iter()
            .map(|h| (h.host_id, h.label.clone()))
            .collect();
        if self.host_labels != next_labels {
            self.host_labels = next_labels;
            changed = true;
        }
        let next_targets: HashMap<HostId, HostSshTarget> = summaries
            .into_iter()
            .map(|h| {
                (
                    h.host_id,
                    HostSshTarget {
                        hostname: h.hostname,
                        user: h.user,
                        port: h.port,
                    },
                )
            })
            .collect();
        if self.host_ssh_targets != next_targets {
            self.host_ssh_targets = next_targets;
            changed = true;
        }

        changed
    }

    /// Phase 3 (`React`): handles card toggles, form lifecycle, and Vault CRUD via `&mut dyn TunnelHost`.
    pub fn react_action(&mut self, action: PortForwardAction, host: &mut dyn TunnelHost) -> bool {
        match action {
            PortForwardAction::TogglePanel => self.toggle_panel(),
            PortForwardAction::ToggleHostFilter => {
                self.filter_focused_host_only = !self.filter_focused_host_only;
                true
            }
            PortForwardAction::ToggleTunnel(tunnel_id) => {
                self.copied_tunnel_id = None;
                self.react_toggle_tunnel(tunnel_id, host)
            }
            PortForwardAction::CopyTunnelEndpoint(tunnel_id) => {
                self.form_command_copied = false;
                self.react_copy_tunnel_endpoint(tunnel_id, host)
            }
            PortForwardAction::CopyFormProxyCommand => {
                let text = self.editor_tunnel_command_preview();
                self.form_command_copied = true;
                self.copied_tunnel_id = None;
                host.push_tunnel_command(AppCommand::CopyText {
                    pane_id: PaneId(0),
                    text,
                });
                true
            }
            PortForwardAction::OpenCreateForm => {
                self.copied_tunnel_id = None;
                self.form_command_copied = false;
                if self.form_open && self.editor.editing_id.is_none() {
                    self.form_open = false;
                    self.form_focused = false;
                    self.editor.validation_error = None;
                    return true;
                }
                let default_host = self
                    .focused_host
                    .as_ref()
                    .map(|(id, _)| *id)
                    .or_else(|| self.host_labels.keys().next().copied());
                self.editor = TunnelFormState::for_new(default_host);
                self.form_open = true;
                self.form_focused = true;
                self.panel_open = true;
                true
            }
            PortForwardAction::OpenEditForm(tunnel_id) => {
                let Some(spec) = self.specs.iter().find(|s| s.id == tunnel_id) else {
                    return false;
                };
                self.editor = TunnelFormState::from_spec(spec);
                self.form_command_copied = false;
                self.form_open = true;
                self.form_focused = true;
                self.panel_open = true;
                true
            }
            PortForwardAction::CancelForm => {
                if !self.form_open {
                    return false;
                }
                self.form_open = false;
                self.form_focused = false;
                self.form_command_copied = false;
                self.editor.validation_error = None;
                true
            }
            PortForwardAction::SetFormKind(kind) => {
                self.editor.kind = kind;
                self.form_command_copied = false;
                if !kind.requires_target()
                    && matches!(
                        self.editor.active_field,
                        TunnelFormField::TargetHost | TunnelFormField::TargetPort
                    )
                {
                    self.editor.active_field = TunnelFormField::BindPort;
                }
                self.editor.validation_error = None;
                true
            }
            PortForwardAction::FocusFormField(field) => {
                self.editor.active_field = field;
                self.form_focused = self.form_open && self.panel_open;
                true
            }
            PortForwardAction::ToggleFormAutoStart => {
                self.editor.auto_start = !self.editor.auto_start;
                true
            }
            PortForwardAction::SubmitForm => {
                let fallback_host = self
                    .focused_host
                    .as_ref()
                    .map(|(id, _)| *id)
                    .or_else(|| self.host_labels.keys().next().copied());
                match self.editor.to_draft(fallback_host) {
                    Ok(draft) => match self.react_save_draft(draft, host) {
                        Ok(_) => {
                            self.form_open = false;
                            self.form_focused = false;
                            self.editor.validation_error = None;
                            true
                        }
                        Err(reason) => {
                            self.editor.validation_error = Some(reason);
                            true
                        }
                    },
                    Err(reason) => {
                        self.editor.validation_error = Some(reason.clone());
                        host.emit_tunnel_event(AppEvent::TunnelValidationFailed { reason });
                        true
                    }
                }
            }
            PortForwardAction::SaveDraft(draft) => match self.react_save_draft(draft, host) {
                Ok(_) => {
                    self.form_open = false;
                    self.form_focused = false;
                    self.editor.validation_error = None;
                    true
                }
                Err(reason) => {
                    self.editor.validation_error = Some(reason);
                    true
                }
            },
            PortForwardAction::DeleteTunnel(tunnel_id) => self.react_delete_tunnel(tunnel_id, host),
            PortForwardAction::SyncFormFromEdits => {
                self.editor.sync_strings_from_edits();
                self.form_command_copied = false;
                true
            }
        }
    }

    /// Emits `AppCommand::TunnelStart` or `AppCommand::TunnelStop` for `tunnel_id`.
    pub fn react_toggle_tunnel(&mut self, tunnel_id: TunnelId, host: &mut dyn TunnelHost) -> bool {
        if !self.specs.iter().any(|s| s.id == tunnel_id) {
            return false;
        }
        let cmd = if self.status(tunnel_id).is_running_or_starting() {
            AppCommand::TunnelStop { tunnel_id }
        } else {
            AppCommand::TunnelStart { tunnel_id }
        };
        host.push_tunnel_command(cmd);
        true
    }

    /// Copies the ready-to-use endpoint or `socks5://` proxy URI of `tunnel_id` via `AppCommand::CopyText`.
    pub fn react_copy_tunnel_endpoint(
        &mut self,
        tunnel_id: TunnelId,
        host: &mut dyn TunnelHost,
    ) -> bool {
        let Some(spec) = self.specs.iter().find(|s| s.id == tunnel_id) else {
            return false;
        };
        let text = spec.copyable_endpoint(self.effective_ports.get(&tunnel_id).copied());
        self.copied_tunnel_id = Some(tunnel_id);
        host.push_tunnel_command(AppCommand::CopyText {
            pane_id: PaneId(0),
            text,
        });
        true
    }

    /// Validates and persists a **Tunnel** draft into the encrypted **Vault** via `VaultHost`,
    /// flagging `vault_dirty` for debounced Phase 4 persistence.
    pub fn react_save_draft(
        &mut self,
        draft: TunnelDraft,
        host: &mut dyn TunnelHost,
    ) -> Result<TunnelId, String> {
        if let Err(reason) = draft.validate() {
            host.emit_tunnel_event(AppEvent::TunnelValidationFailed {
                reason: reason.clone(),
            });
            return Err(reason);
        }
        let host_id = draft.host_id;
        let was_running = draft
            .id
            .is_some_and(|id| self.status(id).is_running_or_starting());

        match host.upsert_tunnel(draft) {
            Ok(tunnel_id) => {
                host.mark_vault_dirty();
                self.specs = host.tunnel_specs();
                host.emit_tunnel_event(AppEvent::TunnelSaved { tunnel_id, host_id });
                if was_running {
                    host.push_tunnel_command(AppCommand::TunnelStop { tunnel_id });
                    host.push_tunnel_command(AppCommand::TunnelStart { tunnel_id });
                }
                Ok(tunnel_id)
            }
            Err(reason) => {
                host.emit_tunnel_event(AppEvent::TunnelValidationFailed {
                    reason: reason.clone(),
                });
                Err(reason)
            }
        }
    }

    /// Deletes a **Tunnel** from the encrypted **Vault**, marks `vault_dirty`, and ensures any
    /// active port-forwarding listener is stopped immediately.
    pub fn react_delete_tunnel(&mut self, tunnel_id: TunnelId, host: &mut dyn TunnelHost) -> bool {
        match host.delete_tunnel(tunnel_id) {
            Ok(true) => {
                host.mark_vault_dirty();
                self.specs = host.tunnel_specs();
                self.statuses.remove(&tunnel_id);
                self.effective_ports.remove(&tunnel_id);
                self.traffic.remove(&tunnel_id);
                if self.editor.editing_id == Some(tunnel_id) {
                    self.form_open = false;
                }
                host.push_tunnel_command(AppCommand::TunnelStop { tunnel_id });
                host.emit_tunnel_event(AppEvent::TunnelDeleted { tunnel_id });
                true
            }
            Ok(false) => false,
            Err(reason) => {
                host.emit_tunnel_event(AppEvent::TunnelValidationFailed { reason });
                true
            }
        }
    }

    /// Handles keyboard input strictly while the `+ Tunnel` create/edit form is open (preserving
    /// Red Line #5 lossless terminal input whenever the form is closed).
    pub fn react_key(
        &mut self,
        key: &TerminalKey,
        mods: TerminalModifiers,
        host: &mut dyn TunnelHost,
    ) -> bool {
        if !self.captures_input() {
            return false;
        }
        match key {
            TerminalKey::Escape => self.react_action(PortForwardAction::CancelForm, host),
            TerminalKey::Enter => self.react_action(PortForwardAction::SubmitForm, host),
            TerminalKey::Tab => {
                let kind = self.editor.kind;
                self.editor.active_field = if mods.shift {
                    self.editor.active_field.prev(kind)
                } else {
                    self.editor.active_field.next(kind)
                };
                true
            }
            TerminalKey::Backspace => {
                self.editor.active_buffer_mut().pop();
                self.editor.validation_error = None;
                self.editor.sync_edits_from_strings();
                true
            }
            TerminalKey::Text(s) if !mods.ctrl && !mods.alt && !mods.super_key => {
                self.append_form_text(s);
                self.editor.sync_edits_from_strings();
                true
            }
            _ => true,
        }
    }

    /// Consumes clipboard paste strictly while the `+ Tunnel` create/edit form is open and focused.
    pub fn react_paste(&mut self, text: &str) -> bool {
        if !self.captures_input() {
            return false;
        }
        self.append_form_text(text);
        self.editor.sync_edits_from_strings();
        true
    }

    /// Consumes IME commit text strictly while the `+ Tunnel` create/edit form is open and focused.
    pub fn react_ime_commit(&mut self, text: &str) -> bool {
        if !self.captures_input() {
            return false;
        }
        self.append_form_text(text);
        self.editor.sync_edits_from_strings();
        true
    }

    fn append_form_text(&mut self, s: &str) {
        let is_port_field = matches!(
            self.editor.active_field,
            TunnelFormField::BindPort | TunnelFormField::TargetPort
        );
        let buf = self.editor.active_buffer_mut();
        for ch in s.chars() {
            if ch.is_control() {
                continue;
            }
            if is_port_field && !ch.is_ascii_digit() {
                continue;
            }
            if buf.len() < 128 {
                buf.push(ch);
            }
        }
        self.editor.validation_error = None;
    }
}

fn normalize_bind_addr(addr: &str) -> String {
    let trimmed = addr.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "localhost" {
        "127.0.0.1".to_owned()
    } else {
        trimmed
    }
}

fn bind_addrs_overlap(a: &str, b: &str) -> bool {
    a == b || a == "0.0.0.0" || b == "0.0.0.0" || a == "::" || b == "::" || a == "*" || b == "*"
}

/// Formats byte counters compactly for live Tunnel traffic badges (`512 B`, `2.0 KiB`, `3.0 MiB`).
pub fn format_bytes_compact(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}
