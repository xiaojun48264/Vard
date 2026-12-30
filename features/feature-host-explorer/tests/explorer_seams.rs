use std::collections::HashMap;
use std::path::{Path, PathBuf};

use app_kernel::{
    AppCommand, AppEvent, Environment, GroupId, HostAuthMode, HostDraft, HostExplorerHost,
    HostGroupSummary, HostId, HostSource, HostSummary, OpenHostTarget, VaultHost, VaultLockState,
    VaultStatusProjection, VaultUnlockMode,
};
use feature_host_explorer::{
    ExplorerTreeRow, FilterPill, HostExplorerAction, HostExplorerState, TreeSectionKind,
};
use vt_core::{TerminalKey, TerminalModifiers};

struct FakeHostExplorerHost {
    vault_hosts: Vec<HostSummary>,
    saved_totp_secrets: HashMap<HostId, String>,
    ssh_readonly_hosts: Vec<HostSummary>,
    groups: Vec<HostGroupSummary>,
    next_host_id: u64,
    next_group_id: u64,
    managed_export_enabled: bool,
    default_ssh_key_dir: Option<PathBuf>,
    vault_dirty_calls: usize,
    vard_ssh_config_dirty_calls: usize,
    host_summaries_calls: std::cell::Cell<usize>,
    commands: Vec<AppCommand>,
    events: Vec<AppEvent>,
}

impl FakeHostExplorerHost {
    fn new() -> Self {
        Self {
            vault_hosts: Vec::new(),
            saved_totp_secrets: HashMap::new(),
            ssh_readonly_hosts: Vec::new(),
            groups: Vec::new(),
            next_host_id: 100,
            next_group_id: 10,
            managed_export_enabled: true,
            default_ssh_key_dir: None,
            vault_dirty_calls: 0,
            vard_ssh_config_dirty_calls: 0,
            host_summaries_calls: std::cell::Cell::new(0),
            commands: Vec::new(),
            events: Vec::new(),
        }
    }

    fn merged_hosts(&self) -> Vec<HostSummary> {
        let ssh_by_alias: HashMap<&str, &HostSummary> = self
            .ssh_readonly_hosts
            .iter()
            .map(|h| (h.alias.as_str(), h))
            .collect();

        let mut out = Vec::new();
        let mut overridden = std::collections::HashSet::new();
        for vh in &self.vault_hosts {
            overridden.insert(vh.alias.as_str());
            let mut h = vh.clone();
            if let Some(imp) = ssh_by_alias.get(vh.alias.as_str()) {
                h.source = HostSource::VaultOverridingSshConfig;
                if h.hostname.is_empty() {
                    h.hostname = imp.hostname.clone();
                }
                if h.user.is_none() {
                    h.user = imp.user.clone();
                }
                if h.jump_chain.is_empty() {
                    h.jump_chain = imp.jump_chain.clone();
                }
            } else {
                h.source = HostSource::Vault;
            }
            out.push(h);
        }
        for imp in &self.ssh_readonly_hosts {
            if !overridden.contains(imp.alias.as_str()) {
                out.push(imp.clone());
            }
        }
        out
    }
}

impl VaultHost for FakeHostExplorerHost {
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: self.merged_hosts().len(),
            snippet_count: 0,
            tunnel_count: 0,
            ssh_config_diagnostics: Vec::new(),
            managed_export_enabled: self.managed_export_enabled,
            managed_include_configured: true,
            auto_lock_timeout_secs: None,
            sync_right_drawer_across_tabs: false,
            last_error: None,
        }
    }

    fn host_summaries(&self) -> Vec<HostSummary> {
        self.host_summaries_calls
            .set(self.host_summaries_calls.get() + 1);
        self.merged_hosts()
    }

    fn group_summaries(&self) -> Vec<HostGroupSummary> {
        self.groups.clone()
    }

    fn default_ssh_key_dir(&self) -> Option<PathBuf> {
        self.default_ssh_key_dir.clone()
    }

    fn totp_preview_for_host(&self, host_id: HostId) -> Option<(String, u64)> {
        let secret = self.saved_totp_secrets.get(&host_id)?;
        app_kernel::totp_preview_now(secret).ok()
    }

    fn upsert_host(&mut self, draft: HostDraft) -> Result<HostId, String> {
        if draft.alias.trim().is_empty() {
            return Err("alias cannot be empty".to_owned());
        }
        if let Some(existing_id) = draft.host_id
            && let Some(existing) = self
                .vault_hosts
                .iter_mut()
                .find(|h| h.host_id == existing_id)
        {
            existing.alias = draft.alias.clone();
            existing.label = draft.label.unwrap_or_else(|| draft.alias.clone());
            existing.hostname = draft.hostname;
            existing.port = draft.port.unwrap_or(22);
            existing.user = draft.user;
            existing.environment = draft.environment;
            existing.group_id = draft.group_id;
            existing.jump_chain = draft.jump_chain.unwrap_or_default();
            existing.identity_file = draft.identity_file;
            if draft.clear_totp_secret {
                self.saved_totp_secrets.remove(&existing_id);
                existing.has_saved_totp = false;
            } else if let Some(secret) = draft.totp_secret {
                self.saved_totp_secrets
                    .insert(existing_id, secret.expose().to_owned());
                existing.has_saved_totp = true;
            }
            if let Some(fa) = draft.forward_agent {
                existing.forward_agent = fa;
            }
            existing.export_to_ssh_config = draft.export_to_ssh_config;
            existing.strict_danger_guard = draft.strict_danger_guard;
            existing.auto_expect = draft.auto_expect;
            existing.auto_tmux_session = draft.auto_tmux_session;
            existing.tags = draft.tags;
            return Ok(existing_id);
        }

        let id = HostId(self.next_host_id);
        self.next_host_id += 1;
        let alias = draft.alias;
        let label = draft.label.unwrap_or_else(|| alias.clone());
        let has_saved_totp = if draft.clear_totp_secret {
            false
        } else if let Some(secret) = draft.totp_secret {
            self.saved_totp_secrets
                .insert(id, secret.expose().to_owned());
            true
        } else {
            false
        };
        self.vault_hosts.push(HostSummary {
            host_id: id,
            alias,
            label,
            hostname: draft.hostname,
            port: draft.port.unwrap_or(22),
            user: draft.user,
            environment: draft.environment,
            group_id: draft.group_id,
            jump_chain: draft.jump_chain.unwrap_or_default(),
            auth_mode: draft.auth_mode,
            has_saved_password: draft.password.as_ref().is_some_and(|p| !p.is_empty()),
            has_saved_totp,
            certificate: None,
            identity_file: draft.identity_file,
            certificate_file: draft.certificate_file,
            fido2_application: None,
            fido2_require_pin: false,
            forward_agent: draft.forward_agent.unwrap_or(false),
            export_to_ssh_config: draft.export_to_ssh_config,
            strict_danger_guard: draft.strict_danger_guard,
            auto_expect: draft.auto_expect,
            auto_tmux_session: draft.auto_tmux_session,
            tmux_control_mode: false,
            proxy: app_kernel::HostProxySummary::default(),
            tags: draft.tags,
            source: HostSource::Vault,
        });
        Ok(id)
    }

    fn delete_host(&mut self, host_id: HostId) -> Result<bool, String> {
        let before = self.vault_hosts.len();
        self.vault_hosts.retain(|h| h.host_id != host_id);
        Ok(self.vault_hosts.len() != before)
    }

    fn create_group(
        &mut self,
        name: String,
        parent_id: Option<GroupId>,
    ) -> Result<GroupId, String> {
        if name.trim().is_empty() {
            return Err("group name cannot be empty".to_owned());
        }
        let id = GroupId(self.next_group_id);
        self.next_group_id += 1;
        self.groups.push(HostGroupSummary {
            id,
            name,
            parent_id,
        });
        Ok(id)
    }

    fn delete_group(&mut self, group_id: GroupId) -> Result<bool, String> {
        let before = self.groups.len();
        self.groups.retain(|g| g.id != group_id);
        for host in &mut self.vault_hosts {
            if host.group_id == Some(group_id) {
                host.group_id = None;
            }
        }
        Ok(self.groups.len() != before)
    }

    fn mark_vault_dirty(&mut self) {
        self.vault_dirty_calls += 1;
    }

    fn mark_vard_ssh_config_dirty(&mut self) {
        self.vard_ssh_config_dirty_calls += 1;
    }
}

impl HostExplorerHost for FakeHostExplorerHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

#[test]
fn merged_tree_displays_nested_groups_vault_precedence_and_routes_crud_strictly_through_vault_host()
{
    let mut host = FakeHostExplorerHost::new();
    let g_prod = GroupId(1);
    let g_eu = GroupId(2);
    host.groups.push(HostGroupSummary {
        id: g_prod,
        name: "Production".to_owned(),
        parent_id: None,
    });
    host.groups.push(HostGroupSummary {
        id: g_eu,
        name: "EU-West".to_owned(),
        parent_id: Some(g_prod),
    });

    // Vault host inside nested group EU-West overriding an ~/.ssh/config entry of the same alias.
    host.vault_hosts.push(HostSummary {
        host_id: HostId(1),
        alias: "api-eu".to_owned(),
        label: "API EU Primary".to_owned(),
        hostname: "10.20.0.10".to_owned(),
        port: 2222,
        user: Some("deploy".to_owned()),
        environment: Environment::Prod,
        group_id: Some(g_eu),
        jump_chain: vec!["bastion-eu".to_owned()],
        auth_mode: app_kernel::HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: vec!["api".to_owned()],
        source: HostSource::Vault,
    });

    // Read-only ~/.ssh/config entries: one conflicting alias (`api-eu`) and one unique (`legacy-box`).
    host.ssh_readonly_hosts.push(HostSummary {
        host_id: HostId(1u64 << 63 | 1),
        alias: "api-eu".to_owned(),
        label: "api-eu".to_owned(),
        hostname: "192.168.1.99".to_owned(),
        port: 22,
        user: Some("ubuntu".to_owned()),
        environment: Environment::Dev,
        group_id: None,
        jump_chain: Vec::new(),
        auth_mode: app_kernel::HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: Vec::new(),
        source: HostSource::SshConfigReadOnly,
    });
    host.ssh_readonly_hosts.push(HostSummary {
        host_id: HostId(1u64 << 63 | 2),
        alias: "legacy-box".to_owned(),
        label: "legacy-box".to_owned(),
        hostname: "10.0.0.42".to_owned(),
        port: 22,
        user: Some("ops".to_owned()),
        environment: Environment::Dev,
        group_id: None,
        jump_chain: Vec::new(),
        auth_mode: app_kernel::HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: Vec::new(),
        source: HostSource::SshConfigReadOnly,
    });

    let mut explorer = HostExplorerState::new();
    assert!(explorer.derive(&host));

    // Verify nested hierarchy and Vault override precedence (`api-eu` appears once with Vault values).
    let rows = explorer.tree_rows();
    assert!(matches!(
        &rows[0],
        ExplorerTreeRow::Group {
            group_id,
            depth: 0,
            collapsed: false,
            host_count: 1,
            ..
        } if *group_id == g_prod
    ));
    assert!(matches!(
        &rows[1],
        ExplorerTreeRow::Group {
            group_id,
            depth: 1,
            collapsed: false,
            host_count: 1,
            ..
        } if *group_id == g_eu
    ));
    match &rows[2] {
        ExplorerTreeRow::Host { host: h, depth, .. } => {
            assert_eq!(*depth, 2);
            assert_eq!(h.alias, "api-eu");
            assert_eq!(h.hostname, "10.20.0.10");
            assert_eq!(h.port, 2222);
            assert_eq!(h.environment, Environment::Prod);
            assert_eq!(h.source, HostSource::VaultOverridingSshConfig);
        }
        other => panic!("expected nested overridden Host row, got {other:?}"),
    }
    assert!(matches!(
        &rows[3],
        ExplorerTreeRow::Section {
            kind: TreeSectionKind::SshConfigReadOnly,
            host_count: 1,
            ..
        }
    ));
    match &rows[4] {
        ExplorerTreeRow::Host { host: h, .. } => {
            assert_eq!(h.alias, "legacy-box");
            assert_eq!(h.source, HostSource::SshConfigReadOnly);
        }
        other => panic!("expected read-only ssh config Host row, got {other:?}"),
    }

    // Collapsing root group hides child group and descendant Host rows.
    assert!(explorer.react_action(HostExplorerAction::ToggleGroup(g_prod), &mut host));
    explorer.derive(&host);
    assert!(
        !explorer
            .tree_rows()
            .iter()
            .any(|r| matches!(r, ExplorerTreeRow::Host { host: h, .. } if h.alias == "api-eu"))
    );

    // Creating a new Host routes through VaultHost and triggers vault_dirty + vard_ssh_config_dirty.
    let readonly_snapshot = host.ssh_readonly_hosts.clone();
    assert!(explorer.react_action(
        HostExplorerAction::SaveHostDraft(Box::new(HostDraft {
            host_id: None,
            alias: "staging-db".to_owned(),
            label: Some("Staging Postgres".to_owned()),
            hostname: "10.30.0.5".to_owned(),
            port: Some(5432),
            user: Some("postgres".to_owned()),
            environment: Environment::Staging,
            group_id: None,
            tags: vec!["db".to_owned()],
            jump_chain: None,
            auth_mode: app_kernel::HostAuthMode::Agent,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: None,
            clear_totp_secret: false,
            forward_agent: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })),
        &mut host,
    ));
    assert_eq!(host.vault_dirty_calls, 1);
    assert_eq!(host.vard_ssh_config_dirty_calls, 1);
    assert_eq!(
        host.ssh_readonly_hosts, readonly_snapshot,
        "read-only ~/.ssh/config entries must NEVER be mutated"
    );
    let created_id = match host.events.last() {
        Some(AppEvent::HostSaved { host_id }) => *host_id,
        other => panic!("expected HostSaved event, got {other:?}"),
    };

    // Overriding read-only `legacy-box` via VaultHost preserves `~/.ssh/config` and shows VaultOverridingSshConfig.
    assert!(explorer.react_action(
        HostExplorerAction::SaveHostDraft(Box::new(HostDraft {
            host_id: None,
            alias: "legacy-box".to_owned(),
            label: Some("Legacy Box (Prod Override)".to_owned()),
            hostname: String::new(),
            port: None,
            user: None,
            environment: Environment::Prod,
            group_id: None,
            tags: vec!["legacy".to_owned()],
            jump_chain: Some(vec!["bastion-1".to_owned()]),
            auth_mode: app_kernel::HostAuthMode::Agent,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: None,
            clear_totp_secret: false,
            forward_agent: None,
            export_to_ssh_config: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })),
        &mut host,
    ));
    assert_eq!(host.vault_dirty_calls, 2);
    // export_to_ssh_config = false should NOT trigger vard_ssh_config_dirty again.
    assert_eq!(host.vard_ssh_config_dirty_calls, 1);
    assert_eq!(host.ssh_readonly_hosts, readonly_snapshot);

    explorer.derive(&host);
    let legacy_override = host
        .host_summaries()
        .into_iter()
        .find(|h| h.alias == "legacy-box")
        .expect("legacy-box present");
    assert_eq!(legacy_override.source, HostSource::VaultOverridingSshConfig);
    assert_eq!(legacy_override.hostname, "10.0.0.42");
    assert_eq!(legacy_override.environment, Environment::Prod);

    // Deleting the newly created Vault host marks vault_dirty and emits HostDeleted.
    assert!(explorer.react_action(HostExplorerAction::DeleteHost(created_id), &mut host));
    assert_eq!(host.vault_dirty_calls, 3);
    assert!(host.events.contains(&AppEvent::HostDeleted {
        host_id: created_id
    }));
    assert!(
        !host
            .host_summaries()
            .iter()
            .any(|h| h.host_id == created_id)
    );
}

#[test]
fn quick_connect_fuzzy_matches_and_filters_by_prod_and_jump_pills_and_emits_open_host_pane() {
    let mut host = FakeHostExplorerHost::new();
    let g_core = GroupId(1);
    host.groups.push(HostGroupSummary {
        id: g_core,
        name: "Core".to_owned(),
        parent_id: None,
    });
    host.vault_hosts.extend([
        HostSummary {
            host_id: HostId(10),
            alias: "prod-api-01".to_owned(),
            label: "Prod API Gateway".to_owned(),
            hostname: "10.10.1.10".to_owned(),
            port: 22,
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: Some(g_core),
            jump_chain: vec!["bastion-us".to_owned()],
            auth_mode: app_kernel::HostAuthMode::Agent,
            has_saved_password: false,
            has_saved_totp: false,
            certificate: None,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            forward_agent: false,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: app_kernel::HostProxySummary::default(),
            tags: vec!["edge".to_owned()],
            source: HostSource::Vault,
        },
        HostSummary {
            host_id: HostId(11),
            alias: "prod-direct-02".to_owned(),
            label: "Prod Direct DB".to_owned(),
            hostname: "10.10.1.20".to_owned(),
            port: 22,
            user: Some("dba".to_owned()),
            environment: Environment::Prod,
            group_id: Some(g_core),
            jump_chain: Vec::new(),
            auth_mode: app_kernel::HostAuthMode::Agent,
            has_saved_password: false,
            has_saved_totp: false,
            certificate: None,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            forward_agent: false,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: app_kernel::HostProxySummary::default(),
            tags: vec!["db".to_owned()],
            source: HostSource::Vault,
        },
        HostSummary {
            host_id: HostId(12),
            alias: "dev-api-01".to_owned(),
            label: "Dev API Sandbox".to_owned(),
            hostname: "10.99.0.10".to_owned(),
            port: 2222,
            user: Some("dev".to_owned()),
            environment: Environment::Dev,
            group_id: None,
            jump_chain: vec!["bastion-dev".to_owned()],
            auth_mode: app_kernel::HostAuthMode::Agent,
            has_saved_password: false,
            has_saved_totp: false,
            certificate: None,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            forward_agent: false,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: app_kernel::HostProxySummary::default(),
            tags: vec!["sandbox".to_owned()],
            source: HostSource::Vault,
        },
    ]);

    let mut explorer = HostExplorerState::new();
    explorer.open_quick_connect();
    explorer.derive(&host);
    assert!(explorer.is_quick_connect_open());
    assert_eq!(explorer.quick_connect_matches().len(), 3);

    // 1. Typing `#prod` filters strictly to Environment::Prod hosts (2 hosts).
    assert!(explorer.react_action(
        HostExplorerAction::SetQuickConnectQuery("#prod".to_owned()),
        &mut host,
    ));
    explorer.derive(&host);
    let prod_ids: Vec<HostId> = explorer
        .quick_connect_matches()
        .iter()
        .map(|m| m.host.host_id)
        .collect();
    assert_eq!(prod_ids.len(), 2);
    assert!(prod_ids.contains(&HostId(10)));
    assert!(prod_ids.contains(&HostId(11)));

    // 2. Adding `@jump` narrows to Prod hosts WITH a Jump Chain (`prod-api-01` only).
    assert!(explorer.react_action(
        HostExplorerAction::SetQuickConnectQuery("#prod @jump".to_owned()),
        &mut host,
    ));
    explorer.derive(&host);
    let prod_jump_ids: Vec<HostId> = explorer
        .quick_connect_matches()
        .iter()
        .map(|m| m.host.host_id)
        .collect();
    assert_eq!(prod_jump_ids, vec![HostId(10)]);

    // 3. Clearing query and toggling clickable pills `#prod` + `@jump` achieves the same filter,
    //    and fuzzy query `pag` matches "Prod API Gateway".
    assert!(explorer.react_action(
        HostExplorerAction::SetQuickConnectQuery("pag".to_owned()),
        &mut host,
    ));
    assert!(explorer.react_action(
        HostExplorerAction::ToggleFilterPill(FilterPill::Prod),
        &mut host,
    ));
    assert!(explorer.react_action(
        HostExplorerAction::ToggleFilterPill(FilterPill::JumpChain),
        &mut host,
    ));
    explorer.derive(&host);
    assert_eq!(explorer.quick_connect_matches().len(), 1);
    assert_eq!(explorer.quick_connect_matches()[0].host.host_id, HostId(10));

    // 4. Pressing Enter emits `AppCommand::OpenHostPane` (NewTab) and closes Quick Connect.
    assert!(explorer.react_key(&TerminalKey::Enter, TerminalModifiers::NONE, &mut host));
    assert!(!explorer.is_quick_connect_open());
    assert_eq!(
        host.commands,
        vec![AppCommand::OpenHostPane {
            host_id: HostId(10),
            target: OpenHostTarget::NewTab,
        }]
    );
    host.commands.clear();

    // 5. Re-open, navigate down with ArrowDown, press Shift+Enter -> OpenHostTarget::CurrentTabSplit.
    explorer.open_quick_connect();
    explorer.derive(&host);
    assert!(explorer.react_key(&TerminalKey::Down, TerminalModifiers::NONE, &mut host));
    assert_eq!(explorer.quick_connect_active_index(), 1);
    let second_host_id = explorer.quick_connect_matches()[1].host.host_id;
    assert!(explorer.react_key(&TerminalKey::Enter, TerminalModifiers::SHIFT, &mut host));
    assert!(!explorer.is_quick_connect_open());
    assert_eq!(
        host.commands,
        vec![AppCommand::OpenHostPane {
            host_id: second_host_id,
            target: OpenHostTarget::CurrentTabSplit,
        }]
    );
}

#[test]
fn host_editor_keyboard_flow_creates_vault_override_for_readonly_ssh_host_without_mutating_ssh_config()
 {
    let mut host = FakeHostExplorerHost::new();
    let ro_id = HostId(1u64 << 63 | 99);
    host.ssh_readonly_hosts.push(HostSummary {
        host_id: ro_id,
        alias: "jump-app".to_owned(),
        label: "jump-app".to_owned(),
        hostname: "10.50.0.8".to_owned(),
        port: 22,
        user: Some("ec2-user".to_owned()),
        environment: Environment::Dev,
        group_id: None,
        jump_chain: vec!["bastion-eu".to_owned()],
        auth_mode: app_kernel::HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: Vec::new(),
        source: HostSource::SshConfigReadOnly,
    });
    let original_ro = host.ssh_readonly_hosts.clone();

    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);

    // Open editor on the read-only ~/.ssh/config entry -> editing_host_id is None (override mode).
    assert!(explorer.react_action(HostExplorerAction::OpenEditHostEditor(ro_id), &mut host));
    assert!(explorer.is_editor_open());
    assert!(explorer.is_modal_open());
    assert_eq!(explorer.editor().editing_host_id, None);
    assert_eq!(
        explorer.editor().editing_source,
        Some(HostSource::SshConfigReadOnly)
    );

    // Change environment to Prod and save via Enter key.
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorEnvironment(Environment::Prod),
        &mut host,
    ));
    assert!(explorer.react_key(&TerminalKey::Enter, TerminalModifiers::NONE, &mut host));
    assert!(!explorer.is_editor_open());
    assert_eq!(host.vault_dirty_calls, 1);
    assert_eq!(host.ssh_readonly_hosts, original_ro);

    explorer.derive(&host);
    // Filter specifically by `@jump:bastion-eu` and `#prod`.
    explorer.open_quick_connect();
    explorer.react_action(
        HostExplorerAction::SetQuickConnectQuery("#prod @jump:bastion-eu".to_owned()),
        &mut host,
    );
    explorer.derive(&host);
    assert_eq!(explorer.quick_connect_matches().len(), 1);
    assert_eq!(explorer.quick_connect_matches()[0].host.alias, "jump-app");
    assert_eq!(
        explorer.quick_connect_matches()[0].host.source,
        HostSource::VaultOverridingSshConfig
    );
}

#[test]
fn group_management_creates_nested_groups_updates_quick_connect_paths_and_ungroups_on_delete() {
    let mut host = FakeHostExplorerHost::new();
    let mut explorer = HostExplorerState::new();

    // Create root group "Cloud" and nested child group "AP-East" via VaultHost.
    assert!(explorer.react_action(
        HostExplorerAction::CreateGroup {
            name: "Cloud".to_owned(),
            parent_id: None,
        },
        &mut host,
    ));
    let root_id = host.groups[0].id;
    assert!(explorer.react_action(
        HostExplorerAction::CreateGroup {
            name: "AP-East".to_owned(),
            parent_id: Some(root_id),
        },
        &mut host,
    ));
    let child_id = host.groups[1].id;
    assert_eq!(host.vault_dirty_calls, 2);

    // Save a Host inside the nested child group.
    assert!(explorer.react_action(
        HostExplorerAction::SaveHostDraft(Box::new(HostDraft {
            host_id: None,
            alias: "ap-worker-1".to_owned(),
            label: Some("AP Worker 1".to_owned()),
            hostname: "10.80.0.1".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: Some(child_id),
            tags: vec!["worker".to_owned()],
            jump_chain: None,
            auth_mode: app_kernel::HostAuthMode::Agent,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: None,
            clear_totp_secret: false,
            forward_agent: None,
            export_to_ssh_config: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        })),
        &mut host,
    ));

    explorer.derive(&host);
    // Quick Connect matches include the full `"Cloud / AP-East"` group path and allow fuzzy matching on it.
    explorer.open_quick_connect();
    explorer.react_action(
        HostExplorerAction::SetQuickConnectQuery("ap-east".to_owned()),
        &mut host,
    );
    explorer.derive(&host);
    assert_eq!(explorer.quick_connect_matches().len(), 1);
    assert_eq!(
        explorer.quick_connect_matches()[0].group_path.as_deref(),
        Some("Cloud / AP-East")
    );

    // Deleting the child group marks vault_dirty and ungroups the host directly above remaining
    // groups (NO synthetic "Vault 主机" section header) without deleting it.
    assert!(explorer.react_action(HostExplorerAction::DeleteGroup(child_id), &mut host));
    assert_eq!(host.vault_dirty_calls, 4);
    explorer.derive(&host);
    assert!(
        !explorer
            .tree_rows()
            .iter()
            .any(|row| matches!(row, ExplorerTreeRow::Section { .. })),
        "ungrouped Vault Hosts must NOT render a synthetic section header"
    );
    let host_idx = explorer
        .tree_rows()
        .iter()
        .position(|row| {
            matches!(
                row,
                ExplorerTreeRow::Host { host: h, depth: 0, .. } if h.alias == "ap-worker-1"
            )
        })
        .expect("ungrouped Vault Host must appear at depth 0");
    let group_idx = explorer
        .tree_rows()
        .iter()
        .position(|row| matches!(row, ExplorerTreeRow::Group { .. }))
        .expect("remaining parent group must still render");
    assert!(
        host_idx < group_idx,
        "ungrouped Vault Hosts must render flat above user groups"
    );
}

#[test]
fn ungrouped_vault_hosts_render_above_groups_while_ssh_readonly_keeps_section() {
    let mut host = FakeHostExplorerHost::new();
    host.groups.push(HostGroupSummary {
        id: GroupId(1),
        name: "Production".to_owned(),
        parent_id: None,
    });
    host.vault_hosts.push(HostSummary {
        host_id: HostId(1),
        alias: "grouped-prod".to_owned(),
        label: "Grouped Prod".to_owned(),
        hostname: "10.0.1.1".to_owned(),
        port: 22,
        user: Some("ops".to_owned()),
        environment: Environment::Prod,
        group_id: Some(GroupId(1)),
        jump_chain: Vec::new(),
        auth_mode: app_kernel::HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: Vec::new(),
        source: HostSource::Vault,
    });
    host.vault_hosts.push(HostSummary {
        host_id: HostId(2),
        alias: "solo-dev".to_owned(),
        label: "Solo Dev".to_owned(),
        hostname: "10.0.2.2".to_owned(),
        port: 22,
        user: Some("ops".to_owned()),
        environment: Environment::Dev,
        group_id: None,
        jump_chain: Vec::new(),
        auth_mode: app_kernel::HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: Vec::new(),
        source: HostSource::Vault,
    });
    host.ssh_readonly_hosts.push(HostSummary {
        host_id: HostId(3),
        alias: "legacy-ro".to_owned(),
        label: "Legacy RO".to_owned(),
        hostname: "10.0.3.3".to_owned(),
        port: 22,
        user: Some("ubuntu".to_owned()),
        environment: Environment::Dev,
        group_id: None,
        jump_chain: Vec::new(),
        auth_mode: app_kernel::HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: false,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: Vec::new(),
        source: HostSource::SshConfigReadOnly,
    });

    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);

    let rows = explorer.tree_rows();
    assert!(matches!(
        &rows[0],
        ExplorerTreeRow::Host { host: h, depth: 0, .. } if h.alias == "solo-dev"
    ));
    assert!(matches!(
        &rows[1],
        ExplorerTreeRow::Group {
            group_id: GroupId(1),
            ..
        }
    ));
    assert!(matches!(
        &rows[2],
        ExplorerTreeRow::Host { host: h, depth: 1, .. } if h.alias == "grouped-prod"
    ));
    assert!(matches!(
        &rows[3],
        ExplorerTreeRow::Section {
            kind: TreeSectionKind::SshConfigReadOnly,
            host_count: 1,
            ..
        }
    ));
    assert!(matches!(
        &rows[4],
        ExplorerTreeRow::Host { host: h, depth: 0, .. } if h.alias == "legacy-ro"
    ));
}

#[test]
fn host_editor_open_existing_preserves_identity_file_and_export_to_ssh_config() {
    let mut host = FakeHostExplorerHost::new();
    host.vault_hosts.push(HostSummary {
        host_id: HostId(77),
        alias: "priv-db".to_owned(),
        label: "Private DB".to_owned(),
        hostname: "10.77.0.1".to_owned(),
        port: 2222,
        user: Some("dba".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        jump_chain: Vec::new(),
        auth_mode: app_kernel::HostAuthMode::PrivateKey,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: Some("~/.ssh/id_priv_db".to_owned()),
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: false,
        strict_danger_guard: true,
        auto_expect: true,
        auto_tmux_session: Some("db-ops".to_owned()),
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: vec!["db".to_owned()],
        source: HostSource::Vault,
    });

    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);

    assert!(explorer.react_action(
        HostExplorerAction::OpenEditHostEditor(HostId(77)),
        &mut host
    ));
    assert_eq!(explorer.editor().identity_file, "~/.ssh/id_priv_db");
    assert!(
        !explorer.editor().export_to_ssh_config,
        "open_existing must preserve export_to_ssh_config = false instead of resetting to true"
    );
    assert!(explorer.editor().strict_danger_guard);
    assert!(explorer.editor().auto_expect);
    assert_eq!(
        explorer.editor().auto_tmux_session.as_deref(),
        Some("db-ops")
    );
}

#[test]
fn react_quick_connect_never_calls_derive_inside_react_phase() {
    let mut host = FakeHostExplorerHost::new();
    host.vault_hosts.push(HostSummary {
        host_id: HostId(1),
        alias: "alpha".to_owned(),
        label: "Alpha".to_owned(),
        hostname: "10.0.0.1".to_owned(),
        port: 22,
        user: Some("ops".to_owned()),
        environment: Environment::Dev,
        group_id: None,
        jump_chain: Vec::new(),
        auth_mode: app_kernel::HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: Vec::new(),
        source: HostSource::Vault,
    });

    let mut explorer = HostExplorerState::new();
    explorer.open_quick_connect();
    explorer.derive(&host);
    let calls_after_derive = host.host_summaries_calls.get();

    // Mutate query in React (sets derive_dirty = true), then press Enter in React without calling derive().
    // Strict 4-phase tick contract: React MUST NOT invoke derive(host) / host.host_summaries().
    explorer.react_key(
        &TerminalKey::Text("a".into()),
        TerminalModifiers::NONE,
        &mut host,
    );
    explorer.react_key(&TerminalKey::Enter, TerminalModifiers::NONE, &mut host);
    assert_eq!(
        host.host_summaries_calls.get(),
        calls_after_derive,
        "React phase must NEVER call derive(host) or query host.host_summaries()"
    );
}

#[test]
fn host_editor_group_selection_defaults_to_none_and_supports_clearing() {
    let mut host = FakeHostExplorerHost::new();
    host.groups.push(HostGroupSummary {
        id: GroupId(10),
        name: "Prod".to_owned(),
        parent_id: None,
    });
    host.groups.push(HostGroupSummary {
        id: GroupId(11),
        name: "HK".to_owned(),
        parent_id: Some(GroupId(10)),
    });

    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);

    assert!(explorer.react_action(
        HostExplorerAction::OpenNewHostEditor { group_id: None },
        &mut host,
    ));
    assert_eq!(explorer.editor().group_id, None);
    assert!(!explorer.editor().group_combobox.is_open());

    assert!(explorer.react_action(
        HostExplorerAction::SetEditorGroup(Some(GroupId(11))),
        &mut host,
    ));
    assert_eq!(explorer.editor().group_id, Some(GroupId(11)));

    assert!(explorer.react_action(HostExplorerAction::SetEditorGroup(None), &mut host));
    assert_eq!(explorer.editor().group_id, None);
}

#[test]
fn sidebar_select_host_highlights_and_emits_focus_command_without_opening_connection() {
    let mut host = FakeHostExplorerHost::new();
    host.vault_hosts.push(HostSummary {
        host_id: HostId(42),
        alias: "prod-db-01".to_owned(),
        label: "Prod DB 01".to_owned(),
        hostname: "10.0.1.42".to_owned(),
        port: 22,
        user: Some("ops".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        jump_chain: Vec::new(),
        auth_mode: app_kernel::HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: Vec::new(),
        source: HostSource::Vault,
    });

    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);
    assert_eq!(explorer.selected_host_id(), None);

    // First single-click selects the Host and requests focusing any already-open Pane/Tab
    // without dialing a new connection (`OpenHostPane`).
    assert!(explorer.react_action(HostExplorerAction::SelectHost(HostId(42)), &mut host));
    assert_eq!(explorer.selected_host_id(), Some(HostId(42)));
    assert_eq!(
        host.commands,
        vec![AppCommand::FocusHostPane {
            host_id: HostId(42),
        }]
    );
    host.commands.clear();

    // Repeated single-click on the already-selected Host MUST still emit `FocusHostPane`
    // so the workspace cycles across multiple open Tabs/Panes for that Host.
    assert!(explorer.react_action(HostExplorerAction::SelectHost(HostId(42)), &mut host));
    assert_eq!(explorer.selected_host_id(), Some(HostId(42)));
    assert_eq!(
        host.commands,
        vec![AppCommand::FocusHostPane {
            host_id: HostId(42),
        }]
    );
    host.commands.clear();

    // Double-click activation emits `OpenHostPane` targeting a brand-new Tab.
    assert!(explorer.react_action(
        HostExplorerAction::ActivateHost {
            host_id: HostId(42),
            target: OpenHostTarget::NewTab,
        },
        &mut host,
    ));
    assert_eq!(
        host.commands,
        vec![AppCommand::OpenHostPane {
            host_id: HostId(42),
            target: OpenHostTarget::NewTab,
        }]
    );
    assert_eq!(OpenHostTarget::default(), OpenHostTarget::NewTab);
}

#[test]
fn host_editor_identity_file_action_sets_clears_and_persists_without_clobbering_on_edit_sync() {
    let mut host = FakeHostExplorerHost::new();
    host.default_ssh_key_dir = Some(PathBuf::from("/tmp/vard-home/.ssh"));

    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);
    assert_eq!(
        explorer.default_ssh_key_dir(),
        Some(Path::new("/tmp/vard-home/.ssh"))
    );

    // Create mode: pick private-key auth, pick a key file, edit another text field, then save.
    assert!(explorer.react_action(
        HostExplorerAction::OpenNewHostEditor { group_id: None },
        &mut host,
    ));
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorAuthMode(HostAuthMode::PrivateKey),
        &mut host,
    ));
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorIdentityFile(Some(
            "/tmp/vard-home/.ssh/id_ed25519".to_owned()
        )),
        &mut host,
    ));
    assert_eq!(
        explorer.editor().identity_file,
        "/tmp/vard-home/.ssh/id_ed25519"
    );

    // Syncing text edits for other fields must never overwrite the picked identity_file path.
    explorer.editor_mut().alias_edit.replace_text("key-box");
    explorer.editor_mut().hostname_edit.replace_text("10.0.8.8");
    assert!(explorer.react_action(HostExplorerAction::SyncEditorFromEdits, &mut host));
    assert_eq!(
        explorer.editor().identity_file,
        "/tmp/vard-home/.ssh/id_ed25519"
    );

    // Clear in create mode, then re-select and save.
    assert!(explorer.react_action(HostExplorerAction::SetEditorIdentityFile(None), &mut host));
    assert_eq!(explorer.editor().identity_file, "");
    assert!(!explorer.react_action(HostExplorerAction::SetEditorIdentityFile(None), &mut host));
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorIdentityFile(Some(
            "/tmp/vard-home/.ssh/id_ed25519".to_owned()
        )),
        &mut host,
    ));
    assert!(explorer.react_action(HostExplorerAction::SaveHostEditor, &mut host));
    assert_eq!(host.vault_hosts.len(), 1);
    let saved_id = host.vault_hosts[0].host_id;
    assert_eq!(
        host.vault_hosts[0].identity_file.as_deref(),
        Some("/tmp/vard-home/.ssh/id_ed25519")
    );

    // Edit mode: open saved host, clear identity_file, save -> persists None.
    explorer.derive(&host);
    assert!(explorer.react_action(HostExplorerAction::OpenEditHostEditor(saved_id), &mut host));
    assert_eq!(
        explorer.editor().identity_file,
        "/tmp/vard-home/.ssh/id_ed25519"
    );
    assert!(explorer.react_action(HostExplorerAction::SetEditorIdentityFile(None), &mut host));
    assert_eq!(explorer.editor().identity_file, "");
    assert!(explorer.react_action(HostExplorerAction::SaveHostEditor, &mut host));
    assert_eq!(host.vault_hosts[0].identity_file, None);
}

#[test]
fn host_editor_advanced_options_totp_validation_preview_preserve_clear_and_toggles() {
    use feature_host_explorer::TotpPreviewState;

    let mut host = FakeHostExplorerHost::new();
    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);

    // 1. Open new Host Editor: advanced section starts collapsed, all advanced toggles default off.
    assert!(explorer.react_action(
        HostExplorerAction::OpenNewHostEditor { group_id: None },
        &mut host,
    ));
    assert!(!explorer.editor().advanced_expanded);
    assert!(!explorer.editor().forward_agent);
    assert!(!explorer.editor().strict_danger_guard);
    assert!(!explorer.editor().auto_expect);
    assert_eq!(explorer.editor().auto_tmux_session, None);

    // Fill basic required fields (Agent auth so password is not required).
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorAuthMode(HostAuthMode::Agent),
        &mut host,
    ));
    explorer.editor_mut().alias_edit.replace_text("prod-adv");
    explorer
        .editor_mut()
        .hostname_edit
        .replace_text("10.88.0.1");
    assert!(explorer.react_action(HostExplorerAction::SyncEditorFromEdits, &mut host));

    // Expand "高级选项"
    assert!(explorer.react_action(HostExplorerAction::ToggleEditorAdvanced, &mut host));
    assert!(explorer.editor().advanced_expanded);

    // 2. Invalid Base32 TOTP secret surfaces Invalid preview and blocks saving with Chinese error.
    explorer
        .editor_mut()
        .totp_secret_edit
        .replace_text("!!!not-valid-base32!!!");
    assert!(explorer.react_action(HostExplorerAction::SyncEditorFromEdits, &mut host));
    assert!(matches!(
        explorer.editor().totp_preview_state(59),
        TotpPreviewState::Invalid(_)
    ));
    assert!(explorer.react_action(HostExplorerAction::SaveHostEditor, &mut host));
    assert!(
        explorer.is_editor_open(),
        "invalid Base32 TOTP secret must keep editor open"
    );
    assert!(explorer.editor().validation_error.is_some());
    assert!(host.vault_hosts.is_empty());

    // 3. Valid RFC 6238 Base32 secret shows live 6-digit code + countdown and persists with all advanced toggles.
    explorer
        .editor_mut()
        .totp_secret_edit
        .replace_text("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    explorer
        .editor_mut()
        .auto_tmux_session_edit
        .replace_text("ops-main");
    assert!(explorer.react_action(HostExplorerAction::SyncEditorFromEdits, &mut host));
    assert_eq!(
        explorer.editor().totp_preview_state(59),
        TotpPreviewState::Ready {
            code: "287082".to_owned(),
            remaining_secs: 1,
            from_saved: false,
        }
    );
    assert!(explorer.react_action(HostExplorerAction::ToggleEditorForwardAgent, &mut host));
    assert!(explorer.react_action(HostExplorerAction::ToggleEditorStrictDangerGuard, &mut host));
    assert!(explorer.react_action(HostExplorerAction::ToggleEditorAutoExpect, &mut host));

    assert!(explorer.react_action(HostExplorerAction::SaveHostEditor, &mut host));
    assert!(!explorer.is_editor_open());
    // Closing after save must wipe plaintext TOTP secret from editor state.
    assert!(explorer.editor().totp_secret.is_empty());
    assert!(explorer.editor().totp_secret_edit.text.is_empty());

    assert_eq!(host.vault_hosts.len(), 1);
    let saved = &host.vault_hosts[0];
    let saved_id = saved.host_id;
    assert!(saved.has_saved_totp);
    assert!(saved.forward_agent);
    assert!(saved.strict_danger_guard);
    assert!(saved.auto_expect);
    assert_eq!(saved.auto_tmux_session.as_deref(), Some("ops-main"));
    assert_eq!(
        host.saved_totp_secrets.get(&saved_id).map(String::as_str),
        Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    );

    // 4. Reopen saved host: plaintext secret is NOT loaded into the input, but live preview works via VaultHost.
    explorer.derive(&host);
    assert!(explorer.react_action(HostExplorerAction::OpenEditHostEditor(saved_id), &mut host));
    assert!(explorer.editor().has_saved_totp);
    assert!(explorer.editor().totp_secret.is_empty());
    assert!(explorer.editor().forward_agent);
    assert!(explorer.editor().strict_danger_guard);
    assert!(explorer.editor().auto_expect);
    assert_eq!(
        explorer.editor().auto_tmux_session.as_deref(),
        Some("ops-main")
    );
    assert!(matches!(
        explorer.editor().totp_preview_state(59),
        TotpPreviewState::Ready {
            from_saved: true,
            ..
        }
    ));

    // Saving with blank TOTP input preserves the saved secret.
    assert!(explorer.react_action(HostExplorerAction::SaveHostEditor, &mut host));
    assert!(host.vault_hosts[0].has_saved_totp);
    assert_eq!(
        host.saved_totp_secrets.get(&saved_id).map(String::as_str),
        Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    );

    // 5. Reopen and explicitly clear TOTP secret -> removes saved secret on save.
    explorer.derive(&host);
    assert!(explorer.react_action(HostExplorerAction::OpenEditHostEditor(saved_id), &mut host));
    assert!(explorer.react_action(HostExplorerAction::ClearEditorTotpSecret, &mut host));
    assert_eq!(
        explorer.editor().totp_preview_state(59),
        TotpPreviewState::NotConfigured {
            pending_clear: true
        }
    );
    assert!(explorer.react_action(HostExplorerAction::SaveHostEditor, &mut host));
    assert!(!host.vault_hosts[0].has_saved_totp);
    assert!(!host.saved_totp_secrets.contains_key(&saved_id));
}

#[test]
fn host_editor_proxy_mode_validation_save_and_clear_roundtrip() {
    use app_kernel::HostProxyMode;

    let mut host = FakeHostExplorerHost::new();
    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);

    assert!(explorer.react_action(
        HostExplorerAction::OpenNewHostEditor { group_id: None },
        &mut host,
    ));
    explorer.editor_mut().alias_edit.replace_text("corp-db");
    explorer
        .editor_mut()
        .hostname_edit
        .replace_text("10.88.0.5");
    assert!(explorer.react_action(HostExplorerAction::SyncEditorFromEdits, &mut host));
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorAuthMode(HostAuthMode::Agent),
        &mut host,
    ));
    assert!(explorer.react_action(HostExplorerAction::ToggleEditorAdvanced, &mut host));

    // 1. Switching to HTTP proxy defaults port to 8080 and rejects empty host.
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorProxyMode(HostProxyMode::HttpConnect),
        &mut host,
    ));
    assert_eq!(explorer.editor().proxy_port, "8080");
    assert!(explorer.react_action(HostExplorerAction::SaveHostEditor, &mut host));
    assert!(explorer.editor().open);
    assert!(
        explorer
            .editor()
            .validation_error
            .as_deref()
            .is_some_and(|e| e.contains("代理服务器地址"))
    );

    // 2. Switching to ProxyCommand rejects empty command, accepts valid `%h` template.
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorProxyMode(HostProxyMode::ProxyCommand),
        &mut host,
    ));
    assert!(explorer.react_action(HostExplorerAction::SaveHostEditor, &mut host));
    assert!(explorer.editor().open);
    assert!(
        explorer
            .editor()
            .validation_error
            .as_deref()
            .is_some_and(|e| e.contains("ProxyCommand"))
    );

    // 3. Valid SOCKS5 config with credentials produces exact HostDraft.
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorProxyMode(HostProxyMode::Socks5),
        &mut host,
    ));
    explorer
        .editor_mut()
        .proxy_host_edit
        .replace_text("127.0.0.1");
    explorer.editor_mut().proxy_port_edit.replace_text("1080");
    explorer
        .editor_mut()
        .proxy_username_edit
        .replace_text("proxy-ops");
    explorer
        .editor_mut()
        .proxy_password_edit
        .replace_text("proxy-secret");
    assert!(explorer.react_action(HostExplorerAction::SyncEditorFromEdits, &mut host));

    let draft = explorer.editor().to_draft().expect("valid SOCKS5 draft");
    assert_eq!(draft.proxy_mode, HostProxyMode::Socks5);
    assert_eq!(draft.proxy_host.as_deref(), Some("127.0.0.1"));
    assert_eq!(draft.proxy_port, Some(1080));
    assert_eq!(draft.proxy_username.as_deref(), Some("proxy-ops"));
    assert_eq!(
        draft.proxy_password.as_ref().map(|p| p.expose()),
        Some("proxy-secret")
    );
    assert!(!draft.clear_proxy_password);

    // 4. Switching back to Direct clears all proxy fields cleanly.
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorProxyMode(HostProxyMode::Direct),
        &mut host,
    ));
    let direct_draft = explorer.editor().to_draft().expect("valid Direct draft");
    assert_eq!(direct_draft.proxy_mode, HostProxyMode::Direct);
    assert!(direct_draft.proxy_host.is_none());
    assert!(direct_draft.proxy_port.is_none());
    assert!(direct_draft.proxy_command.is_none());
    assert!(direct_draft.clear_proxy_password);
}

#[test]
fn host_editor_fido2_mode_validates_and_saves_sk_handle_application_and_pin_flag() {
    let mut host = FakeHostExplorerHost::new();
    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);

    assert!(explorer.react_action(
        HostExplorerAction::OpenNewHostEditor { group_id: None },
        &mut host,
    ));
    explorer.editor_mut().alias_edit.replace_text("prod-sk");
    explorer
        .editor_mut()
        .hostname_edit
        .replace_text("10.90.0.1");
    assert!(explorer.react_action(HostExplorerAction::SyncEditorFromEdits, &mut host));
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorAuthMode(HostAuthMode::Fido2),
        &mut host,
    ));

    // Missing sk-* key handle path must fail validation with localized Simplified Chinese error.
    assert!(explorer.react_action(HostExplorerAction::SaveHostEditor, &mut host));
    assert!(explorer.editor().open);
    assert!(
        explorer
            .editor()
            .validation_error
            .as_deref()
            .is_some_and(|e| e.contains("硬件安全密钥"))
    );

    // Providing sk-* path, application override, and PIN flag produces exact HostDraft.
    assert!(explorer.react_action(
        HostExplorerAction::SetEditorIdentityFile(Some("~/.ssh/id_ed25519_sk".to_owned())),
        &mut host,
    ));
    explorer
        .editor_mut()
        .fido2_application_edit
        .replace_text("ssh:prod");
    assert!(explorer.react_action(HostExplorerAction::SyncEditorFromEdits, &mut host));
    assert!(explorer.react_action(HostExplorerAction::ToggleEditorFido2RequirePin, &mut host));

    let draft = explorer.editor().to_draft().expect("valid FIDO2 draft");
    assert_eq!(draft.auth_mode, HostAuthMode::Fido2);
    assert_eq!(draft.identity_file.as_deref(), Some("~/.ssh/id_ed25519_sk"));
    assert_eq!(draft.fido2_application.as_deref(), Some("ssh:prod"));
    assert!(draft.fido2_require_pin);
}

#[test]
fn plugin_provider_hosts_render_in_collapsible_readonly_section_and_route_refresh_and_promote() {
    let mut host = FakeHostExplorerHost::new();
    let provider_host_id = app_kernel::synthetic_plugin_provider_host_id("tailscale", "ts-prod-1");
    host.ssh_readonly_hosts.push(HostSummary {
        host_id: provider_host_id,
        alias: "ts-prod-1".to_owned(),
        label: "Tailscale Prod 1".to_owned(),
        hostname: "100.64.0.10".to_owned(),
        port: 22,
        user: Some("ops".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        jump_chain: Vec::new(),
        auth_mode: HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: false,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: app_kernel::HostProxySummary::default(),
        tags: vec!["tailscale".to_owned()],
        source: HostSource::PluginProvider {
            provider_id: "tailscale".to_owned(),
            provider_name: "Tailscale".to_owned(),
            group_name: Some("Edge".to_owned()),
        },
    });

    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);

    let rows = explorer.tree_rows();
    assert_eq!(rows.len(), 2);
    let expected_section = TreeSectionKind::PluginProvider {
        provider_id: "tailscale".to_owned(),
        provider_name: "Tailscale".to_owned(),
    };
    assert!(matches!(
        &rows[0],
        ExplorerTreeRow::Section {
            kind,
            title,
            collapsed: false,
            host_count: 1,
        } if *kind == expected_section && title == "Tailscale (只读)"
    ));
    assert!(matches!(
        &rows[1],
        ExplorerTreeRow::Host { host: h, .. } if h.host_id == provider_host_id
    ));

    // Collapsing the provider section hides its read-only hosts cleanly.
    assert!(explorer.react_action(
        HostExplorerAction::ToggleSection(expected_section.clone()),
        &mut host,
    ));
    explorer.derive(&host);
    assert_eq!(explorer.tree_rows().len(), 1);

    // Quick Connect finds provider hosts by provider name as well as alias.
    assert!(explorer.react_action(HostExplorerAction::OpenQuickConnect, &mut host));
    assert!(explorer.react_action(
        HostExplorerAction::SetQuickConnectQuery("Tailscale".to_owned()),
        &mut host,
    ));
    explorer.derive(&host);
    assert_eq!(explorer.quick_connect_matches().len(), 1);
    assert_eq!(
        explorer.quick_connect_matches()[0].host.host_id,
        provider_host_id
    );

    // Direct deletion of a read-only plugin provider host is blocked.
    assert!(explorer.react_action(HostExplorerAction::DeleteHost(provider_host_id), &mut host));
    assert!(
        explorer
            .last_feedback()
            .is_some_and(|msg| msg.contains("只读主机清单")),
        "expected read-only protection feedback, got {:?}",
        explorer.last_feedback()
    );

    // Refresh & Promote route clean AppCommands across the narrow HostExplorerHost seam.
    assert!(explorer.react_action(HostExplorerAction::RefreshHostProviders, &mut host));
    assert!(explorer.react_action(
        HostExplorerAction::PromoteProviderHostToVault(provider_host_id),
        &mut host,
    ));
    assert!(host.commands.contains(&AppCommand::RefreshHostProviders));
    assert!(
        host.commands
            .contains(&AppCommand::PromoteProviderHostToVault {
                host_id: provider_host_id,
            })
    );
}

#[test]
fn host_editor_new_host_defaults_user_to_root_and_requires_port_and_user() {
    let mut host = FakeHostExplorerHost::new();
    let mut explorer = HostExplorerState::new();
    explorer.derive(&host);

    assert!(explorer.react_action(
        HostExplorerAction::OpenNewHostEditor { group_id: None },
        &mut host,
    ));
    assert_eq!(explorer.editor().port, "22");
    assert_eq!(explorer.editor().user, "root");
    assert_eq!(explorer.editor().user_edit.text, "root");

    // Fill required alias, hostname, and switch to Agent auth so only port/user validation is tested.
    explorer.editor_mut().alias = "prod-web-new".to_owned();
    explorer.editor_mut().hostname = "10.20.30.40".to_owned();
    explorer.editor_mut().auth_mode = app_kernel::HostAuthMode::Agent;
    explorer.editor_mut().sync_edits_from_strings();

    // Empty port must be rejected.
    explorer.editor_mut().port.clear();
    explorer.editor_mut().sync_edits_from_strings();
    let port_err = explorer
        .editor()
        .to_draft()
        .expect_err("empty port must be rejected on new host");
    assert!(
        port_err.contains("端口"),
        "expected port validation error, got: {port_err}"
    );

    // Restore port, clear username -> must be rejected.
    explorer.editor_mut().port = "22".to_owned();
    explorer.editor_mut().user.clear();
    explorer.editor_mut().sync_edits_from_strings();
    let user_err = explorer
        .editor()
        .to_draft()
        .expect_err("empty username must be rejected on new host");
    assert!(
        user_err.contains("用户名"),
        "expected username validation error, got: {user_err}"
    );

    // Restore root username -> valid draft with port = Some(22), user = Some("root").
    explorer.editor_mut().user = "root".to_owned();
    explorer.editor_mut().sync_edits_from_strings();
    let draft = explorer
        .editor()
        .to_draft()
        .expect("complete new host draft must succeed");
    assert_eq!(draft.port, Some(22));
    assert_eq!(draft.user.as_deref(), Some("root"));
}
