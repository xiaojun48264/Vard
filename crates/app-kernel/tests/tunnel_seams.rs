use app_kernel::{
    AppCommand, AppEvent, HostId, HostSummary, TunnelCardProjection, TunnelDraft, TunnelEvent,
    TunnelHost, TunnelId, TunnelKind, TunnelSpec, TunnelStatus, TunnelTrafficSnapshot, VaultHost,
    VaultLockState, VaultStatusProjection, VaultUnlockMode,
};

struct MinimalTunnelHost {
    tunnels: Vec<TunnelSpec>,
    events_in: Vec<TunnelEvent>,
    commands: Vec<AppCommand>,
    events_out: Vec<AppEvent>,
    dirty: bool,
}

impl VaultHost for MinimalTunnelHost {
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: 1,
            snippet_count: 0,
            tunnel_count: self.tunnels.len(),
            ssh_config_diagnostics: Vec::new(),
            managed_export_enabled: false,
            managed_include_configured: false,
            auto_lock_timeout_secs: None,
            sync_right_drawer_across_tabs: false,
            last_error: None,
        }
    }

    fn host_summaries(&self) -> Vec<HostSummary> {
        Vec::new()
    }

    fn tunnel_specs(&self) -> Vec<TunnelSpec> {
        self.tunnels.clone()
    }

    fn upsert_tunnel(&mut self, draft: TunnelDraft) -> Result<TunnelId, String> {
        draft.validate()?;
        let id = draft
            .id
            .unwrap_or_else(|| TunnelId(self.tunnels.len() as u64 + 1));
        let spec = draft.into_spec(id);
        if let Some(slot) = self.tunnels.iter_mut().find(|t| t.id == id) {
            *slot = spec;
        } else {
            self.tunnels.push(spec);
        }
        Ok(id)
    }

    fn delete_tunnel(&mut self, tunnel_id: TunnelId) -> Result<bool, String> {
        let before = self.tunnels.len();
        self.tunnels.retain(|t| t.id != tunnel_id);
        Ok(self.tunnels.len() != before)
    }

    fn mark_vault_dirty(&mut self) {
        self.dirty = true;
    }

    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl TunnelHost for MinimalTunnelHost {
    fn drain_tunnel_events(&mut self) -> Vec<TunnelEvent> {
        std::mem::take(&mut self.events_in)
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        Some((HostId(7), "prod-api".to_owned()))
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events_out.push(event);
    }
}

#[test]
fn tunnel_spec_validation_and_endpoint_summaries_cover_local_remote_and_dynamic() {
    let local = TunnelSpec::local(
        TunnelId(1),
        HostId(10),
        "DB Tunnel",
        "127.0.0.1",
        5432,
        "10.0.0.12",
        5432,
        false,
    );
    assert!(local.validate().is_ok());
    assert_eq!(local.kind.flag(), "-L");
    assert_eq!(
        local.endpoint_summary(None),
        "127.0.0.1:5432 -> 10.0.0.12:5432"
    );

    let remote = TunnelSpec::remote(
        TunnelId(2),
        HostId(10),
        "Webhook Reverse",
        "0.0.0.0",
        0,
        "127.0.0.1",
        3000,
        true,
    );
    assert!(remote.validate().is_ok());
    assert_eq!(remote.kind.flag(), "-R");
    assert_eq!(
        remote.endpoint_summary(Some(19000)),
        "0.0.0.0:19000 <- 127.0.0.1:3000"
    );

    let dynamic = TunnelSpec::dynamic(TunnelId(3), HostId(10), "SOCKS5", "127.0.0.1", 1080, false);
    assert!(dynamic.validate().is_ok());
    assert_eq!(dynamic.kind.flag(), "-D");
    assert_eq!(dynamic.endpoint_summary(None), "127.0.0.1:1080 (SOCKS5)");

    let invalid_local = TunnelSpec {
        target_host: None,
        ..local
    };
    assert!(invalid_local.validate().is_err());

    let invalid_empty_bind = TunnelSpec {
        bind_addr: "   ".to_owned(),
        ..dynamic
    };
    assert!(invalid_empty_bind.validate().is_err());
}

#[test]
fn tunnel_host_is_object_safe_and_supports_vault_crud_and_events() {
    let mut concrete = MinimalTunnelHost {
        tunnels: Vec::new(),
        events_in: vec![TunnelEvent::TrafficUpdated {
            tunnel_id: TunnelId(1),
            host_id: HostId(7),
            traffic: TunnelTrafficSnapshot {
                bytes_tx: 1024,
                bytes_rx: 4096,
                active_connections: 2,
            },
        }],
        commands: Vec::new(),
        events_out: Vec::new(),
        dirty: false,
    };

    let host: &mut dyn TunnelHost = &mut concrete;
    let id = host
        .upsert_tunnel(TunnelDraft {
            id: None,
            host_id: HostId(7),
            name: "Proxy".to_owned(),
            kind: TunnelKind::Dynamic,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 1080,
            target_host: None,
            target_port: None,
            auto_start: true,
        })
        .expect("upsert dynamic tunnel");
    host.mark_vault_dirty();
    host.push_tunnel_command(AppCommand::TunnelStart { tunnel_id: id });

    let drained = host.drain_tunnel_events();
    assert_eq!(drained.len(), 1);
    let specs = host.tunnel_specs();
    assert_eq!(specs.len(), 1);

    let card = TunnelCardProjection {
        spec: specs[0].clone(),
        host_label: "prod-api".to_owned(),
        effective_bind_port: Some(1080),
        status: TunnelStatus::Active,
        traffic: TunnelTrafficSnapshot {
            bytes_tx: 1024,
            bytes_rx: 4096,
            active_connections: 2,
        },
    };
    assert_eq!(card.status.short_label(), "ACTIVE");
    assert!(concrete.dirty);
    assert_eq!(
        concrete.commands,
        vec![AppCommand::TunnelStart { tunnel_id: id }]
    );
}
