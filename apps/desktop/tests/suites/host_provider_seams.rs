use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostAuthMode, HostId, HostSource, PaneId, VaultHost,
    WorkspaceHost, is_plugin_provider_host_id,
};
use feature_host_explorer::{ExplorerTreeRow, HostExplorerAction, TreeSectionKind};
use plugin_runtime::{PluginRuntime, PluginRuntimeConfig, approve_plugin_trust, scan_plugin_dir};
use ssh_core::{AgentConnector, SshAuthMethod};
use tempfile::TempDir;
use vard_desktop::tick::{FrameCtx, TickInput, run_tick};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{AppState, DesktopHost};
use vault_core::{Argon2Params, InMemorySecretStore, SecretString, VaultHostEntry, VaultSession};

fn frame(now_secs: f64) -> FrameCtx {
    FrameCtx {
        now_secs,
        dark: true,
    }
}

fn write_plugin(root: &Path, id: &str, name: &str, priority: i32, source: &str) {
    let dir = root.join(id);
    fs::create_dir_all(&dir).expect("create plugin dir");
    let manifest = format!(
        r#"{{"id":"{id}","name":"{name}","version":"1.0.0","api_version":1,"entry":"index.js","capabilities":["host-provider"],"priority":{priority}}}"#
    );
    fs::write(dir.join("plugin.json"), manifest).expect("write manifest");
    fs::write(dir.join("index.js"), source).expect("write entry");
}

#[test]
fn host_provider_refreshes_off_ui_thread_merges_with_vault_precedence_and_promotes_without_touching_ssh_config()
 {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    let original_ssh_config = "\
# Original user ~/.ssh/config — must never be modified
Host legacy-ro
    HostName 10.0.0.99
    User ubuntu
";
    let ssh_config_path = ssh_dir.join("config");
    fs::write(&ssh_config_path, original_ssh_config).expect("write ssh config");

    let user_plugins_dir = tmp.path().join("user-plugins");
    fs::create_dir_all(&user_plugins_dir).expect("create user plugins dir");

    write_plugin(
        &user_plugins_dir,
        "tailscale-sync",
        "Tailscale Sync",
        40,
        r#"
module.exports = {
  discoverHosts(ctx) {
    if (ctx.password || ctx.vault || ctx.totpSecret || ctx.privateKey) {
      throw new Error("unexpected secret in host-provider context");
    }
    return {
      hosts: [
        {
          alias: "shared-alias",
          label: "Provider Shadowed",
          hostname: "100.64.9.9",
          port: 22,
          environment: "dev"
        },
        {
          alias: "ts-edge-01",
          label: "Tailscale Edge 01",
          hostname: "100.64.1.10",
          port: 2222,
          user: "ops",
          environment: "prod",
          group_name: "Edge",
          tags: ["tailscale", "edge"],
          jump_chain: ["bastion@10.0.0.1:2200"]
        },
        {
          alias: "ts-dev-02",
          hostname: "100.64.1.11",
          environment: "dev"
        }
      ]
    };
  }
};
"#,
    );

    // Untrusted plugin must stay quarantined and never execute or appear in hosts.
    write_plugin(
        &user_plugins_dir,
        "untrusted-cloud",
        "Untrusted Cloud",
        10,
        r#"
module.exports = {
  discoverHosts() {
    return [{ alias: "should-never-appear", hostname: "198.51.100.9" }];
  }
};
"#,
    );

    let trusted_scan = scan_plugin_dir(&user_plugins_dir.join("tailscale-sync"), false)
        .expect("scan tailscale-sync");

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        approve_plugin_trust(
            &mut data.settings.plugins,
            trusted_scan.manifest.as_ref().unwrap(),
            trusted_scan.sha256.as_deref().unwrap(),
        );
        data.hosts.push(VaultHostEntry {
            id: HostId(10),
            alias: "shared-alias".to_owned(),
            label: Some("Vault Primary".to_owned()),
            hostname: "10.99.0.1".to_owned(),
            port: Some(22),
            user: Some("admin".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec!["vault".to_owned()],
            jump_chain: None,
            auth_mode: Some(HostAuthMode::Password),
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: Some(SecretString::new("vault-super-secret")),
            passphrase: None,
            totp_secret: None,
            forward_agent: None,
            export_to_ssh_config: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: None,
            auto_record_session: None,
        });
        session.save().expect("save vault");
    }

    let vault_cfg = VaultBootstrapConfig {
        vault_path: vault_path.clone(),
        home_dir: home_dir.clone(),
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, vault_cfg);
    let plugin_rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(user_plugins_dir.clone()),
        ..PluginRuntimeConfig::default()
    })
    .expect("plugin runtime");
    let mut state = AppState::from_layout(&host.workspace_layout()).with_plugin_runtime(plugin_rt);

    // Wait for background discovery + background host-provider refresh to complete cleanly.
    let mut now = 0.0;
    let mut refreshed = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        now += 0.05;
        run_tick(&mut state, &mut host, &frame(now));
        for ev in host.drain_events_for_test() {
            if matches!(
                ev,
                AppEvent::HostProvidersRefreshed {
                    provider_count: 1,
                    host_count: 3
                }
            ) {
                refreshed = true;
            }
        }
        if refreshed {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        refreshed,
        "expected off-UI-thread HostProvidersRefreshed event"
    );
    // One more tick ensures Derive refreshes HostExplorerState with the ingested hosts.
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));

    let summaries = host.host_summaries();
    assert!(
        !summaries.iter().any(|h| h.alias == "should-never-appear"),
        "untrusted host-provider plugin must never execute or surface hosts"
    );

    // Vault takes precedence over plugin provider for `shared-alias`.
    let shared = summaries
        .iter()
        .find(|h| h.alias == "shared-alias")
        .expect("shared-alias");
    assert_eq!(shared.source, HostSource::Vault);
    assert_eq!(shared.hostname, "10.99.0.1");
    assert_eq!(shared.host_id, HostId(10));

    // Discovered read-only provider hosts appear with non-colliding synthetic HostId.
    let edge = summaries
        .iter()
        .find(|h| h.alias == "ts-edge-01")
        .expect("ts-edge-01");
    assert!(is_plugin_provider_host_id(edge.host_id));
    assert_eq!(
        edge.source,
        HostSource::PluginProvider {
            provider_id: "tailscale-sync".to_owned(),
            provider_name: "Tailscale Sync".to_owned(),
            group_name: Some("Edge".to_owned()),
        }
    );
    assert_eq!(edge.port, 2222);
    assert_eq!(edge.environment, Environment::Prod);
    assert!(!edge.export_to_ssh_config);

    // Sidebar tree renders collapsible read-only provider section.
    let expected_section = TreeSectionKind::PluginProvider {
        provider_id: "tailscale-sync".to_owned(),
        provider_name: "Tailscale Sync".to_owned(),
    };
    assert!(state.host_explorer.tree_rows().iter().any(|row| {
        matches!(
            row,
            ExplorerTreeRow::Section {
                kind,
                title,
                host_count: 2,
                ..
            } if *kind == expected_section && title == "Tailscale Sync (只读)"
        )
    }));

    // Cmd+K Quick Connect finds discovered hosts by provider name & environment pill.
    state.push_input(TickInput::HostExplorer(
        HostExplorerAction::OpenQuickConnect,
    ));
    state.push_input(TickInput::HostExplorer(
        HostExplorerAction::SetQuickConnectQuery("#prod Tailscale".to_owned()),
    ));
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));
    // Phase 2 (`Derive`) on the next tick recomputes `quick_connect_matches` after Phase 3 (`React`).
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));
    assert_eq!(state.host_explorer.quick_connect_matches().len(), 1);
    assert_eq!(
        state.host_explorer.quick_connect_matches()[0].host.host_id,
        edge.host_id
    );

    // Discovered host resolves cleanly for SSH connection (defaulting to SSH Agent + Jump Chain).
    let launch = host
        .resolve_host_launch_for_test(edge.host_id)
        .expect("resolve provider host launch");
    assert_eq!(launch.connect.host, "100.64.1.10");
    assert_eq!(launch.connect.port, 2222);
    assert_eq!(launch.connect.user, "ops");
    assert_eq!(
        launch.connect.auth,
        SshAuthMethod::Agent(AgentConnector::System)
    );
    assert_eq!(launch.connect.jump_chain.len(), 1);
    assert_eq!(launch.connect.jump_chain[0].host, "10.0.0.1");
    assert_eq!(launch.connect.jump_chain[0].port, 2200);

    // Direct deletion of read-only provider host is blocked.
    state.push_input(TickInput::HostExplorer(HostExplorerAction::DeleteHost(
        edge.host_id,
    )));
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));
    assert!(
        host.host_summaries()
            .iter()
            .any(|h| h.host_id == edge.host_id),
        "read-only provider host must survive delete attempts"
    );

    // One-click PromoteProviderHostToVault clones non-sensitive fields into Vault and takes precedence.
    let provider_edge_id = edge.host_id;
    state.push_input(TickInput::Command(AppCommand::PromoteProviderHostToVault {
        host_id: provider_edge_id,
    }));
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));

    let promoted_event = host
        .drain_events_for_test()
        .into_iter()
        .find_map(|ev| match ev {
            AppEvent::ProviderHostPromoted {
                source_host_id,
                vault_host_id,
                alias,
            } => Some((source_host_id, vault_host_id, alias)),
            _ => None,
        })
        .expect("expected ProviderHostPromoted event");
    assert_eq!(promoted_event.0, provider_edge_id);
    assert!(
        promoted_event.1.0 < (1u64 << 62),
        "promoted host must receive a standard Vault HostId"
    );
    assert_eq!(promoted_event.2, "ts-edge-01");

    let promoted = host
        .host_summaries()
        .into_iter()
        .find(|h| h.alias == "ts-edge-01")
        .expect("promoted ts-edge-01");
    assert_eq!(promoted.source, HostSource::Vault);
    assert_eq!(promoted.host_id, promoted_event.1);
    assert_eq!(promoted.hostname, "100.64.1.10");
    assert_eq!(promoted.port, 2222);
    assert_eq!(promoted.user.as_deref(), Some("ops"));
    assert_eq!(promoted.environment, Environment::Prod);
    assert_eq!(
        promoted.tags,
        vec!["tailscale".to_owned(), "edge".to_owned()]
    );
    assert_eq!(
        promoted.jump_chain,
        vec!["bastion@10.0.0.1:2200".to_owned()]
    );

    // Wait for debounced async Vault persistence and assert ~/.ssh/config is untouched.
    now += 0.6;
    run_tick(&mut state, &mut host, &frame(now));
    let mut vault_saved = false;
    let persist_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < persist_deadline {
        now += 0.05;
        run_tick(&mut state, &mut host, &frame(now));
        if host
            .drain_events_for_test()
            .iter()
            .any(|ev| matches!(ev, AppEvent::VaultPersisted))
        {
            vault_saved = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        vault_saved,
        "promoted Vault entry must persist asynchronously"
    );
    let ssh_after = fs::read_to_string(&ssh_config_path).expect("read ssh config");
    assert_eq!(
        ssh_after, original_ssh_config,
        "user ~/.ssh/config must NEVER be mutated by host providers or promotion"
    );
}

#[test]
fn host_provider_timeout_isolates_diagnostics_without_disrupting_siblings_or_existing_panes() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let user_plugins_dir = tmp.path().join("user-plugins");
    fs::create_dir_all(&user_plugins_dir).expect("create user plugins dir");

    write_plugin(
        &user_plugins_dir,
        "broken-timeout",
        "Broken Timeout",
        10,
        r#"module.exports = { discoverHosts() { while (true) {} } };"#,
    );
    write_plugin(
        &user_plugins_dir,
        "healthy-cmdb",
        "Healthy CMDB",
        20,
        r#"module.exports = { discoverHosts() { return [{ alias: "cmdb-web-01", hostname: "10.50.0.1" }]; } };"#,
    );

    let broken_scan = scan_plugin_dir(&user_plugins_dir.join("broken-timeout"), false).unwrap();
    let healthy_scan = scan_plugin_dir(&user_plugins_dir.join("healthy-cmdb"), false).unwrap();

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        approve_plugin_trust(
            &mut data.settings.plugins,
            broken_scan.manifest.as_ref().unwrap(),
            broken_scan.sha256.as_deref().unwrap(),
        );
        approve_plugin_trust(
            &mut data.settings.plugins,
            healthy_scan.manifest.as_ref().unwrap(),
            healthy_scan.sha256.as_deref().unwrap(),
        );
        session.save().expect("save vault");
    }

    let vault_cfg = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, vault_cfg);
    let initial_panes = host.workspace_layout().all_pane_ids();
    let plugin_rt = PluginRuntime::new(PluginRuntimeConfig {
        max_steps: 25_000,
        slice_ms: 25,
        user_plugins_dir: Some(user_plugins_dir),
        ..PluginRuntimeConfig::default()
    })
    .expect("plugin runtime");
    let mut state = AppState::from_layout(&host.workspace_layout()).with_plugin_runtime(plugin_rt);

    let mut now = 0.0;
    let mut saw_failed = false;
    let mut saw_refreshed = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        now += 0.05;
        run_tick(&mut state, &mut host, &frame(now));
        for ev in host.drain_events_for_test() {
            match ev {
                AppEvent::HostProviderRefreshFailed { provider_id, .. }
                    if provider_id == "broken-timeout" =>
                {
                    saw_failed = true;
                }
                AppEvent::HostProvidersRefreshed {
                    provider_count: 2,
                    host_count: 1,
                } => {
                    saw_refreshed = true;
                }
                _ => {}
            }
        }
        if saw_failed && saw_refreshed {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    assert!(
        saw_failed,
        "expected per-provider failure event for broken-timeout"
    );
    assert!(
        saw_refreshed,
        "expected HostProvidersRefreshed with healthy sibling host"
    );

    // Per-provider diagnostics accurately isolate the fault.
    let statuses = host.host_provider_statuses();
    let broken_status = statuses
        .iter()
        .find(|s| s.provider_id == "broken-timeout")
        .expect("broken status");
    assert_eq!(broken_status.host_count, 0);
    assert!(broken_status.last_error.is_some());

    let healthy_status = statuses
        .iter()
        .find(|s| s.provider_id == "healthy-cmdb")
        .expect("healthy status");
    assert_eq!(healthy_status.host_count, 1);
    assert!(healthy_status.last_error.is_none());

    // Healthy provider host is merged while existing Panes remain completely undisturbed.
    assert!(
        host.host_summaries()
            .iter()
            .any(|h| h.alias == "cmdb-web-01")
    );
    assert_eq!(host.workspace_layout().all_pane_ids(), initial_panes);

    // Manual RefreshHostProviders re-runs non-blockingly off the UI thread.
    state.push_input(TickInput::Command(AppCommand::RefreshHostProviders));
    let mut manual_refreshed = false;
    let manual_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < manual_deadline {
        now += 0.05;
        run_tick(&mut state, &mut host, &frame(now));
        if host
            .drain_events_for_test()
            .iter()
            .any(|ev| matches!(ev, AppEvent::HostProvidersRefreshed { .. }))
        {
            manual_refreshed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        manual_refreshed,
        "expected manual RefreshHostProviders to complete off UI thread"
    );
}
