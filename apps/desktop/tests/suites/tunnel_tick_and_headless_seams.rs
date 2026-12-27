use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, HostSummary, MetricsHost, MetricsSample,
    MetricsTarget, PaneId, PaneSummary, PersistTarget, PtySendResult, TabId, TerminalHost,
    TunnelDraft, TunnelEvent, TunnelHost, TunnelId, TunnelKind, TunnelSpec, TunnelStatus,
    TunnelTrafficSnapshot, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode,
    WorkspaceHost, WorkspaceSummary,
};
use feature_port_forward::{
    PORT_FORWARD_ADD_BTN_KEY, PORT_FORWARD_FORM_FLOW_PREVIEW_KEY, PORT_FORWARD_FORM_KEY,
    PORT_FORWARD_FORM_SAVE_BTN_KEY, PORT_FORWARD_HEADER_KEY, PORT_FORWARD_LIST_KEY,
    PORT_FORWARD_PANEL_KEY, PortForwardAction, TunnelFormField, tunnel_card_key,
    tunnel_delete_btn_key, tunnel_edit_btn_key, tunnel_kind_badge_key, tunnel_status_badge_key,
    tunnel_toggle_btn_key, tunnel_traffic_key,
};
use rune::{Env, Runtime};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{SshAuthMethod, SshConnectConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vard_desktop::tick::{
    AppState, FrameCtx, PERSIST_DEBOUNCE_SECS, TickHost, TickInput, run_tick,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    DesktopApp, DesktopHost, SshLaunchConfig, TUNNELS_TOGGLE_BUTTON_KEY, on_key, view,
};
use vault_core::{Argon2Params, InMemorySecretStore};
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeTunnelTickHost {
    panes: BTreeMap<PaneId, PaneSummary>,
    focused: Option<PaneId>,
    tunnels: Vec<TunnelSpec>,
    next_tunnel_id: u64,
    queued_tunnel_events: Vec<TunnelEvent>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    handled_tunnel_commands: Vec<AppCommand>,
    sent_pty: Vec<PtyOutbound>,
    vault_dirty: bool,
    persisted_targets: Vec<PersistTarget>,
}

impl FakeTunnelTickHost {
    fn new() -> Self {
        let mut panes = BTreeMap::new();
        panes.insert(
            PaneId(1),
            PaneSummary {
                pane_id: PaneId(1),
                tab_id: TabId(1),
                host_id: HostId(10),
                host_label: "prod-gateway".to_owned(),
                environment: Environment::Prod,
                title: "bash".to_owned(),
                cwd: Some("/srv".to_owned()),
                connected: true,
            },
        );
        Self {
            panes,
            focused: Some(PaneId(1)),
            tunnels: vec![TunnelSpec::local(
                TunnelId(1),
                HostId(10),
                "Postgres",
                "127.0.0.1",
                5432,
                "10.0.0.5",
                5432,
                false,
            )],
            next_tunnel_id: 2,
            queued_tunnel_events: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
            handled_tunnel_commands: Vec::new(),
            sent_pty: Vec::new(),
            vault_dirty: false,
            persisted_targets: Vec::new(),
        }
    }
}

impl TerminalHost for FakeTunnelTickHost {
    fn take_dirty_snapshot(&mut self, _pane_id: PaneId) -> Option<RenderSnapshot> {
        None
    }

    fn drain_vt_events(&mut self, _pane_id: PaneId) -> Vec<VtEffectEvent> {
        Vec::new()
    }

    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl WorkspaceHost for FakeTunnelTickHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: TabId(1),
            focused_pane_id: self.focused,
        }
    }

    fn focused_pane(&self) -> Option<PaneId> {
        self.focused
    }

    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        self.panes.get(&pane_id).cloned()
    }

    fn set_focused_pane(&mut self, pane_id: PaneId) {
        self.focused = Some(pane_id);
    }

    fn update_pane_title(&mut self, _pane_id: PaneId, _title: String) {}
    fn update_pane_cwd(&mut self, _pane_id: PaneId, _cwd: String) {}
    fn mark_layout_dirty(&mut self) {}
}

impl VaultHost for FakeTunnelTickHost {
    fn prod_read_only_default(&self) -> bool {
        false
    }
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
        if let Some(id) = draft.id {
            let spec = draft.into_spec(id);
            if let Some(existing) = self.tunnels.iter_mut().find(|t| t.id == id) {
                *existing = spec;
            } else {
                self.tunnels.push(spec);
            }
            Ok(id)
        } else {
            let id = TunnelId(self.next_tunnel_id);
            self.next_tunnel_id += 1;
            self.tunnels.push(draft.into_spec(id));
            Ok(id)
        }
    }

    fn delete_tunnel(&mut self, tunnel_id: TunnelId) -> Result<bool, String> {
        let before = self.tunnels.len();
        self.tunnels.retain(|t| t.id != tunnel_id);
        Ok(self.tunnels.len() != before)
    }

    fn mark_vault_dirty(&mut self) {
        self.vault_dirty = true;
    }

    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl app_kernel::HostExplorerHost for FakeTunnelTickHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SftpHost for FakeTunnelTickHost {
    fn drain_sftp_events(&mut self) -> Vec<app_kernel::SftpEvent> {
        Vec::new()
    }

    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_sftp_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl MetricsHost for FakeTunnelTickHost {
    fn drain_metrics_samples(&mut self) -> Vec<MetricsSample> {
        Vec::new()
    }

    fn focused_metrics_target(&self) -> Option<MetricsTarget> {
        None
    }

    fn queue_metrics_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_metrics_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TunnelHost for FakeTunnelTickHost {
    fn drain_tunnel_events(&mut self) -> Vec<TunnelEvent> {
        std::mem::take(&mut self.queued_tunnel_events)
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        let pid = self.focused?;
        let summary = self.panes.get(&pid)?;
        Some((summary.host_id, summary.host_label.clone()))
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SnippetsHost for FakeTunnelTickHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        self.panes.values().cloned().collect()
    }

    fn snippet_focused_pane(&self) -> Option<PaneId> {
        self.focused
    }

    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeTunnelTickHost {
    fn send_vt_control(&mut self, _pane_id: PaneId, _ctrl: VtControl) -> bool {
        true
    }

    fn try_send_pty(&mut self, _pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        self.sent_pty.push(outbound);
        PtySendResult::Sent
    }

    fn request_copy_selection(&mut self, _pane_id: PaneId, _start: GridPos, _end: GridPos) -> bool {
        false
    }

    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        Vec::new()
    }

    fn pop_command(&mut self) -> Option<AppCommand> {
        self.commands.pop_front()
    }

    fn take_layout_dirty(&mut self) -> bool {
        false
    }

    fn take_vault_dirty(&mut self) -> bool {
        std::mem::take(&mut self.vault_dirty)
    }

    fn schedule_async_persist(&mut self) {
        self.persisted_targets.push(PersistTarget::Layout);
    }

    fn schedule_async_persist_target(&mut self, target: PersistTarget) {
        self.persisted_targets.push(target);
    }

    fn handle_tunnel_command(&mut self, cmd: AppCommand) -> bool {
        self.handled_tunnel_commands.push(cmd);
        true
    }
}

#[test]
fn tick_routes_tunnel_lifecycle_traffic_vault_persist_and_preserves_lossless_terminal_input() {
    let mut host = FakeTunnelTickHost::new();
    let mut state = AppState::new(PaneId(1));

    // Tick 1: Derive syncs existing TunnelSpec from VaultHost.
    assert!(run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.0,
            dark: true
        }
    ));
    assert_eq!(state.port_forward.cards().len(), 1);
    assert_eq!(state.port_forward.cards()[0].host_label, "prod-gateway");

    // Open panel via AppCommand::TunnelTogglePanel; with form CLOSED, Ctrl+C MUST pass
    // losslessly to the focused terminal PTY (Red Line #5).
    state.push_input(TickInput::Command(AppCommand::TunnelTogglePanel));
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("c".to_owned()),
        mods: TerminalModifiers {
            ctrl: true,
            ..TerminalModifiers::NONE
        },
    });
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.1,
            dark: true,
        },
    );
    assert!(state.port_forward.is_panel_open());
    assert!(
        host.sent_pty
            .iter()
            .any(|out| matches!(out, PtyOutbound::Bytes(b) if b.as_ref() == [0x03])),
        "Ctrl+C must reach PTY when tunnel form is closed, got {:?}",
        host.sent_pty
    );

    // Toggle TunnelId(1) -> emits TunnelStart to host runtime.
    state.push_input(TickInput::PortForward(PortForwardAction::ToggleTunnel(
        TunnelId(1),
    )));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.2,
            dark: true,
        },
    );
    assert_eq!(
        host.handled_tunnel_commands,
        vec![AppCommand::TunnelStart {
            tunnel_id: TunnelId(1)
        }]
    );

    // Phase 1 Ingest consumes Active status and live traffic snapshot.
    host.queued_tunnel_events.push(TunnelEvent::StatusChanged {
        tunnel_id: TunnelId(1),
        host_id: HostId(10),
        status: TunnelStatus::Active,
        effective_bind_port: Some(5432),
    });
    host.queued_tunnel_events.push(TunnelEvent::TrafficUpdated {
        tunnel_id: TunnelId(1),
        host_id: HostId(10),
        traffic: TunnelTrafficSnapshot {
            bytes_tx: 4096,
            bytes_rx: 16384,
            active_connections: 2,
        },
    });
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.3,
            dark: true,
        },
    );
    let card = state.port_forward.card(TunnelId(1)).expect("card 1");
    assert_eq!(card.status, TunnelStatus::Active);
    assert_eq!(card.traffic.bytes_tx, 4096);
    assert_eq!(card.traffic.bytes_rx, 16384);
    assert_eq!(card.traffic.active_connections, 2);

    // Save a new -D SOCKS5 tunnel -> persists through VaultHost + triggers debounced Vault save.
    state.push_input(TickInput::Command(AppCommand::TunnelSave {
        draft: TunnelDraft {
            id: None,
            host_id: HostId(10),
            name: "Corp SOCKS".to_owned(),
            kind: TunnelKind::Dynamic,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 1080,
            target_host: None,
            target_port: None,
            auto_start: true,
        },
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.4,
            dark: true,
        },
    );
    assert_eq!(state.port_forward.cards().len(), 2);
    assert!(
        host.persisted_targets.is_empty(),
        "Vault persist must respect 500ms debounce"
    );

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.4 + PERSIST_DEBOUNCE_SECS + 0.05,
            dark: true,
        },
    );
    assert_eq!(host.persisted_targets, vec![PersistTarget::Vault]);
}

#[test]
fn tunnel_crud_persists_in_encrypted_vault_and_restores_across_restart_without_touching_ssh_config()
{
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    let vault_path = dir.path().join("vault.vard");
    let ssh_config_path = home_dir.join(".ssh").join("config");
    let secret_store = Arc::new(InMemorySecretStore::new());

    let cfg = VaultBootstrapConfig {
        vault_path: vault_path.clone(),
        home_dir: home_dir.clone(),
        secret_store: secret_store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };

    // Session 1: Create -L, -R, and -D tunnels, wait for debounced encrypted Vault persist.
    let mut host1 =
        DesktopHost::new_with_vault(PaneId(1), "vault-dev", Environment::Dev, cfg.clone());
    let mut state1 = AppState::from_layout(&host1.workspace_layout());

    state1.push_input(TickInput::Command(AppCommand::TunnelSave {
        draft: TunnelDraft {
            id: None,
            host_id: HostId(1),
            name: "Local API".to_owned(),
            kind: TunnelKind::Local,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 8080,
            target_host: Some("10.0.0.8".to_owned()),
            target_port: Some(80),
            auto_start: false,
        },
    }));
    state1.push_input(TickInput::Command(AppCommand::TunnelSave {
        draft: TunnelDraft {
            id: None,
            host_id: HostId(1),
            name: "Remote Hook".to_owned(),
            kind: TunnelKind::Remote,
            bind_addr: "0.0.0.0".to_owned(),
            bind_port: 9090,
            target_host: Some("127.0.0.1".to_owned()),
            target_port: Some(3000),
            auto_start: true,
        },
    }));
    state1.push_input(TickInput::Command(AppCommand::TunnelSave {
        draft: TunnelDraft {
            id: None,
            host_id: HostId(1),
            name: "Dynamic Proxy".to_owned(),
            kind: TunnelKind::Dynamic,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 1080,
            target_host: None,
            target_port: None,
            auto_start: false,
        },
    }));

    run_tick(
        &mut state1,
        &mut host1,
        &FrameCtx {
            now_secs: 1.0,
            dark: true,
        },
    );
    // Advance past 500ms debounce so PersistWorker writes encrypted vault.vard.
    run_tick(
        &mut state1,
        &mut host1,
        &FrameCtx {
            now_secs: 1.0 + PERSIST_DEBOUNCE_SECS + 0.1,
            dark: true,
        },
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut persisted = false;
    while Instant::now() < deadline {
        run_tick(
            &mut state1,
            &mut host1,
            &FrameCtx {
                now_secs: 2.0,
                dark: true,
            },
        );
        if host1
            .drain_events_for_test()
            .iter()
            .any(|ev| matches!(ev, AppEvent::VaultPersisted))
        {
            persisted = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(persisted, "expected AppEvent::VaultPersisted");
    drop(host1);

    // ADR-0002 / Red Line #7: ~/.ssh/config must NEVER be created or modified.
    assert!(!ssh_config_path.exists());

    // Session 2: Reopen Vault from disk and verify all 3 (-L, -R, -D) Tunnel rules restored!
    let mut host2 = DesktopHost::new_with_vault(PaneId(1), "vault-dev", Environment::Dev, cfg);
    let mut state2 = AppState::from_layout(&host2.workspace_layout());
    run_tick(
        &mut state2,
        &mut host2,
        &FrameCtx {
            now_secs: 0.0,
            dark: true,
        },
    );

    let cards = state2.port_forward.cards();
    assert_eq!(cards.len(), 3);
    assert_eq!(cards[0].spec.kind, TunnelKind::Local);
    assert_eq!(cards[0].spec.name, "Local API");
    assert_eq!(cards[0].spec.bind_port, 8080);
    assert_eq!(cards[0].spec.target_host.as_deref(), Some("10.0.0.8"));
    assert_eq!(cards[0].spec.target_port, Some(80));

    assert_eq!(cards[1].spec.kind, TunnelKind::Remote);
    assert_eq!(cards[1].spec.name, "Remote Hook");
    assert_eq!(cards[1].spec.bind_port, 9090);
    assert!(cards[1].spec.auto_start);

    assert_eq!(cards[2].spec.kind, TunnelKind::Dynamic);
    assert_eq!(cards[2].spec.name, "Dynamic Proxy");
    assert_eq!(cards[2].spec.bind_port, 1080);
    assert_eq!(cards[2].spec.target_host, None);
    assert_eq!(cards[2].spec.target_port, None);
}

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_kh_path(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vard-desktop-tunnel-{}-{id}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Clone)]
struct SimpleTunnelServer {
    auth_count: Arc<AtomicUsize>,
    direct_tcpip_count: Arc<AtomicUsize>,
}

impl russh::server::Server for SimpleTunnelServer {
    type Handler = Self;
    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for SimpleTunnelServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.auth_count.fetch_add(1, Ordering::SeqCst);
        if user == "ops" && password == "pw" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"ssh-ready\r\n".to_vec())?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let port = u16::try_from(port_to_connect).unwrap_or(0);
        let Ok(mut outbound) = TcpStream::connect((host_to_connect, port)).await else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        self.direct_tcpip_count.fetch_add(1, Ordering::SeqCst);
        reply.accept().await;
        let mut ch_stream = channel.into_stream();
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut outbound).await;
        });
        Ok(())
    }
}

#[test]
fn desktop_host_connect_ssh_forwards_local_tunnel_over_reused_transport_with_live_traffic() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let auth_count = Arc::new(AtomicUsize::new(0));
    let direct_tcpip_count = Arc::new(AtomicUsize::new(0));

    let (ssh_addr, echo_addr, srv_task, echo_task) = server_rt.block_on(async {
        let mut srv = SimpleTunnelServer {
            auth_count: Arc::clone(&auth_count),
            direct_tcpip_count: Arc::clone(&direct_tcpip_count),
        };
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key.clone()],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ssh");
        let ssh_addr = listener.local_addr().expect("ssh addr");
        let srv_task = tokio::spawn(async move {
            let _ = srv.run_on_socket(config, &listener).await;
        });

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if stream.write_all(b"OK:").await.is_err()
                            || stream.write_all(&buf[..n]).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        (ssh_addr, echo_addr, srv_task, echo_task)
    });

    let kh_path = temp_kh_path("desktop-local-tunnel");
    ssh_core::known_hosts::append_known_host(
        &ssh_addr.ip().to_string(),
        ssh_addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(77),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    let launch = SshLaunchConfig {
        host_label: "ops@tunnel-box".to_owned(),
        environment: Environment::Staging,
        connect: cfg,
    };

    let mut host = DesktopHost::connect_ssh(PaneId(1), launch);
    let mut state = AppState::from_layout(&host.workspace_layout());
    let mut now = 0.0;

    // Wait for initial SSH PTY connection to finish.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        now += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
        if host.summary().connected {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(host.summary().connected);
    assert_eq!(auth_count.load(Ordering::SeqCst), 1);

    // Create and start a -L Tunnel attached to HostId(77) via AppCommand.
    state.push_input(TickInput::Command(AppCommand::TunnelSave {
        draft: TunnelDraft {
            id: None,
            host_id: HostId(77),
            name: "Staging Echo".to_owned(),
            kind: TunnelKind::Local,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 0,
            target_host: Some(echo_addr.ip().to_string()),
            target_port: Some(echo_addr.port()),
            auto_start: false,
        },
    }));
    now += 0.02;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );
    let tid = state.port_forward.cards()[0].spec.id;

    state.push_input(TickInput::Command(AppCommand::TunnelStart {
        tunnel_id: tid,
    }));
    let mut effective_port = None;
    let start_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < start_deadline {
        now += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
        if let Some(card) = state.port_forward.card(tid)
            && card.status == TunnelStatus::Active
            && let Some(p) = card.effective_bind_port
        {
            effective_port = Some(p);
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let bound_port = effective_port.expect("tunnel must become Active with bound port");

    // Push real loopback TCP traffic through the forwarded port.
    let payload = b"vard-desktop-tunnel-test";
    let resp = server_rt.block_on(async {
        let mut client = TcpStream::connect(("127.0.0.1", bound_port))
            .await
            .expect("connect forwarded port");
        client.write_all(payload).await.expect("write");
        let mut buf = vec![0u8; 3 + payload.len()];
        client.read_exact(&mut buf).await.expect("read");
        buf
    });
    assert_eq!(&resp, b"OK:vard-desktop-tunnel-test");

    // Ingest live traffic counters into PortForwardState.
    let traffic_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < traffic_deadline {
        now += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
        if let Some(card) = state.port_forward.card(tid)
            && card.traffic.bytes_tx == payload.len() as u64
            && card.traffic.bytes_rx == resp.len() as u64
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let card = state.port_forward.card(tid).expect("card");
    assert_eq!(card.traffic.bytes_tx, payload.len() as u64);
    assert_eq!(card.traffic.bytes_rx, resp.len() as u64);
    assert_eq!(
        auth_count.load(Ordering::SeqCst),
        1,
        "Tunnel must reuse the pooled Transport Session with ZERO repeat auth"
    );
    assert_eq!(direct_tcpip_count.load(Ordering::SeqCst), 1);

    // Stop via AppCommand::TunnelStop -> card returns to Stopped and local port is released.
    state.push_input(TickInput::Command(AppCommand::TunnelStop {
        tunnel_id: tid,
    }));
    let stop_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < stop_deadline {
        now += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
        if state.port_forward.status(tid) == TunnelStatus::Stopped {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(state.port_forward.status(tid), TunnelStatus::Stopped);

    let rebound = server_rt.block_on(async { TcpListener::bind(("127.0.0.1", bound_port)).await });
    assert!(
        rebound.is_ok(),
        "local port {bound_port} must be released after TunnelStop"
    );

    drop(host);
    srv_task.abort();
    echo_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

fn assert_within_window(rt: &Runtime<DesktopApp>, key: &str, win_w: f32, win_h: f32) -> [f32; 4] {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected element `{key}` in presented tree"))
        .0;
    let [x, y, w, h] = rect;
    assert!(
        x >= -0.5 && y >= -0.5 && x + w <= win_w + 0.5 && y + h <= win_h + 0.5,
        "element `{key}` overflowed window bounds: rect={rect:?}, window=({win_w}, {win_h})"
    );
    assert!(
        w > 0.0 && h > 0.0,
        "element `{key}` had non-positive size: rect={rect:?}"
    );
    rect
}

#[test]
fn headless_port_forward_panel_renders_cards_form_badges_and_traffic_within_bounds() {
    let win_w = 1080.0;
    let win_h = 720.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Panel starts collapsed so workspace stays clean.
    assert!(rt.presented(PORT_FORWARD_PANEL_KEY).is_none());
    assert_within_window(&rt, TUNNELS_TOGGLE_BUTTON_KEY, win_w, win_h);

    // Click toolbar `Tunnels` button -> mounts Port Forward panel within bounds.
    let (tx, ty) = rt
        .find(TUNNELS_TOGGLE_BUTTON_KEY)
        .expect("Tunnels toggle button");
    rt.pointer_move(tx, ty);
    rt.pointer_down(tx, ty);
    rt.pointer_up(tx, ty);
    for _ in 0..45 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }

    assert!(rt.state.app_state.port_forward.is_panel_open());
    assert_within_window(&rt, PORT_FORWARD_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, PORT_FORWARD_HEADER_KEY, win_w, win_h);
    assert_within_window(&rt, PORT_FORWARD_ADD_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, PORT_FORWARD_LIST_KEY, win_w, win_h);

    // Click `+ Tunnel` button -> inline form renders cleanly within bounds.
    let (ax, ay) = rt.find(PORT_FORWARD_ADD_BTN_KEY).expect("+ Tunnel button");
    rt.pointer_move(ax, ay);
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    t += 1.0 / 60.0;
    rt.frame(t);

    assert!(rt.state.app_state.port_forward.is_form_open());
    assert_within_window(&rt, PORT_FORWARD_FORM_KEY, win_w, win_h);
    assert_within_window(&rt, PORT_FORWARD_FORM_FLOW_PREVIEW_KEY, win_w, win_h);
    assert_within_window(&rt, PORT_FORWARD_FORM_SAVE_BTN_KEY, win_w, win_h);

    // Fill name via keyboard input and click Save to create a -L Tunnel card.
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::PortForward(PortForwardAction::FocusFormField(
                TunnelFormField::Name,
            )));
        for ch in "DB Tunnel".chars() {
            app.app_state.push_input(TickInput::Key {
                key: TerminalKey::Text(ch.to_string()),
                mods: TerminalModifiers::NONE,
            });
        }
        app.step_tick_for_test(t);
    });
    t += 1.0 / 60.0;
    rt.frame(t);

    let (sx, sy) = rt
        .find(PORT_FORWARD_FORM_SAVE_BTN_KEY)
        .expect("Save button");
    rt.pointer_move(sx, sy);
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    t += 1.0 / 60.0;
    rt.frame(t);

    assert!(!rt.state.app_state.port_forward.is_form_open());
    let cards = rt.state.app_state.port_forward.cards();
    assert_eq!(cards.len(), 1);
    let tid = cards[0].spec.id;

    // Also save a -D SOCKS5 tunnel and inject Active/Traffic + Error events to verify live UI.
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::TunnelSave {
                draft: TunnelDraft {
                    id: None,
                    host_id: HostId(1),
                    name: "SOCKS5 Dev".to_owned(),
                    kind: TunnelKind::Dynamic,
                    bind_addr: "127.0.0.1".to_owned(),
                    bind_port: 1080,
                    target_host: None,
                    target_port: None,
                    auto_start: false,
                },
            }));
        app.step_tick_for_test(t);

        let tid2 = app.app_state.port_forward.cards()[1].spec.id;
        app.host
            .inject_tunnel_event_for_test(TunnelEvent::StatusChanged {
                tunnel_id: tid,
                host_id: HostId(1),
                status: TunnelStatus::Active,
                effective_bind_port: Some(8080),
            });
        app.host
            .inject_tunnel_event_for_test(TunnelEvent::TrafficUpdated {
                tunnel_id: tid,
                host_id: HostId(1),
                traffic: TunnelTrafficSnapshot {
                    bytes_tx: 2048,
                    bytes_rx: 8192,
                    active_connections: 1,
                },
            });
        app.host
            .inject_tunnel_event_for_test(TunnelEvent::StatusChanged {
                tunnel_id: tid2,
                host_id: HostId(1),
                status: TunnelStatus::Error("address already in use".to_owned()),
                effective_bind_port: None,
            });
        app.step_tick_for_test(t);
    });
    t += 1.0 / 60.0;
    rt.frame(t);

    let tid2 = rt.state.app_state.port_forward.cards()[1].spec.id;
    for id in [tid, tid2] {
        for key in [
            tunnel_card_key(id),
            tunnel_kind_badge_key(id),
            tunnel_status_badge_key(id),
            tunnel_toggle_btn_key(id),
            tunnel_edit_btn_key(id),
            tunnel_delete_btn_key(id),
            tunnel_traffic_key(id),
        ] {
            assert_within_window(&rt, &key, win_w, win_h);
        }
    }

    // Collapse panel again via toolbar toggle -> panel unmounts cleanly.
    let (tx2, ty2) = rt
        .find(TUNNELS_TOGGLE_BUTTON_KEY)
        .expect("Tunnels collapse button");
    rt.pointer_move(tx2, ty2);
    rt.pointer_down(tx2, ty2);
    rt.pointer_up(tx2, ty2);
    for _ in 0..45 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }

    assert!(!rt.state.app_state.port_forward.is_panel_open());
    assert!(rt.presented(PORT_FORWARD_PANEL_KEY).is_none());
}
