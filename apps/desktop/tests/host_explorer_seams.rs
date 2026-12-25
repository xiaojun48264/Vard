use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    AppEvent, Environment, HostDraft, HostSource, PaneId, RedactedString, VaultHost, WorkspaceHost,
};
use feature_host_explorer::HostExplorerAction;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use tempfile::TempDir;
use tokio::net::TcpListener;
use vard_desktop::auth_dialog::AuthDialogAction;
use vard_desktop::tick::{FrameCtx, TickInput, run_tick};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{AppState, DesktopHost};
use vault_core::{Argon2Params, InMemorySecretStore, SecretString, VaultHostEntry, VaultSession};
use vt_core::{TerminalKey, TerminalModifiers};

#[derive(Default)]
struct E2ePoolMetrics {
    new_client_count: AtomicUsize,
    auth_count: AtomicUsize,
    channel_open_count: AtomicUsize,
}

#[derive(Clone)]
struct E2ePoolServer {
    allowed_user: String,
    allowed_password: String,
    metrics: Arc<E2ePoolMetrics>,
    tags: Arc<tokio::sync::Mutex<HashMap<ChannelId, usize>>>,
}

impl russh::server::Server for E2ePoolServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.metrics.new_client_count.fetch_add(1, Ordering::SeqCst);
        self.clone()
    }
}

impl russh::server::Handler for E2ePoolServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.metrics.auth_count.fetch_add(1, Ordering::SeqCst);
        if user == self.allowed_user && password == self.allowed_password {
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
        let tag = self
            .metrics
            .channel_open_count
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        self.tags.lock().await.insert(channel, tag);
        session.channel_success(channel)?;
        session.data(channel, format!("CMDK-POOLED-CH{tag}\r\n").into_bytes())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let tag = self.tags.lock().await.get(&channel).copied().unwrap_or(0);
        let mut resp = format!("PANE{tag}:").into_bytes();
        resp.extend_from_slice(data);
        session.data(channel, resp)?;
        Ok(())
    }
}

fn frame(now_secs: f64) -> FrameCtx {
    FrameCtx {
        now_secs,
        dark: true,
    }
}

#[test]
fn cmdk_connecting_same_host_twice_opens_two_workspace_panes_with_single_ssh_auth_and_untouched_ssh_config()
 {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(E2ePoolMetrics::default());

    let (addr, server_task) = server_rt.block_on(async {
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key.clone()],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let mut srv = E2ePoolServer {
            allowed_user: "ops".to_owned(),
            allowed_password: "secret".to_owned(),
            metrics: Arc::clone(&metrics),
            tags: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        };
        let task = tokio::spawn(async move {
            let _ = srv.run_on_socket(config, &listener).await;
        });
        (addr, task)
    });

    // Prepare isolated home dir with user ~/.ssh/config + encrypted Vault containing our Host.
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh dir");

    let original_ssh_config = format!(
        "# User-authored ~/.ssh/config — MUST NEVER BE MODIFIED BY VARD\n\
         Host prod-api\n\
             HostName {}\n\
             Port {}\n\
             User wrong-user\n\
         \n\
         Host legacy-ro\n\
             HostName 10.0.0.99\n\
             User readonly\n",
        addr.ip(),
        addr.port()
    );
    let ssh_config_path = ssh_dir.join("config");
    fs::write(&ssh_config_path, &original_ssh_config).expect("write ~/.ssh/config");

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        data.settings.managed_ssh_config_export_enabled = true;
        // Vault overrides `prod-api` with the real credentials & Prod environment.
        data.hosts.push(VaultHostEntry {
            id: app_kernel::HostId(42),
            alias: "prod-api".to_owned(),
            label: Some("Prod API Primary".to_owned()),
            hostname: String::new(), // inherits IP from ~/.ssh/config
            port: None,              // inherits port from ~/.ssh/config
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec!["api".to_owned()],
            jump_chain: None,
            auth_mode: None,
            identity_file: None,
            password: Some(SecretString::new("secret")),
            passphrase: None,
            totp_secret: None,
            forward_agent: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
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
    let mut state = AppState::from_layout(&host.workspace_layout());
    let mut now = 0.0;
    run_tick(&mut state, &mut host, &frame(now));

    // Verify merged Vault + ~/.ssh/config view: `prod-api` is VaultOverridingSshConfig, `legacy-ro` is SshConfigReadOnly.
    let summaries = host.host_summaries();
    assert_eq!(summaries.len(), 2);
    let prod_summary = summaries
        .iter()
        .find(|h| h.alias == "prod-api")
        .expect("prod-api");
    assert_eq!(prod_summary.source, HostSource::VaultOverridingSshConfig);
    assert_eq!(prod_summary.hostname, addr.ip().to_string());
    assert_eq!(prod_summary.port, addr.port());

    // 1. First connection via Ctrl+K -> type `#prod api` -> Enter.
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("k".into()),
        mods: TerminalModifiers::CTRL,
    });
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));
    assert!(state.host_explorer.is_quick_connect_open());

    for ch in "#prod api".chars() {
        state.push_input(TickInput::Key {
            key: TerminalKey::Text(ch.to_string()),
            mods: TerminalModifiers::NONE,
        });
    }
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));
    assert!(!state.host_explorer.is_quick_connect_open());

    let first_ssh_pane = state
        .focused_pane_id()
        .expect("first opened SSH pane focused");
    assert_ne!(first_ssh_pane, PaneId(1));

    // Wait for TOFU prompt -> Accept -> wait for first SSH Pane welcome banner.
    let mut tofu_accepted = 0usize;
    let mut first_pane_ready = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        now += 0.02;
        run_tick(&mut state, &mut host, &frame(now));
        if state.auth_dialog.is_open() {
            tofu_accepted += 1;
            state.push_input(TickInput::AuthDialog(AuthDialogAction::AcceptTofu));
            now += 0.02;
            run_tick(&mut state, &mut host, &frame(now));
        }
        if state
            .terminal(first_ssh_pane)
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("CMDK-POOLED-CH1")
        {
            first_pane_ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        first_pane_ready,
        "first Cmd/Ctrl+K pane must receive CH1 banner"
    );
    assert_eq!(tofu_accepted, 1);

    // 2. Second connection to the SAME Host via Ctrl+K -> `#prod api` -> Enter.
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("k".into()),
        mods: TerminalModifiers::CTRL,
    });
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));
    assert!(state.host_explorer.is_quick_connect_open());

    for ch in "#prod api".chars() {
        state.push_input(TickInput::Key {
            key: TerminalKey::Text(ch.to_string()),
            mods: TerminalModifiers::NONE,
        });
    }
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    now += 0.05;
    run_tick(&mut state, &mut host, &frame(now));
    assert!(!state.host_explorer.is_quick_connect_open());

    let second_ssh_pane = state
        .focused_pane_id()
        .expect("second opened SSH pane focused");
    assert_ne!(second_ssh_pane, PaneId(1));
    assert_ne!(second_ssh_pane, first_ssh_pane);

    // Wait for second SSH Pane to receive its independent CH2 banner (zero second TOFU, zero second auth!).
    let mut second_pane_ready = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        now += 0.02;
        run_tick(&mut state, &mut host, &frame(now));
        assert!(
            !state.auth_dialog.is_open(),
            "second pane on pooled Transport Session must NOT prompt TOFU or auth again"
        );
        if state
            .terminal(second_ssh_pane)
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("CMDK-POOLED-CH2")
        {
            second_pane_ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        second_pane_ready,
        "second Cmd/Ctrl+K pane must receive CH2 banner"
    );

    // Spec #2(c): BOTH Panes on the reused pooled Transport Session must be marked `connected = true`
    // and transition their title out of `"connecting..."`.
    let first_summary = host.pane_summary(first_ssh_pane).expect("first summary");
    let second_summary = host.pane_summary(second_ssh_pane).expect("second summary");
    assert!(
        first_summary.connected,
        "first pooled pane must be connected"
    );
    assert_ne!(first_summary.title, "connecting...");
    assert!(
        second_summary.connected,
        "second pooled pane reusing an active Transport Session must immediately transition to connected = true"
    );
    assert_ne!(
        second_summary.title, "connecting...",
        "second pooled pane must transition title out of connecting..."
    );

    // Verify workspace has 2 new SSH Tabs (plus initial loopback Tab = 3 Tabs / 3 total Panes,
    // with 1 visible Pane in the active Tab), backed by strictly ONE Transport Session and ONE SSH auth!
    assert_eq!(state.workspace_layout.tabs.len(), 3);
    assert_eq!(state.workspace_layout.all_pane_ids().len(), 3);
    assert_eq!(state.workspace_layout.visible_pane_ids().len(), 1);
    assert_eq!(host.active_pooled_transport_count(), 1);
    assert_eq!(
        metrics.new_client_count.load(Ordering::SeqCst),
        1,
        "must reuse single TCP/SSH2 Transport Session"
    );
    assert_eq!(
        metrics.auth_count.load(Ordering::SeqCst),
        1,
        "opening the same Host twice via Cmd/Ctrl+K must trigger SSH authentication strictly ONCE"
    );
    assert_eq!(
        metrics.channel_open_count.load(Ordering::SeqCst),
        2,
        "must open 2 independent multiplexed PTY Channels"
    );

    // 3. Create a brand-new Host via HostExplorerAction -> debounced async persist saves encrypted
    //    Vault & `~/.ssh/config.d/vard.conf`, while NEVER touching original `~/.ssh/config`!
    state.push_input(TickInput::HostExplorer(HostExplorerAction::SaveHostDraft(
        Box::new(HostDraft {
            host_id: None,
            alias: "staging-web".to_owned(),
            label: Some("Staging Web".to_owned()),
            hostname: "10.40.0.15".to_owned(),
            port: Some(2200),
            user: Some("deploy".to_owned()),
            environment: Environment::Staging,
            group_id: None,
            tags: vec!["web".to_owned()],
            jump_chain: Some(vec!["bastion-stg".to_owned()]),
            auth_mode: app_kernel::HostAuthMode::Password,
            identity_file: None,
            password: Some(RedactedString::new("top-secret-password")),
            passphrase: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
        }),
    )));
    now += 0.1;
    run_tick(&mut state, &mut host, &frame(now));

    // Advance past 500ms Persist debounce window and wait for background atomic PersistWorker.
    now += 0.6;
    run_tick(&mut state, &mut host, &frame(now));
    let mut vault_saved = false;
    let mut vard_conf_saved = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        now += 0.05;
        run_tick(&mut state, &mut host, &frame(now));
        for ev in host.drain_events_for_test() {
            match ev {
                AppEvent::VaultPersisted => vault_saved = true,
                AppEvent::VardSshConfigPersisted { .. } => vard_conf_saved = true,
                _ => {}
            }
        }
        if vault_saved && vard_conf_saved {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        vault_saved,
        "expected debounced encrypted Vault persistence"
    );
    assert!(
        vard_conf_saved,
        "expected managed ~/.ssh/config.d/vard.conf export"
    );

    // Red Line #7 & ADR-0002: `~/.ssh/config` MUST remain byte-for-byte identical, and managed
    // `config.d/vard.conf` must contain `staging-web` with ZERO plaintext secrets!
    let ssh_config_after = fs::read_to_string(&ssh_config_path).expect("read ~/.ssh/config");
    assert_eq!(
        ssh_config_after, original_ssh_config,
        "user ~/.ssh/config MUST NEVER be modified"
    );
    let vard_conf = fs::read_to_string(ssh_dir.join("config.d").join("vard.conf"))
        .expect("read config.d/vard.conf");
    assert!(vard_conf.contains("Host staging-web"));
    assert!(vard_conf.contains("ProxyJump bastion-stg"));
    assert!(
        !vard_conf.contains("top-secret-password"),
        "managed vard.conf must never contain secrets"
    );

    drop(host);
    server_task.abort();
    server_rt.shutdown_background();
}

#[test]
fn inline_proxyjump_hops_use_deterministic_endpoint_host_ids_and_upsert_rejects_duplicate_alias_rename()
 {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_cfg = VaultBootstrapConfig {
        vault_path: tmp.path().join("vault.vard"),
        home_dir,
        secret_store: Arc::new(InMemorySecretStore::new()),
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, vault_cfg);

    // 1. Two hosts with different inline hops at the same position (idx 0) MUST produce distinct
    //    hop HostIds and distinct TransportKeys.
    let id_a = host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "app-via-a".to_owned(),
            label: None,
            hostname: "10.0.1.10".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: Vec::new(),
            jump_chain: Some(vec!["jump@bastion-a.internal:2222".to_owned()]),
            auth_mode: app_kernel::HostAuthMode::Agent,
            identity_file: None,
            password: None,
            passphrase: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
        })
        .expect("create app-via-a");

    let launch_a = host.resolve_host_launch_for_test(id_a).expect("launch a");
    let hop_a_id = launch_a.connect.jump_chain[0].host_id;

    // Change inline hop to bastion-b on the same host -> distinct hop HostId & TransportKey!
    host.upsert_host(HostDraft {
        host_id: Some(id_a),
        alias: "app-via-a".to_owned(),
        label: None,
        hostname: "10.0.1.10".to_owned(),
        port: Some(22),
        user: Some("ops".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        tags: Vec::new(),
        jump_chain: Some(vec!["jump@bastion-b.internal:2222".to_owned()]),
        auth_mode: app_kernel::HostAuthMode::Agent,
        identity_file: None,
        password: None,
        passphrase: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
    })
    .expect("update jump hop");

    let launch_b = host.resolve_host_launch_for_test(id_a).expect("launch b");
    let hop_b_id = launch_b.connect.jump_chain[0].host_id;
    assert_ne!(
        hop_a_id, hop_b_id,
        "distinct inline ProxyJump hops must produce distinct synthetic HostIds"
    );
    assert_ne!(
        launch_a.connect.transport_key(),
        launch_b.connect.transport_key(),
        "changing inline ProxyJump hop must differentiate TransportKey"
    );

    // 2. Duplicate inline hops (`bastion-dup, bastion-dup`) produce identical HostId -> rejected by SessionPool!
    let id_dup = host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "app-dup-hop".to_owned(),
            label: None,
            hostname: "10.0.1.20".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Dev,
            group_id: None,
            tags: Vec::new(),
            jump_chain: Some(vec![
                "jump@bastion-dup:22".to_owned(),
                "jump@bastion-dup:22".to_owned(),
            ]),
            auth_mode: app_kernel::HostAuthMode::Agent,
            identity_file: None,
            password: None,
            passphrase: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
        })
        .expect("create dup hop host");
    let launch_dup = host
        .resolve_host_launch_for_test(id_dup)
        .expect("launch dup");
    assert_eq!(
        launch_dup.connect.jump_chain[0].host_id, launch_dup.connect.jump_chain[1].host_id,
        "identical inline hops must hash to identical HostId so cycle/duplicate validation catches them"
    );

    // 3. Renaming `app-dup-hop` to existing alias `app-via-a` must be rejected!
    let dup_err = host
        .upsert_host(HostDraft {
            host_id: Some(id_dup),
            alias: "app-via-a".to_owned(),
            label: None,
            hostname: "10.0.1.20".to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: Environment::Dev,
            group_id: None,
            tags: Vec::new(),
            jump_chain: None,
            auth_mode: app_kernel::HostAuthMode::Agent,
            identity_file: None,
            password: None,
            passphrase: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
        })
        .expect_err("renaming to an existing Vault alias must be rejected");
    assert!(
        dup_err.contains("已存在"),
        "expected Chinese duplicate alias error, got: {dup_err}"
    );
}

#[test]
fn host_auth_modes_resolve_password_prompt_key_and_preserve_saved_password() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_cfg = VaultBootstrapConfig {
        vault_path: tmp.path().join("vault.vard"),
        home_dir,
        secret_store: Arc::new(InMemorySecretStore::new()),
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, vault_cfg);

    // 1. Password auth saves encrypted password & resolves SshAuthMethod::Password.
    let pw_id = host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "pw-srv".to_owned(),
            label: Some("Password Server".to_owned()),
            hostname: "10.0.5.1".to_owned(),
            port: Some(22),
            user: Some("root".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: Vec::new(),
            jump_chain: None,
            auth_mode: app_kernel::HostAuthMode::Password,
            identity_file: None,
            password: Some(RedactedString::new("my-ssh-pass-123")),
            passphrase: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
        })
        .expect("create pw-srv");

    let summary = host
        .host_summaries()
        .into_iter()
        .find(|h| h.host_id == pw_id)
        .expect("summary");
    assert_eq!(summary.auth_mode, app_kernel::HostAuthMode::Password);
    assert!(summary.has_saved_password);

    let launch_pw = host.resolve_host_launch_for_test(pw_id).expect("launch pw");
    assert_eq!(
        launch_pw.connect.auth,
        ssh_core::SshAuthMethod::Password("my-ssh-pass-123".to_owned())
    );

    // Editing another field with `password: None` preserves the existing saved password.
    host.upsert_host(HostDraft {
        host_id: Some(pw_id),
        alias: "pw-srv".to_owned(),
        label: Some("Password Server Updated".to_owned()),
        hostname: "10.0.5.1".to_owned(),
        port: Some(2222),
        user: Some("root".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        tags: Vec::new(),
        jump_chain: None,
        auth_mode: app_kernel::HostAuthMode::Password,
        identity_file: None,
        password: None,
        passphrase: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
    })
    .expect("update pw-srv");
    let launch_pw2 = host
        .resolve_host_launch_for_test(pw_id)
        .expect("launch pw2");
    assert_eq!(
        launch_pw2.connect.auth,
        ssh_core::SshAuthMethod::Password("my-ssh-pass-123".to_owned())
    );

    // 2. PasswordPrompt resolves SshAuthMethod::PasswordPrompt and clears saved password.
    let prompt_id = host
        .upsert_host(HostDraft {
            host_id: None,
            alias: "prompt-srv".to_owned(),
            label: None,
            hostname: "10.0.5.2".to_owned(),
            port: Some(22),
            user: Some("admin".to_owned()),
            environment: Environment::Staging,
            group_id: None,
            tags: Vec::new(),
            jump_chain: None,
            auth_mode: app_kernel::HostAuthMode::PasswordPrompt,
            identity_file: None,
            password: None,
            passphrase: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
        })
        .expect("create prompt-srv");
    let launch_prompt = host
        .resolve_host_launch_for_test(prompt_id)
        .expect("launch prompt");
    assert_eq!(
        launch_prompt.connect.auth,
        ssh_core::SshAuthMethod::PasswordPrompt
    );
}
