use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    ChallengeId, Environment, GroupId, HostAuthMode, HostId, OpenHostTarget, VaultHost,
};
use feature_host_explorer::{
    HOST_EDITOR_ADVANCED_BODY_KEY, HOST_EDITOR_ADVANCED_TOGGLE_KEY, HOST_EDITOR_AUTH_AGENT_BTN_KEY,
    HOST_EDITOR_AUTH_PASSWORD_BTN_KEY, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY,
    HOST_EDITOR_AUTH_PROMPT_BTN_KEY, HOST_EDITOR_AUTH_ROW_KEY, HOST_EDITOR_AUTO_EXPECT_TOGGLE_KEY,
    HOST_EDITOR_AUTO_TMUX_FIELD_KEY, HOST_EDITOR_EXPORT_TOGGLE_KEY,
    HOST_EDITOR_FORWARD_AGENT_TOGGLE_KEY, HOST_EDITOR_GROUP_ROW_KEY,
    HOST_EDITOR_IDENTITY_FIELD_KEY, HOST_EDITOR_KEY_CLEAR_BTN_KEY,
    HOST_EDITOR_KEY_PATH_DISPLAY_KEY, HOST_EDITOR_KEY_PICKER_BTN_KEY, HOST_EDITOR_PANEL_KEY,
    HOST_EDITOR_STRICT_DANGER_TOGGLE_KEY, HOST_EDITOR_TOTP_CLEAR_BTN_KEY,
    HOST_EDITOR_TOTP_ERROR_KEY, HOST_EDITOR_TOTP_FIELD_KEY, HOST_EDITOR_TOTP_PREVIEW_KEY,
    HOST_GROUP_EDITOR_PANEL_KEY, HOST_SIDEBAR_NEW_GROUP_BTN_KEY, HOST_SIDEBAR_NEW_HOST_BTN_KEY,
    HOST_SIDEBAR_ROOT_KEY, HostExplorerAction, QUICK_CONNECT_LIST_KEY, QUICK_CONNECT_PANEL_KEY,
    QUICK_CONNECT_PILL_JUMP_KEY, QUICK_CONNECT_PILL_PROD_KEY, QUICK_CONNECT_QUERY_KEY,
    quick_connect_item_id,
};
use rune::{Env, FileDialogKind, Key, KeyEvent, Mods, Runtime};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, start_stream};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{AuthChallenge, AuthChallengeKind};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinSet;
use vard_desktop::ui_overlays::CONTEXT_MENU_KEY;
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{
    DesktopApp, VARD_CONF_EXPORT_TOGGLE_KEY, VARD_CONF_INCLUDE_BANNER_KEY, VAULT_LOCK_BUTTON_KEY,
    VAULT_TRIGGER_BUTTON_KEY, on_key, view,
};
use vault_core::{
    Argon2Params, HostGroup, InMemorySecretStore, SecretString, VaultHostEntry, VaultSession,
};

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

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let (x, y) = rt
        .find(key)
        .unwrap_or_else(|| panic!("expected clickable element `{key}`"));
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    *t += 1.0 / 60.0;
    rt.frame(*t);
    // Run the subsequent frame tick so Phase 2 (`Derive`) projects mutations made during Phase 3 (`React`).
    if rt.state.app_state.needs_derive() {
        *t += 1.0 / 60.0;
        let tick_t = *t;
        rt.update(|app, _tx| {
            app.step_tick_for_test(tick_t);
        });
        rt.frame(*t);
    }
}

#[test]
fn headless_sidebar_virtual_rows_and_cmdk_popup_list_render_within_bounds_without_overflow() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    fs::write(
        ssh_dir.join("config"),
        "Host legacy-ssh\n  HostName 10.90.0.1\n  User ubuntu\n",
    )
    .expect("write ssh config");

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        data.groups.push(HostGroup {
            id: GroupId(1),
            name: "Production".to_owned(),
            parent_id: None,
        });
        data.groups.push(HostGroup {
            id: GroupId(2),
            name: "EU-West".to_owned(),
            parent_id: Some(GroupId(1)),
        });
        // Populate 24 Vault hosts to verify virtualized `Sidebar::virtual_rows` handles overflow cleanly.
        for i in 1..=24u64 {
            data.hosts.push(VaultHostEntry {
                id: HostId(i),
                alias: format!("srv-{i:02}"),
                label: Some(if i <= 4 {
                    format!("Prod API {i:02}")
                } else {
                    format!("Dev Worker {i:02}")
                }),
                hostname: format!("10.10.0.{i}"),
                port: Some(22),
                user: Some("ops".to_owned()),
                environment: if i <= 4 {
                    Environment::Prod
                } else {
                    Environment::Dev
                },
                // Keep 2 ungrouped Vault hosts at top (so flat ungrouped hosts, nested groups, and
                // virtualized overflow rows are all exercised cleanly).
                group_id: if i <= 22 { Some(GroupId(2)) } else { None },
                tags: vec!["fleet".to_owned()],
                jump_chain: if i <= 2 {
                    Some(vec!["bastion-eu".to_owned()])
                } else {
                    None
                },
                auth_mode: None,
                identity_file: None,
                certificate_file: None,
                fido2_application: None,
                fido2_require_pin: false,
                password: None,
                passphrase: None,
                totp_secret: None,
                forward_agent: None,
                export_to_ssh_config: true,
                strict_danger_guard: false,
                auto_expect: false,
                auto_tmux_session: None,
                tmux_control_mode: false,
                proxy: None,
                auto_record_session: None,
            });
        }
        session.save().expect("save vault");
    }

    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Sidebar virtual list renders ungrouped Vault Hosts flat above groups (no "Vault 主机"
    //    section header) and shows closed/open folder state icons on user groups.
    assert_within_window(&rt, "vard-root", win_w, win_h);
    let sidebar_rect = assert_within_window(&rt, HOST_SIDEBAR_ROOT_KEY, win_w, win_h);
    assert!(
        sidebar_rect[2] >= 170.0 && sidebar_rect[2] <= 370.0,
        "sidebar width out of expected range: {sidebar_rect:?}"
    );
    assert!(
        rt.presented("host-tree-section-vault").is_none(),
        "ungrouped Vault hosts must not render a synthetic Vault section header"
    );
    let ungrouped_rect = assert_within_window(&rt, "host-tree-host-23", win_w, win_h);
    let group1_rect = assert_within_window(&rt, "host-tree-group-1", win_w, win_h);
    assert!(
        ungrouped_rect[1] < group1_rect[1],
        "ungrouped Vault Host must appear above user groups: ungrouped={ungrouped_rect:?}, group1={group1_rect:?}"
    );
    assert_within_window(&rt, "host-tree-group-icon-1-open", win_w, win_h);
    assert_within_window(&rt, "host-tree-group-2", win_w, win_h);
    assert_within_window(&rt, "host-tree-group-icon-2-open", win_w, win_h);
    // Inside Group 2, hosts sort by label ("Dev Worker 05" precedes "Prod API 01").
    assert_within_window(&rt, "host-tree-host-5", win_w, win_h);

    // Toggle Group 1 collapsed -> switches from open folder icon to closed folder icon and hides child rows.
    click_key(&mut rt, "host-tree-group-1", &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, "host-tree-group-icon-1-closed", win_w, win_h);
    assert!(rt.presented("host-tree-group-icon-1-open").is_none());
    assert!(rt.presented("host-tree-group-2").is_none());
    // With Group 1 collapsed, `~/.ssh/config (只读)` section is also visible cleanly below.
    assert_within_window(&rt, "host-tree-section-ssh-ro", win_w, win_h);

    // Toggle Group 1 expanded again -> switches back to open folder icon.
    click_key(&mut rt, "host-tree-group-1", &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, "host-tree-group-icon-1-open", win_w, win_h);
    assert_within_window(&rt, "host-tree-group-2", win_w, win_h);

    // 2. Press Ctrl+K while terminal Pane is focused -> opens Cmd/Ctrl+K Quick Connect PopupList
    //    strictly within window bounds without overflow.
    rt.key(KeyEvent {
        key: Key::Text("k".to_owned()),
        mods: Mods {
            ctrl: true,
            ..Mods::NONE
        },
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert!(rt.state.app_state.host_explorer.is_quick_connect_open());
    assert_within_window(&rt, QUICK_CONNECT_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, QUICK_CONNECT_QUERY_KEY, win_w, win_h);
    assert_within_window(&rt, QUICK_CONNECT_PILL_PROD_KEY, win_w, win_h);
    assert_within_window(&rt, QUICK_CONNECT_PILL_JUMP_KEY, win_w, win_h);
    assert!(
        rt.elements().iter().any(|e| e
            .key
            .as_deref()
            .is_some_and(|k| k.starts_with(QUICK_CONNECT_LIST_KEY))),
        "expected PopupList option elements mounted in Quick Connect panel"
    );

    // 3. Click `#prod` and `@jump` filter pills -> narrows live matches to the 2 prod jump hosts.
    click_key(&mut rt, QUICK_CONNECT_PILL_PROD_KEY, &mut t);
    click_key(&mut rt, QUICK_CONNECT_PILL_JUMP_KEY, &mut t);
    assert_eq!(
        rt.state
            .app_state
            .host_explorer
            .quick_connect_matches()
            .len(),
        2
    );
    assert_within_window(&rt, QUICK_CONNECT_PANEL_KEY, win_w, win_h);

    // 4. Press Escape -> closes Quick Connect cleanly.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(!rt.state.app_state.host_explorer.is_quick_connect_open());
    assert!(rt.presented(QUICK_CONNECT_PANEL_KEY).is_none());

    // 5. Click `+ Host` -> opens Host Editor modal strictly within window bounds, starting in
    //    Password auth mode with switcher to PrivateKey (IdentityFile + Passphrase), Prompt, Agent.
    click_key(&mut rt, HOST_SIDEBAR_NEW_HOST_BTN_KEY, &mut t);
    assert!(rt.state.app_state.host_explorer.is_editor_open());
    assert_within_window(&rt, HOST_EDITOR_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_ROW_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_PASSWORD_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_PROMPT_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_AUTH_AGENT_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, "host-editor-field-Password", win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_GROUP_ROW_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_EXPORT_TOGGLE_KEY, win_w, win_h);

    // Switch auth mode to PrivateKey -> IdentityFile & Passphrase fields render cleanly within bounds.
    click_key(&mut rt, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, &mut t);
    assert_within_window(&rt, "host-editor-field-IdentityFile", win_w, win_h);
    assert_within_window(&rt, "host-editor-field-Passphrase", win_w, win_h);

    // Close Host Editor via Escape.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert!(!rt.state.app_state.host_explorer.is_editor_open());

    // 6. Click `+ Grp` -> opens Group Editor modal strictly within bounds.
    click_key(&mut rt, HOST_SIDEBAR_NEW_GROUP_BTN_KEY, &mut t);
    assert!(rt.state.app_state.host_explorer.is_group_editor_open());
    assert_within_window(&rt, HOST_GROUP_EDITOR_PANEL_KEY, win_w, win_h);
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 7. AuthDialog resolves host label from `challenge.host_id` (NOT focused Pane's `local-dev`)!
    let (tx_reply, _rx_reply) = oneshot::channel();
    rt.update(|app, _tx| {
        app.app_state.auth_dialog.enqueue(AuthChallenge {
            id: ChallengeId(99),
            host_id: HostId(2),
            kind: AuthChallengeKind::HostKeyTofu {
                fingerprint: "SHA256:test-bastion-fp".to_owned(),
            },
            reply: tx_reply,
        });
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    let tree_text = format!("{:?}", rt.elements());
    assert!(
        tree_text.contains("Prod API 02"),
        "AuthDialog must resolve host label from challenge.host_id (Prod API 02), not focused Pane"
    );
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    // 8. Open top-right Vault popover, click `vard.conf` opt-in toggle -> enables export
    //    without rendering a top guidance banner and without modifying `~/.ssh/config`.
    assert_within_window(&rt, VAULT_TRIGGER_BUTTON_KEY, win_w, win_h);
    click_key(&mut rt, VAULT_TRIGGER_BUTTON_KEY, &mut t);
    assert_within_window(&rt, VARD_CONF_EXPORT_TOGGLE_KEY, win_w, win_h);
    click_key(&mut rt, VARD_CONF_EXPORT_TOGGLE_KEY, &mut t);
    assert!(rt.state.app_state.vault_status.managed_export_enabled);
    assert!(
        rt.presented(VARD_CONF_INCLUDE_BANNER_KEY).is_none(),
        "enabling vard.conf export must NOT render a top guidance banner"
    );

    // 9. Click `Lock Vault` inside Vault popover -> locks Vault and shows vault-lock-screen cleanly.
    assert_within_window(&rt, VAULT_LOCK_BUTTON_KEY, win_w, win_h);
    click_key(&mut rt, VAULT_LOCK_BUTTON_KEY, &mut t);
    assert!(!rt.state.app_state.vault_status.lock_state.is_unlocked());
    assert_within_window(&rt, "vault-lock-screen", win_w, win_h);
}

#[derive(Default)]
struct PoolTestMetrics {
    auth_by_user: Mutex<HashMap<String, usize>>,
    pty_channels: AtomicUsize,
}

struct PoolTestHandler {
    metrics: Arc<PoolTestMetrics>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Handler for PoolTestHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if password == "test-pass" {
            let mut map = self.metrics.auth_by_user.lock().await;
            *map.entry(user.to_owned()).or_insert(0) += 1;
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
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
        self.metrics.pty_channels.fetch_add(1, Ordering::SeqCst);
        session.channel_success(channel)?;
        Ok(())
    }
}

struct MiniLoopbackSshServer {
    addr: std::net::SocketAddr,
    host_key: PrivateKey,
    metrics: Arc<PoolTestMetrics>,
    stop_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl MiniLoopbackSshServer {
    fn start(rt: &tokio::runtime::Runtime) -> Self {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
        let metrics = Arc::new(PoolTestMetrics::default());
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key.clone()],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let metrics_clone = Arc::clone(&metrics);
        let (addr, stop_tx, task) = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback ssh server");
            let addr = listener.local_addr().expect("local addr");
            let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut stop_rx => break,
                        Some(_) = conns.join_next(), if !conns.is_empty() => {}
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, _)) => {
                                    let cfg = Arc::clone(&cfg);
                                    let handler = PoolTestHandler {
                                        metrics: Arc::clone(&metrics_clone),
                                        channels: Arc::new(Mutex::new(HashMap::new())),
                                    };
                                    conns.spawn(async move {
                                        if let Ok((_handle, fut)) = start_stream(cfg, stream, handler).await {
                                            let _ = fut.await;
                                        }
                                    });
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                drop(listener);
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            });
            (addr, stop_tx, task)
        });
        Self {
            addr,
            host_key,
            metrics,
            stop_tx: Some(stop_tx),
            task,
        }
    }

    fn stop(mut self, rt: &tokio::runtime::Runtime) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        let _ = rt.block_on(self.task);
    }
}

fn double_click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let (x, y) = rt
        .find(key)
        .unwrap_or_else(|| panic!("expected double-clickable element `{key}`"));
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    *t += 0.05;
    rt.frame(0.05);

    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    *t += 1.0 / 60.0;
    rt.frame(1.0 / 60.0);

    if rt.state.app_state.needs_derive() {
        *t += 1.0 / 60.0;
        let tick_t = *t;
        rt.update(|app, _tx| {
            app.step_tick_for_test(tick_t);
        });
        rt.frame(1.0 / 60.0);
    }
}

fn single_click_after_double_click_gap(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    *t += 0.6;
    rt.frame(0.6);
    let (x, y) = rt
        .find(key)
        .unwrap_or_else(|| panic!("expected clickable element `{key}`"));
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    *t += 1.0 / 60.0;
    rt.frame(1.0 / 60.0);
    if rt.state.app_state.needs_derive() {
        *t += 1.0 / 60.0;
        let tick_t = *t;
        rt.update(|app, _tx| {
            app.step_tick_for_test(tick_t);
        });
        rt.frame(1.0 / 60.0);
    }
}

fn build_two_host_vault_config(
    tmp: &TempDir,
    server: &MiniLoopbackSshServer,
) -> VaultBootstrapConfig {
    let home_dir = tmp.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    ssh_core::known_hosts::append_known_host(
        "127.0.0.1",
        server.addr.port(),
        server.host_key.public_key(),
        &ssh_dir.join("known_hosts"),
    )
    .expect("write known_hosts");

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        data.hosts.push(VaultHostEntry {
            id: HostId(1),
            alias: "alpha-prod".to_owned(),
            label: Some("Alpha Prod".to_owned()),
            hostname: "127.0.0.1".to_owned(),
            port: Some(server.addr.port()),
            user: Some("alpha".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: Vec::new(),
            jump_chain: None,
            auth_mode: Some(HostAuthMode::Password),
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: Some(SecretString::new("test-pass")),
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
        data.hosts.push(VaultHostEntry {
            id: HostId(2),
            alias: "beta-dev".to_owned(),
            label: Some("Beta Dev".to_owned()),
            hostname: "127.0.0.1".to_owned(),
            port: Some(server.addr.port()),
            user: Some("beta".to_owned()),
            environment: Environment::Dev,
            group_id: None,
            tags: Vec::new(),
            jump_chain: None,
            auth_mode: Some(HostAuthMode::Password),
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: Some(SecretString::new("test-pass")),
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

    VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    }
}

fn wait_for_pty_channels(
    rt: &mut Runtime<DesktopApp>,
    metrics: &PoolTestMetrics,
    expected: usize,
    t: &mut f64,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        *t += 1.0 / 60.0;
        let tick_t = *t;
        rt.update(|app, _tx| {
            app.step_tick_for_test(tick_t);
        });
        rt.frame(1.0 / 60.0);
        if metrics.pty_channels.load(Ordering::SeqCst) >= expected {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!(
        "timed out waiting for {expected} PTY channels; observed {} (tabs={}, auth_dialog_open={}, last_error={:?})",
        metrics.pty_channels.load(Ordering::SeqCst),
        rt.state.app_state.workspace_layout.tabs.len(),
        rt.state.app_state.auth_dialog.is_open(),
        rt.state.app_state.last_transport_error,
    );
}

#[test]
fn headless_sidebar_single_click_selects_or_cycles_open_tabs_and_double_click_opens_pooled_new_tab()
{
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");
    let server = MiniLoopbackSshServer::start(&server_rt);
    let tmp = TempDir::new().expect("tempdir");
    let cfg = build_two_host_vault_config(&tmp, &server);

    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_workspace_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert!(rt.state.app_state.shell_ui.launch_mode);
    assert!(rt.state.app_state.workspace_layout.tabs.is_empty());

    // 1. Single-clicking an unopened Host selects/highlights it without creating a Tab,
    //    splitting a Pane, or dialing a Transport Session.
    single_click_after_double_click_gap(&mut rt, "host-tree-host-1", &mut t);
    assert_eq!(
        rt.state.app_state.host_explorer.selected_host_id(),
        Some(HostId(1))
    );
    assert!(
        rt.state.app_state.workspace_layout.tabs.is_empty(),
        "single-clicking an unopened Host must not create a Tab"
    );
    assert!(rt.state.app_state.shell_ui.launch_mode);
    assert_eq!(server.metrics.pty_channels.load(Ordering::SeqCst), 0);

    // 2. Double-clicking Alpha Prod opens Tab 1 and exits Launch mode.
    t += 0.6;
    rt.frame(0.6);
    double_click_key(&mut rt, "host-tree-host-1", &mut t);
    wait_for_pty_channels(&mut rt, &server.metrics, 1, &mut t);
    assert!(!rt.state.app_state.shell_ui.launch_mode);
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 1);
    let tab_alpha_1 = rt.state.app_state.active_tab_id();
    let pane_alpha_1 = rt.state.app_state.focused_pane_id().expect("pane alpha 1");

    // 3. Double-clicking a different Host (Beta Dev) opens a brand-new Tab 2 (never splits Tab 1).
    t += 0.6;
    rt.frame(0.6);
    double_click_key(&mut rt, "host-tree-host-2", &mut t);
    wait_for_pty_channels(&mut rt, &server.metrics, 2, &mut t);
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 2);
    assert_eq!(
        rt.state.app_state.workspace_layout.tabs[0].pane_ids().len(),
        1,
        "double-clicking another Host must open a new Tab instead of splitting Tab 1"
    );
    let tab_beta = rt.state.app_state.active_tab_id();
    let pane_beta = rt.state.app_state.focused_pane_id().expect("pane beta");
    assert_ne!(tab_beta, tab_alpha_1);

    // 4. Double-clicking an already-open Host (Alpha Prod) opens a brand-new Tab 3 and reuses
    //    the pooled Transport Session without re-authenticating!
    t += 0.6;
    rt.frame(0.6);
    double_click_key(&mut rt, "host-tree-host-1", &mut t);
    wait_for_pty_channels(&mut rt, &server.metrics, 3, &mut t);
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 3);
    let tab_alpha_2 = rt.state.app_state.active_tab_id();
    let pane_alpha_2 = rt.state.app_state.focused_pane_id().expect("pane alpha 2");
    assert_ne!(tab_alpha_2, tab_alpha_1);
    assert_ne!(tab_alpha_2, tab_beta);
    let alpha_auths = server_rt.block_on(async {
        server
            .metrics
            .auth_by_user
            .lock()
            .await
            .get("alpha")
            .copied()
            .unwrap_or(0)
    });
    assert_eq!(
        alpha_auths, 1,
        "second Tab for Alpha Prod must reuse the pooled Transport Session without re-authenticating"
    );

    // Also add a split Pane for Alpha Prod inside Tab 3 so Alpha Prod has 3 open Panes across 2 Tabs:
    // DFS order across workspace: [pane_alpha_1 (Tab 1), pane_alpha_2 (Tab 3 left), pane_alpha_3 (Tab 3 right)].
    rt.update(|app, _tx| {
        app.app_state
            .push_input(vard_desktop::tick::TickInput::Command(
                app_kernel::AppCommand::OpenHostPane {
                    host_id: HostId(1),
                    target: OpenHostTarget::CurrentTabSplit,
                },
            ));
    });
    wait_for_pty_channels(&mut rt, &server.metrics, 4, &mut t);
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 3);
    let pane_alpha_3 = rt.state.app_state.focused_pane_id().expect("pane alpha 3");
    assert_ne!(pane_alpha_3, pane_alpha_2);

    // 5. Single-clicking Beta Dev switches directly to Tab 2 and focuses pane_beta.
    single_click_after_double_click_gap(&mut rt, "host-tree-host-2", &mut t);
    assert_eq!(rt.state.app_state.active_tab_id(), tab_beta);
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(pane_beta));
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 3);

    // 6. Repeated single-clicks on Alpha Prod cycle deterministically through every open
    //    matching Pane/Tab in workspace DFS order without spawning new Tabs/Panes:
    //    pane_alpha_1 (Tab 1) -> pane_alpha_2 (Tab 3) -> pane_alpha_3 (Tab 3) -> pane_alpha_1 (Tab 1).
    single_click_after_double_click_gap(&mut rt, "host-tree-host-1", &mut t);
    assert_eq!(rt.state.app_state.active_tab_id(), tab_alpha_1);
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(pane_alpha_1));

    single_click_after_double_click_gap(&mut rt, "host-tree-host-1", &mut t);
    assert_eq!(rt.state.app_state.active_tab_id(), tab_alpha_2);
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(pane_alpha_2));

    single_click_after_double_click_gap(&mut rt, "host-tree-host-1", &mut t);
    assert_eq!(rt.state.app_state.active_tab_id(), tab_alpha_2);
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(pane_alpha_3));

    single_click_after_double_click_gap(&mut rt, "host-tree-host-1", &mut t);
    assert_eq!(rt.state.app_state.active_tab_id(), tab_alpha_1);
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(pane_alpha_1));
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 3);
    assert_eq!(server.metrics.pty_channels.load(Ordering::SeqCst), 4);

    // 7. When Launch mode is shown while Tabs are open in the background, single-clicking an
    //    already-open Host exits Launch mode and switches to its first matching Tab/Pane.
    single_click_after_double_click_gap(&mut rt, "host-tree-host-1", &mut t); // currently on pane_alpha_2 (Tab 3)
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(pane_alpha_2));
    rt.update(|app, _tx| {
        app.app_state.shell_ui.launch_mode = true;
    });
    single_click_after_double_click_gap(&mut rt, "host-tree-host-1", &mut t);
    assert!(!rt.state.app_state.shell_ui.launch_mode);
    assert_eq!(rt.state.app_state.active_tab_id(), tab_alpha_1);
    assert_eq!(rt.state.app_state.focused_pane_id(), Some(pane_alpha_1));

    drop(rt);
    server.stop(&server_rt);
}

#[test]
fn headless_quick_connect_defaults_to_new_tab_shift_enter_splits_and_footer_hints_match() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");
    let server = MiniLoopbackSshServer::start(&server_rt);
    let tmp = TempDir::new().expect("tempdir");
    let cfg = build_two_host_vault_config(&tmp, &server);

    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_workspace_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Open Quick Connect via Ctrl+K and verify footer shortcut hints accurately describe
    //    Enter (new Tab) vs Shift+Enter (split).
    rt.key(KeyEvent {
        key: Key::Text("k".to_owned()),
        mods: Mods {
            ctrl: true,
            ..Mods::NONE
        },
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert!(rt.state.app_state.host_explorer.is_quick_connect_open());
    assert_within_window(&rt, "quick-connect-footer", win_w, win_h);
    let tree_text = format!("{:?}", rt.elements());
    assert!(
        tree_text.contains("新标签打开") && tree_text.contains("分屏打开"),
        "Quick Connect footer must describe Enter (新标签打开) and Shift+Enter (分屏打开)"
    );

    // 2. Pressing Enter opens the active match (Alpha Prod) in a new Tab 1.
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    wait_for_pty_channels(&mut rt, &server.metrics, 1, &mut t);
    assert!(!rt.state.app_state.host_explorer.is_quick_connect_open());
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 1);
    let tab_1 = rt.state.app_state.active_tab_id();

    // 3. Re-open Quick Connect and click Beta Dev in the PopupList -> opens a brand-new Tab 2
    //    (does NOT split Tab 1!).
    rt.key(KeyEvent {
        key: Key::Text("k".to_owned()),
        mods: Mods {
            ctrl: true,
            ..Mods::NONE
        },
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    let beta_option_key = format!(
        "{QUICK_CONNECT_LIST_KEY}-option-{}",
        quick_connect_item_id(HostId(2))
    );
    click_key(&mut rt, &beta_option_key, &mut t);
    wait_for_pty_channels(&mut rt, &server.metrics, 2, &mut t);
    assert!(!rt.state.app_state.host_explorer.is_quick_connect_open());
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 2);
    assert_eq!(
        rt.state.app_state.workspace_layout.tabs[0].pane_ids().len(),
        1
    );
    let tab_2 = rt.state.app_state.active_tab_id();
    assert_ne!(tab_2, tab_1);

    // 4. Re-open Quick Connect and press Shift+Enter -> splits active Tab 2 (Tab count stays 2,
    //    Tab 2 now holds 2 Panes).
    rt.key(KeyEvent {
        key: Key::Text("k".to_owned()),
        mods: Mods {
            ctrl: true,
            ..Mods::NONE
        },
    });
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods {
            shift: true,
            ..Mods::NONE
        },
    });
    wait_for_pty_channels(&mut rt, &server.metrics, 3, &mut t);
    assert!(!rt.state.app_state.host_explorer.is_quick_connect_open());
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 2);
    assert_eq!(rt.state.app_state.active_tab_id(), tab_2);
    assert_eq!(
        rt.state.app_state.workspace_layout.tabs[1].pane_ids().len(),
        2
    );

    // 5. Right-clicking a sidebar Host still offers both "在新标签页连接" and "在分屏窗格打开".
    let (hx, hy) = rt
        .find("host-tree-host-1")
        .expect("sidebar host row for context menu");
    rt.pointer_move(hx, hy);
    rt.secondary_down(hx, hy);
    rt.secondary_up(hx, hy);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, CONTEXT_MENU_KEY, win_w, win_h);
    let menu_text = format!("{:?}", rt.elements());
    assert!(
        menu_text.contains("在新标签页连接") && menu_text.contains("在分屏窗格打开"),
        "sidebar context menu must keep both new-Tab and split-Pane actions"
    );

    drop(rt);
    server.stop(&server_rt);
}

fn assert_no_encryption_footer_hint(rt: &Runtime<DesktopApp>, mode_label: &str) {
    let has_hint = rt.elements().iter().any(|e| {
        e.text
            .as_deref()
            .is_some_and(|s| s.contains("AES-256-GCM") || s.contains("Keyring DEK"))
    });
    assert!(
        !has_hint,
        "Host Editor footer must not render `AES-256-GCM · Keyring DEK` in {mode_label} mode"
    );
}

#[test]
fn headless_host_editor_private_key_picker_sets_clears_persists_and_cleans_footer() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    fs::write(
        ssh_dir.join("config"),
        "Host legacy-ro\n  HostName 10.90.0.10\n  User ubuntu\n",
    )
    .expect("write ssh config");
    let key_path = ssh_dir.join("id_ed25519");
    fs::write(&key_path, "dummy-private-key").expect("write dummy key");
    let key_path_str = key_path.to_string_lossy().into_owned();

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir: home_dir.clone(),
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Create mode: open Host Editor, verify footer has no encryption hint.
    click_key(&mut rt, HOST_SIDEBAR_NEW_HOST_BTN_KEY, &mut t);
    assert!(rt.state.app_state.host_explorer.is_editor_open());
    assert_no_encryption_footer_hint(&rt, "create");

    // 2. Switch to PrivateKey auth: read-only path display + picker button render, no clear button yet,
    //    and no editable text input exists inside the IdentityFile field container.
    click_key(&mut rt, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, &mut t);
    assert_within_window(&rt, HOST_EDITOR_IDENTITY_FIELD_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_KEY_PATH_DISPLAY_KEY, win_w, win_h);
    assert_within_window(&rt, HOST_EDITOR_KEY_PICKER_BTN_KEY, win_w, win_h);
    assert!(
        rt.presented(HOST_EDITOR_KEY_CLEAR_BTN_KEY).is_none(),
        "clear button must be hidden when no private-key path is set"
    );

    let editable_input_role = rt
        .elements()
        .iter()
        .find(|e| e.path.contains("host-editor-field-Alias") && e.key.as_deref() == Some("input"))
        .map(|e| e.role)
        .expect("Alias TextInput must render an inner `input` node");
    let has_editable_key_input = rt.elements().iter().any(|e| {
        e.path.contains(HOST_EDITOR_IDENTITY_FIELD_KEY)
            && (e.key.as_deref() == Some("input") || e.role == editable_input_role)
    });
    assert!(
        !has_editable_key_input,
        "IdentityFile field must not render an editable TextInput"
    );

    use feature_host_explorer::{
        HOST_EDITOR_CERT_BADGE_KEY, HOST_EDITOR_CERT_CLEAR_BTN_KEY, HOST_EDITOR_CERT_PICKER_BTN_KEY,
    };
    rt.settle_all();
    t += 0.2;
    rt.frame(t);
    assert_within_window(&rt, HOST_EDITOR_CERT_PICKER_BTN_KEY, win_w, win_h);
    click_key(&mut rt, HOST_EDITOR_CERT_PICKER_BTN_KEY, &mut t);
    let (kind, opts) = rt.file_dialog().expect("certificate file picker");
    assert_eq!(kind, FileDialogKind::Open);
    assert!(!opts.add_to_recent);
    let cert = ssh_dir.join("work-cert.pub");
    let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("CA");
    let user = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("user key");
    let now = ssh_core::current_epoch_secs();
    let mut builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
        &mut rand::rng(),
        user.public_key(),
        now - 60,
        now + 4 * 3600,
    )
    .expect("certificate builder");
    builder.valid_principal("ops-alice").expect("principal");
    let signed = builder.sign(&ca).expect("sign certificate");
    fs::write(&cert, signed.to_openssh().expect("encode certificate")).expect("write certificate");
    rt.resolve_file_dialog(Some(cert.clone()))
        .expect("select user certificate");
    t += 0.1;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.host_explorer.editor().certificate_file,
        cert.to_string_lossy()
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    while rt.presented(HOST_EDITOR_CERT_BADGE_KEY).is_none() && Instant::now() < deadline {
        t += 1.0 / 60.0;
        rt.update(|app, _tx| {
            app.step_tick_for_test(t);
        });
        rt.frame(t);
    }
    rt.settle_all();
    t += 0.2;
    rt.frame(t);
    assert_within_window(&rt, HOST_EDITOR_CERT_BADGE_KEY, win_w, win_h);
    assert!(
        rt.elements()
            .iter()
            .any(|el| el.key.as_deref() == Some(HOST_EDITOR_CERT_BADGE_KEY)
                && el.text.as_deref().is_some_and(|s| s.contains("ops-alice")
                    && s.contains("即将过期")
                    && s.contains("剩余")
                    && s.contains("小时")))
    );
    assert!(rt.elements().iter().any(|el| {
        el.path.contains("host-editor-preview")
            && el
                .text
                .as_deref()
                .is_some_and(|s| s.contains("CertificateFile="))
    }));
    click_key(
        &mut rt,
        feature_host_explorer::HOST_EDITOR_CERT_PATH_DISPLAY_KEY,
        &mut t,
    );
    rt.resolve_file_dialog(None)
        .expect("cancel certificate picker");
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.host_explorer.editor().certificate_file,
        cert.to_string_lossy()
    );
    click_key(&mut rt, HOST_EDITOR_CERT_CLEAR_BTN_KEY, &mut t);
    rt.settle_all();
    t += 0.2;
    rt.frame(t);
    assert!(rt.presented(HOST_EDITOR_CERT_BADGE_KEY).is_none());
    assert!(
        rt.state
            .app_state
            .host_explorer
            .editor()
            .certificate_file
            .is_empty()
    );

    // 3. Click picker button -> opens async Open file dialog defaulting to `~/.ssh` with no extension filters.
    click_key(&mut rt, HOST_EDITOR_KEY_PICKER_BTN_KEY, &mut t);
    {
        let (kind, opts) = rt
            .file_dialog()
            .expect("clicking picker button must request Rune file dialog");
        assert_eq!(kind, FileDialogKind::Open);
        assert_eq!(opts.directory.as_deref(), Some(ssh_dir.as_path()));
        assert!(
            opts.filters.is_empty(),
            "private-key picker must not restrict file extensions so extensionless keys are selectable"
        );
        assert!(
            !opts.add_to_recent,
            "private-key picker must not record SSH keys in OS recent files"
        );
    }

    // Resolve dialog with extensionless OpenSSH key `id_ed25519`.
    rt.resolve_file_dialog(Some(key_path.clone()))
        .expect("resolve open file dialog");
    t += 1.0 / 60.0;
    rt.frame(t);
    if rt.state.app_state.needs_derive() {
        t += 1.0 / 60.0;
        rt.state.step_tick_for_test(t);
        rt.frame(t);
    }

    assert!(rt.file_dialog().is_none());
    assert_eq!(
        rt.state.app_state.host_explorer.editor().identity_file,
        key_path_str
    );
    assert_within_window(&rt, HOST_EDITOR_KEY_CLEAR_BTN_KEY, win_w, win_h);
    assert!(
        rt.elements().iter().any(|e| {
            e.path.contains(HOST_EDITOR_KEY_PATH_DISPLAY_KEY)
                && e.text.as_deref() == Some(key_path_str.as_str())
        }),
        "read-only key path display must show selected key path"
    );
    let expected_preview_flag = format!("-i {key_path_str}");
    assert!(
        rt.elements().iter().any(|e| {
            e.path.contains("host-editor-preview")
                && e.text
                    .as_deref()
                    .is_some_and(|s| s.contains(&expected_preview_flag))
        }),
        "live SSH command preview must include `-i <selected path>`"
    );

    // 4. Clicking the read-only path display also invokes the file dialog; cancelling preserves path.
    click_key(&mut rt, HOST_EDITOR_KEY_PATH_DISPLAY_KEY, &mut t);
    assert!(
        rt.file_dialog().is_some(),
        "clicking read-only path display must also open native file dialog"
    );
    rt.resolve_file_dialog(None).expect("cancel file dialog");
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.host_explorer.editor().identity_file,
        key_path_str,
        "cancelling file dialog must preserve previously selected path"
    );

    // 5. Clicking clear button removes the selected path in create mode without reopening picker.
    click_key(&mut rt, HOST_EDITOR_KEY_CLEAR_BTN_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.file_dialog().is_none(),
        "clicking clear button must not trigger file dialog"
    );
    assert_eq!(rt.state.app_state.host_explorer.editor().identity_file, "");
    assert!(
        rt.presented(HOST_EDITOR_KEY_CLEAR_BTN_KEY).is_none(),
        "clear button must hide once key path is cleared"
    );
    assert!(
        !rt.elements().iter().any(|e| {
            e.path.contains("host-editor-preview")
                && e.text.as_deref().is_some_and(|s| s.contains("-i "))
        }),
        "clearing key path must remove `-i` from live SSH command preview"
    );

    // 6. Pick key again via path display, fill alias & hostname, and save to Vault.
    click_key(&mut rt, HOST_EDITOR_KEY_PATH_DISPLAY_KEY, &mut t);
    rt.resolve_file_dialog(Some(key_path.clone()))
        .expect("resolve open file dialog");
    t += 1.0 / 60.0;
    rt.frame(t);

    rt.update(|app, _tx| {
        let ed = app.app_state.host_explorer.editor_mut();
        ed.alias_edit.replace_text("key-prod-01");
        ed.hostname_edit.replace_text("10.20.30.40");
        ed.sync_strings_from_edits();
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    click_key(&mut rt, "host-editor-save-btn", &mut t);
    assert!(!rt.state.app_state.host_explorer.is_editor_open());

    let saved = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .find(|h| h.alias == "key-prod-01")
        .expect("saved host must exist in Vault");
    assert_eq!(saved.auth_mode, HostAuthMode::PrivateKey);
    assert_eq!(saved.identity_file.as_deref(), Some(key_path_str.as_str()));

    // 7. Edit mode: reopen saved host, verify footer has no encryption hint, clear path, and save.
    let saved_id = saved.host_id;
    t += 1.0 / 60.0;
    rt.update(|app, _tx| {
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::OpenEditHostEditor(saved_id),
            ));
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    assert!(rt.state.app_state.host_explorer.is_editor_open());
    assert_no_encryption_footer_hint(&rt, "edit");
    assert_within_window(&rt, HOST_EDITOR_KEY_CLEAR_BTN_KEY, win_w, win_h);

    click_key(&mut rt, HOST_EDITOR_KEY_CLEAR_BTN_KEY, &mut t);
    assert_eq!(rt.state.app_state.host_explorer.editor().identity_file, "");
    click_key(&mut rt, "host-editor-save-btn", &mut t);
    assert!(!rt.state.app_state.host_explorer.is_editor_open());

    let updated = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .find(|h| h.host_id == saved_id)
        .expect("updated host must still exist in Vault");
    assert_eq!(
        updated.identity_file, None,
        "clearing key path in edit mode and saving must clear identity_file in Vault"
    );

    // 8. Read-only `~/.ssh/config` override mode: verify footer has no encryption hint.
    let ro_id = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .find(|h| h.alias == "legacy-ro")
        .expect("read-only ssh config host must be imported")
        .host_id;
    t += 1.0 / 60.0;
    rt.update(|app, _tx| {
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::OpenEditHostEditor(ro_id),
            ));
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    assert!(rt.state.app_state.host_explorer.is_editor_open());
    assert_no_encryption_footer_hint(&rt, "read-only override");
}

#[test]
fn headless_host_editor_key_picker_falls_back_to_home_dir_when_dot_ssh_missing() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home-no-ssh");
    fs::create_dir_all(&home_dir).expect("create home dir without .ssh");

    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir: home_dir.clone(),
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    click_key(&mut rt, HOST_SIDEBAR_NEW_HOST_BTN_KEY, &mut t);
    click_key(&mut rt, HOST_EDITOR_AUTH_PRIVATE_KEY_BTN_KEY, &mut t);
    click_key(&mut rt, HOST_EDITOR_KEY_PICKER_BTN_KEY, &mut t);

    let (kind, opts) = rt
        .file_dialog()
        .expect("clicking picker button must request Rune file dialog");
    assert_eq!(kind, FileDialogKind::Open);
    assert_eq!(
        opts.directory.as_deref(),
        Some(home_dir.as_path()),
        "when ~/.ssh is absent, file dialog must fall back to user's home directory"
    );
    assert!(opts.filters.is_empty());
}

#[test]
fn headless_host_editor_advanced_options_totp_preview_clear_toggles_and_short_viewport_scroll() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1140.0;
    let win_h = 740.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(cfg),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // 1. Open new Host Editor: "高级选项" header is visible and body starts collapsed.
    click_key(&mut rt, HOST_SIDEBAR_NEW_HOST_BTN_KEY, &mut t);
    assert!(rt.state.app_state.host_explorer.is_editor_open());
    assert_within_window(&rt, HOST_EDITOR_ADVANCED_TOGGLE_KEY, win_w, win_h);
    assert!(
        rt.presented(HOST_EDITOR_ADVANCED_BODY_KEY).is_none(),
        "advanced options body should start collapsed"
    );

    // Verify click_outside = false: clicking top-left scrim does NOT dismiss the Host Editor.
    rt.pointer_move(6.0, 6.0);
    rt.pointer_down(6.0, 6.0);
    rt.pointer_up(6.0, 6.0);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.host_explorer.is_editor_open(),
        "Host Editor must enforce click_outside = false"
    );

    // 2. Expand "高级选项" and verify all controls render cleanly.
    click_key(&mut rt, HOST_EDITOR_ADVANCED_TOGGLE_KEY, &mut t);
    assert!(rt.state.app_state.host_explorer.editor().advanced_expanded);
    assert!(rt.presented(HOST_EDITOR_ADVANCED_BODY_KEY).is_some());
    assert!(rt.presented(HOST_EDITOR_TOTP_FIELD_KEY).is_some());
    assert!(rt.presented(HOST_EDITOR_AUTO_TMUX_FIELD_KEY).is_some());
    assert!(rt.presented(HOST_EDITOR_FORWARD_AGENT_TOGGLE_KEY).is_some());
    assert!(rt.presented(HOST_EDITOR_STRICT_DANGER_TOGGLE_KEY).is_some());
    assert!(rt.presented(HOST_EDITOR_AUTO_EXPECT_TOGGLE_KEY).is_some());

    // 3. Invalid Base32 shows inline error; valid Base32 shows live 6-digit preview + countdown.
    rt.update(|app, _tx| {
        let ed = app.app_state.host_explorer.editor_mut();
        ed.totp_secret_edit.replace_text("!!!bad!!!");
        ed.sync_strings_from_edits();
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.presented(HOST_EDITOR_TOTP_ERROR_KEY).is_some(),
        "invalid Base32 TOTP input must display inline validation error"
    );
    assert!(rt.presented(HOST_EDITOR_TOTP_PREVIEW_KEY).is_none());

    // Fill Agent auth + valid Base32 + auto_tmux_session, and toggle all 3 switches.
    click_key(&mut rt, HOST_EDITOR_AUTH_AGENT_BTN_KEY, &mut t);
    rt.update(|app, _tx| {
        let ed = app.app_state.host_explorer.editor_mut();
        ed.alias_edit.replace_text("adv-ui-host");
        ed.hostname_edit.replace_text("10.77.88.1");
        ed.totp_secret_edit.replace_text("JBSWY3DPEHPK3PXP");
        ed.auto_tmux_session_edit.replace_text("ui-tmux");
        ed.sync_strings_from_edits();
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.presented(HOST_EDITOR_TOTP_PREVIEW_KEY).is_some(),
        "valid Base32 TOTP secret must render live 6-digit preview strip"
    );
    assert!(rt.presented(HOST_EDITOR_TOTP_ERROR_KEY).is_none());
    assert!(rt.presented(HOST_EDITOR_TOTP_CLEAR_BTN_KEY).is_some());

    // Toggle switches via action (works reliably even when scrolled inside form_body).
    rt.update(|app, _tx| {
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::ToggleEditorForwardAgent,
            ));
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::ToggleEditorStrictDangerGuard,
            ));
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::ToggleEditorAutoExpect,
            ));
        app.step_tick_for_test(t);
    });
    t += 1.0 / 60.0;
    rt.frame(t);

    // 4. Short viewport (1140x420) with expanded "高级选项": modal + footer buttons stay within bounds.
    {
        let short_tmp = TempDir::new().expect("short tempdir");
        let short_home = short_tmp.path().join("home");
        fs::create_dir_all(short_home.join(".ssh")).expect("create .ssh");
        let short_cfg = VaultBootstrapConfig {
            vault_path: short_tmp.path().join("vault.vard"),
            home_dir: short_home,
            secret_store: Arc::new(InMemorySecretStore::new()),
            argon2_params: Argon2Params::fast_for_tests(),
        };
        let mut short_rt = Runtime::new(
            DesktopApp::new_with_vault(short_cfg),
            view,
            (1140.0, 420.0),
            Env::new(true, 1.0),
        );
        short_rt.on_key = Some(on_key);
        let mut st = 0.0;
        short_rt.state.step_tick_for_test(st);
        short_rt.frame(st);
        short_rt.update(|app, _tx| {
            app.app_state
                .push_input(vard_desktop::tick::TickInput::HostExplorer(
                    HostExplorerAction::OpenNewHostEditor { group_id: None },
                ));
            app.app_state
                .push_input(vard_desktop::tick::TickInput::HostExplorer(
                    HostExplorerAction::ToggleEditorAdvanced,
                ));
            app.step_tick_for_test(st);
        });
        st += 1.0 / 60.0;
        short_rt.frame(st);
        short_rt.settle_all();
        st += 1.0 / 60.0;
        short_rt.frame(st);
        assert_within_window(&short_rt, HOST_EDITOR_PANEL_KEY, 1140.0, 420.0);
        assert_within_window(&short_rt, "host-editor-save-btn", 1140.0, 420.0);
        assert_within_window(&short_rt, "host-editor-cancel-btn", 1140.0, 420.0);
    }

    // Save on standard viewport.
    click_key(&mut rt, "host-editor-save-btn", &mut t);
    assert!(!rt.state.app_state.host_explorer.is_editor_open());

    let saved = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .find(|h| h.alias == "adv-ui-host")
        .expect("saved host must exist in Vault");
    assert!(saved.has_saved_totp);
    assert!(saved.forward_agent);
    assert!(saved.strict_danger_guard);
    assert!(saved.auto_expect);
    assert_eq!(saved.auto_tmux_session.as_deref(), Some("ui-tmux"));

    // 5. Reopen saved host, expand advanced options: TOTP input is blank, live preview renders from Vault,
    //    and clicking explicit Clear + Save removes the saved TOTP secret.
    let saved_id = saved.host_id;
    t += 1.0 / 60.0;
    rt.update(|app, _tx| {
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::OpenEditHostEditor(saved_id),
            ));
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::ToggleEditorAdvanced,
            ));
        app.step_tick_for_test(t);
    });
    rt.frame(t);
    assert!(
        rt.state
            .app_state
            .host_explorer
            .editor()
            .totp_secret
            .is_empty()
    );
    assert!(
        rt.presented(HOST_EDITOR_TOTP_PREVIEW_KEY).is_some(),
        "saved TOTP host must display live preview strip without exposing secret text"
    );
    assert!(rt.presented(HOST_EDITOR_TOTP_CLEAR_BTN_KEY).is_some());

    rt.update(|app, _tx| {
        app.app_state
            .push_input(vard_desktop::tick::TickInput::HostExplorer(
                HostExplorerAction::ClearEditorTotpSecret,
            ));
        app.step_tick_for_test(t);
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.presented(HOST_EDITOR_TOTP_PREVIEW_KEY).is_none());

    click_key(&mut rt, "host-editor-save-btn", &mut t);
    let updated = rt
        .state
        .host
        .host_summaries()
        .into_iter()
        .find(|h| h.host_id == saved_id)
        .expect("updated host");
    assert!(!updated.has_saved_totp);
}
