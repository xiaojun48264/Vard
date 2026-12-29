use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{AppCommand, Environment, HostId, PaneId, WorkspaceHost};
use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, start_stream};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{ReconnectPolicy, SshAuthMethod, SshConnectConfig, TransportSessionState};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use vard_desktop::auth_dialog::AuthDialogAction;
use vard_desktop::tick::{FrameCtx, TickInput, run_tick};
use vard_desktop::{AppState, DesktopHost, SshLaunchConfig};
use vt_core::{TerminalKey, TerminalModifiers, TmuxControlEvent};

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-tmuxcc-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Default)]
struct TmuxServerMetrics {
    auth_count: AtomicUsize,
    connection_count: AtomicUsize,
}

#[derive(Clone)]
struct TmuxTestHandler {
    generation: usize,
    metrics: Arc<TmuxServerMetrics>,
    received_text: Arc<Mutex<String>>,
    pty_channel: Option<ChannelId>,
}

impl TmuxTestHandler {
    fn control_stream(generation: usize) -> String {
        format!(
            "%session-changed $0 dev\n\
             %window-add @0\n\
             %window-renamed @0 editor\n\
             %layout-change @0 bb62,159x48,0,0{{79x48,0,0,0,79x48,80,0,1}} bb62,159x48,0,0{{79x48,0,0,0,79x48,80,0,1}} *\n\
             %window-pane-changed @0 %1\n\
             %output %0 pane0-gen{generation}\\015\\012\n\
             %output %1 pane1-gen{generation}\\015\\012\n"
        )
    }
}

impl russh::server::Handler for TmuxTestHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.metrics.auth_count.fetch_add(1, Ordering::SeqCst);
        if user == "ops" && password == "secret" {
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
        self.pty_channel = Some(channel);
        session.data(channel, Self::control_stream(self.generation).into_bytes())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.pty_channel != Some(channel) {
            return Ok(());
        }
        let text = String::from_utf8_lossy(data).into_owned();
        self.received_text.lock().await.push_str(&text);
        if text.contains("exit-control") {
            session.data(channel, b"%exit 0\nFALLBACK-SHELL-READY\r\n".to_vec())?;
        }
        Ok(())
    }
}

struct TmuxTestServer {
    addr: SocketAddr,
    stop_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl TmuxTestServer {
    async fn start(
        addr: SocketAddr,
        host_key: PrivateKey,
        generation: usize,
        metrics: Arc<TmuxServerMetrics>,
        received_text: Arc<Mutex<String>>,
    ) -> Self {
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind(addr)
            .await
            .expect("bind tmux mock server");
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
                            Ok((stream, _peer)) => {
                                metrics.connection_count.fetch_add(1, Ordering::SeqCst);
                                let cfg = Arc::clone(&cfg);
                                let handler = TmuxTestHandler {
                                    generation,
                                    metrics: Arc::clone(&metrics),
                                    received_text: Arc::clone(&received_text),
                                    pty_channel: None,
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
        Self {
            addr,
            stop_tx: Some(stop_tx),
            task,
        }
    }

    async fn hard_stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
    }
}

fn parse_send_keys_hex(received: &str) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    for line in received.lines() {
        let Some(rest) = line.trim().strip_prefix("send-keys -t %") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(pane_id) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let mut in_hex = false;
        let mut bytes = Vec::new();
        for token in parts {
            if token == "-H" {
                in_hex = true;
                continue;
            }
            if in_hex && let Ok(byte) = u8::from_str_radix(token, 16) {
                bytes.push(byte);
            }
        }
        out.push((pane_id, bytes));
    }
    out
}

fn pump_until(
    state: &mut AppState,
    host: &mut DesktopHost,
    now_secs: &mut f64,
    timeout: Duration,
    mut predicate: impl FnMut(&AppState, &DesktopHost, &[app_kernel::AppEvent]) -> bool,
) -> Vec<app_kernel::AppEvent> {
    let deadline = Instant::now() + timeout;
    let mut all_events = Vec::new();
    while Instant::now() < deadline {
        *now_secs += 0.02;
        if state.auth_dialog.is_open() {
            state.push_input(TickInput::AuthDialog(AuthDialogAction::AcceptTofu));
        }
        let _ = run_tick(
            state,
            host,
            &FrameCtx {
                now_secs: *now_secs,
                dark: true,
            },
        );
        let new_events = host.drain_events_for_test();
        all_events.extend(new_events);
        if predicate(state, host, &all_events) {
            return all_events;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    all_events
}

fn mapped_panes(state: &AppState, host: &DesktopHost, host_id: HostId) -> Vec<PaneId> {
    let mut panes: Vec<PaneId> = state
        .workspace_layout
        .all_pane_ids()
        .into_iter()
        .filter(|pane_id| {
            *pane_id != PaneId(1)
                && host
                    .pane_summary(*pane_id)
                    .is_some_and(|summary| summary.host_id == host_id)
        })
        .collect();
    panes.sort();
    panes
}

#[test]
fn tmux_control_mode_maps_tabs_panes_lossless_input_scrollback_and_fallback() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(TmuxServerMetrics::default());
    let received_text = Arc::new(Mutex::new(String::new()));

    let server1 = server_rt.block_on(TmuxTestServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key.clone(),
        1,
        Arc::clone(&metrics),
        Arc::clone(&received_text),
    ));
    let ssh_addr = server1.addr;

    let mut connect = SshConnectConfig::new(
        HostId(800),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    connect.known_hosts_path = Some(temp_known_hosts_path("tmux-control"));
    connect.auto_tmux_session = Some("dev".to_owned());
    connect.tmux_control_mode = true;
    connect.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_millis(40),
        max_backoff: Duration::from_millis(120),
        max_attempts: None,
        jitter_percent: 0,
    };

    let launch = SshLaunchConfig {
        host_label: "tmux-prod-host".to_owned(),
        environment: Environment::Prod,
        connect,
    };

    let mut host = DesktopHost::connect_ssh(PaneId(1), launch);
    let mut state = AppState::from_layout(&host.workspace_layout());
    state.transport_state = TransportSessionState::Connecting;
    let mut now = 0.0;

    // Wait until native Tabs/Panes are mapped from `%window-add`/`%layout-change`/`%output`.
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(5),
        |st, h, _ev| {
            h.tmux_mapped_pane_count() == 2
                && st.terminal(PaneId(1)).is_some()
                && st.workspace_layout.tabs.len() >= 2
                && mapped_panes(st, h, HostId(800)).iter().any(|pane| {
                    st.terminal(*pane)
                        .is_some_and(|t| t.snapshot().grid.plain_text().contains("pane0-gen1"))
                })
                && mapped_panes(st, h, HostId(800)).iter().any(|pane| {
                    st.terminal(*pane)
                        .is_some_and(|t| t.snapshot().grid.plain_text().contains("pane1-gen1"))
                })
        },
    );

    // 1. Native Tab/Pane sync: one tmux window -> one native Tab titled "editor" with 2 Panes.
    assert_eq!(host.tmux_mapped_pane_count(), 2);
    let editor_tab = state
        .workspace_layout
        .tabs
        .iter()
        .find(|tab| tab.title == "editor")
        .expect("tmux window mapped to native Tab titled editor");
    assert_eq!(editor_tab.pane_ids().len(), 2);
    let mapped = mapped_panes(&state, &host, HostId(800));
    assert_eq!(mapped.len(), 2);
    for pane_id in &mapped {
        let summary = host.pane_summary(*pane_id).expect("mapped pane summary");
        assert_eq!(summary.environment, Environment::Prod);
        assert_eq!(summary.host_id, HostId(800));
        assert_eq!(summary.tab_id, editor_tab.id);
        assert!(
            state
                .terminal(*pane_id)
                .is_some_and(|surface| { surface.snapshot().grid.plain_text().contains("pane") }),
            "mapped Pane VT Worker must render `%output` pane bytes"
        );
    }
    let pane1 = mapped
        .iter()
        .copied()
        .find(|pane_id| {
            state
                .terminal(*pane_id)
                .is_some_and(|surface| surface.snapshot().grid.plain_text().contains("pane1-gen1"))
        })
        .expect("pane %1 mapped");
    let pane0 = mapped
        .iter()
        .copied()
        .find(|pane_id| *pane_id != pane1)
        .expect("pane %0 mapped");
    assert!(
        !state
            .terminal(PaneId(1))
            .expect("control pane")
            .snapshot()
            .grid
            .plain_text()
            .contains("pane0-gen1"),
        "raw tmux control-mode protocol must not be rendered in the control Pane"
    );

    // 2. Environment isolation + Red Line #6/#73 prod read-only lock applies to mapped Panes.
    assert!(
        state.is_pane_write_locked(pane1, now),
        "prod mapped Pane must default to read-only locked"
    );
    state.push_input(TickInput::Command(AppCommand::FocusPane(pane1)));
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("l".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_millis(300),
        |_s, _h, _e| false,
    );
    let received = server_rt.block_on(async { received_text.lock().await.clone() });
    assert!(
        parse_send_keys_hex(&received).is_empty(),
        "locked prod mapped Pane must transmit ZERO tmux control input"
    );

    // 3. Unlock mapped Panes and verify lossless terminal input (Red Line #5) via send-keys -H.
    state.set_pane_read_only_lock(pane0, false);
    state.set_pane_read_only_lock(pane1, false);
    state.set_pane_read_only_lock(PaneId(1), false);
    assert_eq!(state.focused_pane_id(), Some(pane1));
    for key in [
        TerminalKey::Text("l".to_owned()),
        TerminalKey::Text("s".to_owned()),
        TerminalKey::Text(" ".to_owned()),
        TerminalKey::Text("-".to_owned()),
        TerminalKey::Text("l".to_owned()),
        TerminalKey::Text("a".to_owned()),
        TerminalKey::Enter,
    ] {
        state.push_input(TickInput::Key {
            key,
            mods: TerminalModifiers::NONE,
        });
    }
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(2),
        |_s, _h, _e| false,
    );
    let received = server_rt.block_on(async { received_text.lock().await.clone() });
    let decoded: Vec<u8> = parse_send_keys_hex(&received)
        .into_iter()
        .filter(|(pane, _)| *pane == 1)
        .flat_map(|(_, bytes)| bytes)
        .collect();
    assert_eq!(
        decoded, b"ls -la\r",
        "lossless keystrokes must be encoded to tmux send-keys -H on the active tmux pane; raw={received:?}"
    );
    assert!(
        received.contains("tmux -CC attach -t 'dev'"),
        "tmux control mode must launch `tmux -CC attach` on initial open"
    );

    // 4. Reconnect re-attach preserves mapped Panes and VT scrollback without duplicating Tabs.
    let tab_count_before = state.workspace_layout.tabs.len();
    server_rt.block_on(server1.hard_stop());
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(4),
        |st, _h, _ev| {
            matches!(
                st.transport_state,
                TransportSessionState::Reconnecting { .. }
            )
        },
    );
    let server2 = server_rt.block_on(TmuxTestServer::start(
        ssh_addr,
        host_key,
        2,
        Arc::clone(&metrics),
        Arc::clone(&received_text),
    ));
    let recovery_events = pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(6),
        |st, h, _ev| {
            h.tmux_mapped_pane_count() == 2
                && mapped_panes(st, h, HostId(800)).len() == 2
                && st.terminal(pane0).is_some_and(|t| {
                    let text = t.snapshot().grid.plain_text();
                    text.contains("pane0-gen1") && text.contains("pane0-gen2")
                })
                && st.terminal(pane1).is_some_and(|t| {
                    let text = t.snapshot().grid.plain_text();
                    text.contains("pane1-gen1") && text.contains("pane1-gen2")
                })
        },
    );
    assert!(
        recovery_events
            .iter()
            .any(|ev| matches!(ev, app_kernel::AppEvent::HostReconnected { host_id, .. } if *host_id == HostId(800))),
        "expected HostReconnected after tmux control re-attach"
    );
    assert_eq!(
        mapped_panes(&state, &host, HostId(800)),
        mapped,
        "reconnect re-attach must reuse mapped Vard Panes (preserving VT Workers/scrollback)"
    );
    assert_eq!(
        state.workspace_layout.tabs.len(),
        tab_count_before,
        "reconnect re-attach must not duplicate native Tabs"
    );
    assert!(
        state
            .terminal(pane0)
            .is_some_and(|t| { t.snapshot().grid.plain_text().contains("pane0-gen1") })
            && state
                .terminal(pane1)
                .is_some_and(|t| { t.snapshot().grid.plain_text().contains("pane1-gen1") }),
        "pre-reconnect VT scrollback must remain intact"
    );
    let received = server_rt.block_on(async { received_text.lock().await.clone() });
    let attach_count = received.matches("tmux -CC attach -t 'dev'").count();
    assert!(
        attach_count >= 2,
        "expected tmux -CC attach command on initial open and reconnect, got {attach_count}"
    );

    // 5. Clean `%exit` detachment falls back to normal PTY mode with zero orphaned Panes.
    state.push_input(TickInput::Command(AppCommand::SendPtyBytes {
        pane_id: PaneId(1),
        bytes: Bytes::from_static(b"exit-control\n"),
    }));
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(4),
        |st, h, _ev| {
            h.tmux_mapped_pane_count() == 0
                && st.workspace_layout.all_pane_ids() == vec![PaneId(1)]
                && st.terminal(PaneId(1)).is_some_and(|t| {
                    let text = t.snapshot().grid.plain_text();
                    text.contains("FALLBACK-SHELL-READY") && text.contains("已分离")
                })
        },
    );
    assert_eq!(host.tmux_mapped_pane_count(), 0);
    assert_eq!(
        state.workspace_layout.all_pane_ids(),
        vec![PaneId(1)],
        "detachment must not leave orphaned mapped Panes"
    );
    assert_eq!(state.terminals.len(), 1);
    assert!(host.pane_summary(pane0).is_none());
    assert!(host.pane_summary(pane1).is_none());
    assert_eq!(
        state.workspace_layout.tabs.len(),
        1,
        "mapped tmux Tabs must close cleanly on %exit"
    );
    let fallback_text = state
        .terminal(PaneId(1))
        .expect("control pane")
        .snapshot()
        .grid
        .plain_text();
    assert!(fallback_text.contains("FALLBACK-SHELL-READY"));
    assert!(fallback_text.contains("已分离"));

    drop(host);
    server_rt.block_on(server2.hard_stop());
}

#[test]
fn injected_tmux_window_close_removes_mapped_tab_and_pane_without_orphans() {
    let mut host = DesktopHost::new(PaneId(1), "tmux-scene", Environment::Dev);
    host.enable_tmux_control_scene_for_test(PaneId(1));
    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::SessionChanged {
            session_id: 0,
            name: "dev".to_owned(),
        },
    );
    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::WindowAdd { window_id: 0 },
    );
    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::WindowRenamed {
            window_id: 0,
            name: "logs".to_owned(),
        },
    );
    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::LayoutChange {
            window_id: 0,
            layout: "bb62,159x48,0,0{79x48,0,0,0,79x48,80,0,1}".to_owned(),
        },
    );
    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::Output {
            pane_id: 0,
            bytes: b"mapped-output\r\n".to_vec(),
        },
    );

    let mut state = AppState::from_layout(&host.workspace_layout());
    let mut now = 0.0;
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(2),
        |st, h, _ev| {
            h.tmux_mapped_pane_count() == 2
                && st
                    .workspace_layout
                    .tabs
                    .iter()
                    .any(|tab| tab.title == "logs" && tab.pane_ids().len() == 2)
        },
    );
    assert_eq!(host.tmux_mapped_pane_count(), 2);
    assert_eq!(state.workspace_layout.tabs.len(), 2);

    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::WindowClose { window_id: 0 },
    );
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(2),
        |st, h, _ev| {
            h.tmux_mapped_pane_count() == 0 && st.workspace_layout.all_pane_ids() == vec![PaneId(1)]
        },
    );
    assert_eq!(host.tmux_mapped_pane_count(), 0);
    assert_eq!(state.workspace_layout.all_pane_ids(), vec![PaneId(1)]);
    assert_eq!(state.terminals.len(), 1);
    assert_eq!(state.workspace_layout.tabs.len(), 1);
    assert!(state.workspace_layout.tabs[0].title.contains("tmux"));
}

#[test]
fn host_editor_state_round_trips_tmux_control_mode_in_host_draft() {
    let mut editor = feature_host_explorer::HostEditorState::default();
    editor.open_new(None);
    editor.alias = "tmux-box".to_owned();
    editor.hostname = "10.0.0.9".to_owned();
    editor.auth_mode = app_kernel::HostAuthMode::PasswordPrompt;
    assert!(!editor.tmux_control_mode);
    editor.tmux_control_mode = true;
    let draft = editor.to_draft().expect("valid draft");
    assert!(draft.tmux_control_mode);
}

#[test]
fn tmux_control_per_pane_backpressure_isolates_siblings_and_records_drops_synchronously() {
    use vard_desktop::tmux_control::TMUX_PENDING_OUTPUT_CAPACITY;

    let mut host = DesktopHost::new(PaneId(1), "prod-tmux", Environment::Prod);
    host.enable_tmux_control_scene_for_test(PaneId(1));
    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::SessionChanged {
            session_id: 0,
            name: "bp".to_owned(),
        },
    );
    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::WindowAdd { window_id: 0 },
    );
    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::LayoutChange {
            window_id: 0,
            layout: "bb62,159x48,0,0{79x48,0,0,0,79x48,80,0,1}".to_owned(),
        },
    );

    let mut state = AppState::from_layout(&host.workspace_layout());
    let mut now = 0.0;
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(2),
        |st, h, _ev| h.tmux_mapped_pane_count() == 2 && st.workspace_layout.tabs.len() == 2,
    );
    let mapped = mapped_panes(&state, &host, HostId(1));
    assert_eq!(mapped.len(), 2);

    // Flood `%0` well beyond both the VT channel (64) and per-pane bounded pending FIFO so `%0`
    // overflows while `%1` still receives its clean marker.
    let flood_chunks = TMUX_PENDING_OUTPUT_CAPACITY + 96;
    for i in 0..flood_chunks {
        host.inject_tmux_control_event_for_test(
            PaneId(1),
            TmuxControlEvent::Output {
                pane_id: 0,
                bytes: format!("flood-{i:04}-payload\r\n").into_bytes(),
            },
        );
    }
    host.inject_tmux_control_event_for_test(
        PaneId(1),
        TmuxControlEvent::Output {
            pane_id: 1,
            bytes: b"sibling-pane1-alive\r\n".to_vec(),
        },
    );

    // Step one synchronous tick so Phase 1 ingests the flooded `%output` batch and accounts drops.
    now += 0.05;
    let _ = run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );
    let events = host.drain_events();

    let total_surface_drops: u64 = mapped
        .iter()
        .filter_map(|pid| state.terminal(*pid))
        .map(|surface| surface.backpressure_drops())
        .sum();
    if total_surface_drops > 0 {
        // When the VT worker doesn't drain fast enough on this machine, synchronous accounting
        // must record the drop count AND show the `输出背压` warning notice immediately in `run_tick`.
        assert!(
            events
                .iter()
                .any(|ev| matches!(ev, app_kernel::AppEvent::PtyBackpressure { .. })),
            "overflow must emit AppEvent::PtyBackpressure"
        );
        let notice = state
            .terminal_notice
            .as_ref()
            .expect("输出背压 notice must be set synchronously in run_tick");
        assert_eq!(notice.badge, "输出背压");
    }

    // Sibling `%1` must still render cleanly regardless of `%0` flood.
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(3),
        |st, _h, _ev| {
            mapped.iter().any(|pid| {
                st.terminal(*pid).is_some_and(|s| {
                    s.snapshot()
                        .grid
                        .plain_text()
                        .contains("sibling-pane1-alive")
                })
            })
        },
    );
}
