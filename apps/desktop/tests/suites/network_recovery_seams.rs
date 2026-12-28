use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{AppEvent, Environment, HostId, PaneId, WorkspaceHost};
use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, start_stream};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{
    NetworkRecoveryEvent, ReconnectPolicy, SshAuthMethod, SshConnectConfig, TransportSessionState,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use vard_desktop::auth_dialog::AuthDialogAction;
use vard_desktop::tick::{FrameCtx, TickInput, run_tick};
use vard_desktop::{AppState, DesktopHost, SshLaunchConfig};

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("vard-netrec-ui-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Default)]
struct WakeServerMetrics {
    auth_count: AtomicUsize,
}

#[derive(Clone)]
struct WakeTestHandler {
    generation: usize,
    metrics: Arc<WakeServerMetrics>,
    pty_channel: Option<ChannelId>,
}

impl russh::server::Handler for WakeTestHandler {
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
        session.data(
            channel,
            format!("SHELL-GEN-{}\r\n", self.generation).into_bytes(),
        )?;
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
        let mut resp = format!("G{}:", self.generation).into_bytes();
        resp.extend_from_slice(data);
        session.data(channel, resp)?;
        Ok(())
    }
}

struct WakeTestServer {
    addr: SocketAddr,
    stop_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl WakeTestServer {
    async fn start(
        addr: SocketAddr,
        host_key: PrivateKey,
        generation: usize,
        metrics: Arc<WakeServerMetrics>,
    ) -> Self {
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(60)),
            ..Default::default()
        });
        let listener = TcpListener::bind(addr)
            .await
            .expect("bind wake mock server");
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
                                let cfg = Arc::clone(&cfg);
                                let handler = WakeTestHandler {
                                    generation,
                                    metrics: Arc::clone(&metrics),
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

fn pump_until(
    state: &mut AppState,
    host: &mut DesktopHost,
    now_secs: &mut f64,
    timeout: Duration,
    mut predicate: impl FnMut(&AppState, &DesktopHost, &[AppEvent]) -> bool,
) -> Vec<AppEvent> {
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

#[test]
fn injected_os_wake_and_network_change_events_trigger_immediate_reconnect_recovery() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(WakeServerMetrics::default());

    let server1 = server_rt.block_on(WakeTestServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key.clone(),
        1,
        Arc::clone(&metrics),
    ));
    let ssh_addr = server1.addr;

    let mut connect = SshConnectConfig::new(
        HostId(700),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    connect.known_hosts_path = Some(temp_known_hosts_path("wake"));
    // Long KeepAlive (30s * 3) and long initial reconnect backoff (30s) prove recovery is driven
    // by the injected OS wake / network-change events rather than timeout expiry.
    connect.keepalive_interval = Some(Duration::from_secs(30));
    connect.keepalive_max = 3;
    connect.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(60),
        max_attempts: None,
        jitter_percent: 0,
    };

    let launch = SshLaunchConfig {
        host_label: "wake-host".to_owned(),
        environment: Environment::Dev,
        connect,
    };
    let mut host = DesktopHost::connect_ssh(PaneId(1), launch);
    assert!(
        host.has_network_recovery_monitor(),
        "pooled SSH host must spawn the background OS network/power watcher"
    );
    let mut state = AppState::from_layout(&host.workspace_layout());
    state.transport_state = TransportSessionState::Connecting;
    let mut now = 0.0;

    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(5),
        |st, _h, _ev| {
            st.terminal(PaneId(1))
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("SHELL-GEN-1"))
        },
    );
    state.push_input(TickInput::Command(app_kernel::AppCommand::SendPtyBytes {
        pane_id: PaneId(1),
        bytes: Bytes::from_static(b"KEEP-WAKE-HISTORY\r\n"),
    }));
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(3),
        |st, _h, _ev| {
            st.terminal(PaneId(1))
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("KEEP-WAKE-HISTORY"))
        },
    );

    // --- Cycle 1: OS power resume event wakes 30s reconnect backoff immediately ---
    server_rt.block_on(server1.hard_stop());
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(4),
        |st, _h, _ev| {
            matches!(
                st.transport_state,
                TransportSessionState::Reconnecting { attempt: 1 }
            )
        },
    );
    let server2 = server_rt.block_on(WakeTestServer::start(
        ssh_addr,
        host_key.clone(),
        2,
        Arc::clone(&metrics),
    ));
    assert!(
        host.inject_network_recovery_event_for_test(NetworkRecoveryEvent::power_resume()),
        "synthetic OS wake event must enter the bounded recovery channel"
    );
    let started = Instant::now();
    let events = pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(3),
        |st, _h, _ev| {
            st.terminal(PaneId(1)).is_some_and(|t| {
                let text = t.snapshot().grid.plain_text();
                text.contains("KEEP-WAKE-HISTORY") && text.contains("SHELL-GEN-2")
            })
        },
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            AppEvent::HostReconnected {
                host_id: HostId(700),
                ..
            }
        )),
        "expected HostReconnected after OS wake recovery"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "OS wake event must trigger immediate reconnect without waiting 30s backoff / 90s KeepAlive, elapsed {:?}",
        started.elapsed()
    );
    assert!(
        state.terminal(PaneId(1)).is_some_and(|t| t
            .snapshot()
            .grid
            .plain_text()
            .contains("KEEP-WAKE-HISTORY")),
        "VT scrollback must be preserved across wake-triggered reconnect"
    );

    // --- Cycle 2: network/VPN change event triggers the same fast recovery path ---
    server_rt.block_on(server2.hard_stop());
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(4),
        |st, _h, _ev| {
            matches!(
                st.transport_state,
                TransportSessionState::Reconnecting { attempt: 1 }
            )
        },
    );
    let server3 = server_rt.block_on(WakeTestServer::start(
        ssh_addr,
        host_key,
        3,
        Arc::clone(&metrics),
    ));
    assert!(
        host.inject_network_recovery_event_for_test(NetworkRecoveryEvent::network_changed(
            "wifi -> vpn route change"
        )),
        "synthetic network-change event must enter the bounded recovery channel"
    );
    let started = Instant::now();
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(3),
        |st, _h, _ev| {
            st.terminal(PaneId(1)).is_some_and(|t| {
                let text = t.snapshot().grid.plain_text();
                text.contains("KEEP-WAKE-HISTORY")
                    && text.contains("SHELL-GEN-2")
                    && text.contains("SHELL-GEN-3")
            })
        },
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "network-change event must trigger immediate reconnect, elapsed {:?}",
        started.elapsed()
    );
    let final_text = state
        .terminal(PaneId(1))
        .expect("pane 1")
        .snapshot()
        .grid
        .plain_text();
    assert!(final_text.contains("KEEP-WAKE-HISTORY") && final_text.contains("SHELL-GEN-3"));

    drop(host);
    server_rt.block_on(server3.hard_stop());
}
