use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::HostId;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, start_stream};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{
    AuthChallengeKind, AuthResponse, NetworkRecoveryEvent, NetworkRecoveryMonitor, ReconnectPolicy,
    SessionPool, SshAuthMethod, SshConnectConfig, SshEvent, TransportSessionState,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-netrec-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Default)]
struct ServerMetrics {
    connection_count: AtomicUsize,
    channel_open_count: AtomicUsize,
}

#[derive(Clone)]
struct RecoveryTestHandler {
    metrics: Arc<ServerMetrics>,
}

impl russh::server::Handler for RecoveryTestHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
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
        self.metrics
            .channel_open_count
            .fetch_add(1, Ordering::SeqCst);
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
        session.data(channel, b"SHELL-READY\r\n".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut resp = b"ECHO:".to_vec();
        resp.extend_from_slice(data);
        session.data(channel, resp)?;
        Ok(())
    }
}

struct TestServer {
    addr: SocketAddr,
    stop_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl TestServer {
    async fn start(addr: SocketAddr, host_key: PrivateKey, metrics: Arc<ServerMetrics>) -> Self {
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(60)),
            ..Default::default()
        });
        let listener = TcpListener::bind(addr).await.expect("bind ssh server");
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
                                let handler = RecoveryTestHandler { metrics: Arc::clone(&metrics) };
                                conns.spawn(async move {
                                    if let Ok((_handle, session_fut)) = start_stream(cfg, stream, handler).await {
                                        let _ = session_fut.await;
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

/// Local TCP proxy that silently drops bytes without closing sockets to simulate a dead network
/// where only KeepAlive timeout or an OS recovery probe can detect the failure.
struct BlackholeProxy {
    addr: SocketAddr,
    blackhole: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl BlackholeProxy {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind blackhole proxy");
        let addr = listener.local_addr().expect("proxy addr");
        let blackhole = Arc::new(AtomicBool::new(false));
        let bh_flag = Arc::clone(&blackhole);
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                if bh_flag.load(Ordering::SeqCst) {
                    drop(client);
                    continue;
                }
                let Ok(server) = TcpStream::connect(upstream).await else {
                    drop(client);
                    continue;
                };
                let bh = Arc::clone(&bh_flag);
                tokio::spawn(async move {
                    let (mut cr, mut cw) = client.into_split();
                    let (mut sr, mut sw) = server.into_split();
                    let bh_a = Arc::clone(&bh);
                    let c2s = tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = cr.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if bh_a.load(Ordering::SeqCst) {
                                continue;
                            }
                            if sw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let bh_b = Arc::clone(&bh);
                    let s2c = tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = sr.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if bh_b.load(Ordering::SeqCst) {
                                continue;
                            }
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let _ = tokio::join!(c2s, s2c);
                });
            }
        });
        Self {
            addr,
            blackhole,
            task,
        }
    }

    fn set_blackhole(&self, enabled: bool) {
        self.blackhole.store(enabled, Ordering::SeqCst);
    }

    fn abort(self) {
        self.task.abort();
    }
}

async fn wait_for_event(
    rx_events: &mut tokio::sync::mpsc::Receiver<SshEvent>,
    timeout: Duration,
    mut predicate: impl FnMut(&SshEvent) -> bool,
) -> Option<SshEvent> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let slice = remaining.min(Duration::from_millis(100));
        match tokio::time::timeout(slice, rx_events.recv()).await {
            Ok(Some(ev)) => {
                if predicate(&ev) {
                    return Some(ev);
                }
            }
            Ok(None) => return None,
            Err(_) => {}
        }
    }
    None
}

#[test]
fn monitor_delivers_injected_events_and_stops_cleanly_on_drop() {
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_for_watcher = Arc::clone(&wakes);
    let (monitor, feed) = NetworkRecoveryMonitor::spawn_with_interval(
        move || {
            wakes_for_watcher.fetch_add(1, Ordering::SeqCst);
        },
        Duration::from_secs(60),
    );
    assert!(feed.inject(NetworkRecoveryEvent::power_resume()));
    let event = feed.try_recv().expect("injected event available");
    assert!(event.is_power_resume());
    assert!(feed.try_recv().is_none());

    let started = Instant::now();
    drop(monitor);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "dropping monitor must stop/join watcher thread promptly"
    );
    assert!(feed.inject(NetworkRecoveryEvent::network_changed("after drop")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injected_wake_event_probes_blackholed_session_and_reconnects_without_keepalive_timeout() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(ServerMetrics::default());
    let server = TestServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key,
        Arc::clone(&metrics),
    )
    .await;
    let proxy = BlackholeProxy::start(server.addr).await;

    let (pool, mut feed) = SessionPool::new(|| {});
    let challenge_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let mut cfg = SshConnectConfig::new(
        HostId(201),
        proxy.addr.ip().to_string(),
        proxy.addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(temp_known_hosts_path("wake"));
    // Long KeepAlive interval (30s * 3 = 90s) proves reconnect is NOT triggered by KeepAlive.
    cfg.keepalive_interval = Some(Duration::from_secs(30));
    cfg.keepalive_max = 3;
    // Long initial backoff proves the OS event wakes reconnect immediately.
    cfg.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(60),
        max_attempts: None,
        jitter_percent: 0,
    };

    let first = pool.acquire_session(&cfg).await.expect("initial session");
    let first_sid = first.session_id();

    // Blackhole all traffic without closing sockets.
    proxy.set_blackhole(true);
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (monitor, recovery_feed) =
        NetworkRecoveryMonitor::spawn_with_interval(|| {}, Duration::from_millis(10));
    assert!(recovery_feed.inject(NetworkRecoveryEvent::power_resume()));
    let wake_event = recovery_feed.try_recv().expect("injected wake event");
    let probe_started = Instant::now();
    let report = pool.handle_network_recovery_event(&wake_event);
    assert_eq!(report.connected_probed, 1);

    let reconnecting = wait_for_event(&mut feed.rx_events, Duration::from_secs(4), |ev| {
        matches!(
            ev,
            SshEvent::StateChanged {
                host_id: HostId(201),
                state: TransportSessionState::Reconnecting { attempt: 1 }
            }
        )
    })
    .await
    .expect("OS wake probe must force Reconnecting without waiting 90s KeepAlive timeout");
    let _ = reconnecting;
    assert!(
        probe_started.elapsed() < Duration::from_secs(4),
        "expected fast probe-triggered reconnect, elapsed {:?}",
        probe_started.elapsed()
    );

    // Restore network and inject a network-change event -> Reconnecting slot wakes immediately.
    proxy.set_blackhole(false);
    assert!(recovery_feed.inject(NetworkRecoveryEvent::network_changed("wifi restored")));
    let route_event = recovery_feed.try_recv().expect("injected network change");
    let reconnect_started = Instant::now();
    let report = pool.handle_network_recovery_event(&route_event);
    assert!(report.reconnecting_woken >= 1);

    let reconnected = wait_for_event(&mut feed.rx_events, Duration::from_secs(2), |ev| {
        matches!(
            ev,
            SshEvent::TransportReconnected {
                host_id: HostId(201),
                ..
            }
        )
    })
    .await
    .expect("network-change event must wake 30s reconnect backoff immediately");
    let new_sid = match reconnected {
        SshEvent::TransportReconnected { session_id, .. } => session_id,
        _ => unreachable!(),
    };
    assert_ne!(new_sid, first_sid);
    assert!(
        reconnect_started.elapsed() < Duration::from_secs(2),
        "expected immediate reconnect after network-change event, elapsed {:?}",
        reconnect_started.elapsed()
    );
    assert!(pool.contains_active(&cfg.transport_key()));

    pool.disconnect_all().await;
    drop(monitor);
    challenge_task.abort();
    proxy.abort();
    server.hard_stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthy_probe_keeps_connected_transport_session_alive() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(ServerMetrics::default());
    let server = TestServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key,
        Arc::clone(&metrics),
    )
    .await;

    let (pool, mut feed) = SessionPool::new(|| {});
    let challenge_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let mut cfg = SshConnectConfig::new(
        HostId(202),
        server.addr.ip().to_string(),
        server.addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(temp_known_hosts_path("healthy"));
    cfg.keepalive_interval = Some(Duration::from_secs(30));

    let transport = pool.acquire_session(&cfg).await.expect("initial session");
    let sid = transport.session_id();
    let opens_before = metrics.channel_open_count.load(Ordering::SeqCst);

    let report = pool
        .handle_network_recovery_event(&NetworkRecoveryEvent::network_changed("vpn route changed"));
    assert_eq!(report.connected_probed, 1);
    assert_eq!(report.reconnecting_woken, 0);

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(pool.contains_active(&cfg.transport_key()));
    assert_eq!(pool.session_id_for(&cfg.transport_key()), Some(sid));
    assert!(
        metrics.channel_open_count.load(Ordering::SeqCst) > opens_before,
        "healthy connected session must receive a lightweight probe channel open"
    );

    pool.disconnect_all().await;
    challenge_task.abort();
    server.hard_stop().await;
}
