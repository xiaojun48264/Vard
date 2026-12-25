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
    AuthChallengeKind, AuthResponse, ReconnectPolicy, SessionPool, SshAuthMethod, SshConnectConfig,
    SshEvent, TransportSessionState, build_tmux_attach_command,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("vard-reconnect-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Default)]
struct ReconnectServerMetrics {
    connection_count: AtomicUsize,
    auth_count: AtomicUsize,
    channel_open_count: AtomicUsize,
}

#[derive(Clone)]
struct ReconnectTestHandler {
    metrics: Arc<ReconnectServerMetrics>,
}

impl russh::server::Handler for ReconnectTestHandler {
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

struct ControlledSshServer {
    addr: SocketAddr,
    stop_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl ControlledSshServer {
    async fn start(
        bind_addr: SocketAddr,
        host_key: PrivateKey,
        metrics: Arc<ReconnectServerMetrics>,
    ) -> Self {
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind(bind_addr).await.expect("bind ssh server");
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
                                let handler = ReconnectTestHandler {
                                    metrics: Arc::clone(&metrics),
                                };
                                conns.spawn(async move {
                                    if let Ok((_handle, session_fut)) =
                                        start_stream(cfg, stream, handler).await
                                    {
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

/// Local TCP proxy that can blackhole packets without closing sockets (testing real `russh`
/// KeepAlive timeout detection) and then restore connectivity on reconnect.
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
                    // Drop new connections while blackholed so reconnect attempts fail until restored.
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
                                // Keep socket open, silently drop bytes to trigger real KeepaliveTimeout.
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

#[test]
fn reconnect_policy_backoff_doubles_caps_and_quotes_tmux_command() {
    let policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(250),
        max_attempts: None,
        jitter_percent: 0,
    };
    assert_eq!(policy.backoff_for_attempt(1), Duration::from_millis(50));
    assert_eq!(policy.backoff_for_attempt(2), Duration::from_millis(100));
    assert_eq!(policy.backoff_for_attempt(3), Duration::from_millis(200));
    assert_eq!(policy.backoff_for_attempt(4), Duration::from_millis(250));
    assert_eq!(policy.backoff_for_attempt(100), Duration::from_millis(250));

    assert_eq!(
        build_tmux_attach_command("prod-main"),
        "tmux attach -t 'prod-main' || tmux new -s 'prod-main'\n"
    );
    assert_eq!(
        build_tmux_attach_command("ops's box"),
        "tmux attach -t 'ops'\"'\"'s box' || tmux new -s 'ops'\"'\"'s box'\n"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keepalive_timeout_detects_blackholed_transport_and_auto_reconnects() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(ReconnectServerMetrics::default());
    let server = ControlledSshServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key,
        Arc::clone(&metrics),
    )
    .await;
    let proxy = BlackholeProxy::start(server.addr).await;

    let (pool, mut feed) = SessionPool::new(|| {});
    let tofu_count = Arc::new(AtomicUsize::new(0));
    let tofu_counter = Arc::clone(&tofu_count);
    let challenge_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                tofu_counter.fetch_add(1, Ordering::SeqCst);
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let mut cfg = SshConnectConfig::new(
        HostId(101),
        proxy.addr.ip().to_string(),
        proxy.addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(temp_known_hosts_path("keepalive"));
    cfg.keepalive_interval = Some(Duration::from_millis(60));
    cfg.keepalive_max = 1;
    cfg.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_millis(40),
        max_backoff: Duration::from_millis(160),
        max_attempts: None,
        jitter_percent: 0,
    };

    let first_transport = pool
        .acquire_session(&cfg)
        .await
        .expect("initial session connect");
    let first_sid = first_transport.session_id();
    assert_eq!(tofu_count.load(Ordering::SeqCst), 1);

    // Blackhole all traffic without closing TCP sockets -> ONLY KeepAlive timeout can detect it.
    proxy.set_blackhole(true);

    let mut saw_reconnecting = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(200), feed.rx_events.recv()).await
            && matches!(
                ev,
                SshEvent::StateChanged {
                    host_id: HostId(101),
                    state: TransportSessionState::Reconnecting { attempt: 1 }
                }
            )
        {
            saw_reconnecting = true;
            break;
        }
    }
    assert!(
        saw_reconnecting,
        "expected KeepaliveTimeout to transition Transport Session to Reconnecting {{ attempt: 1 }}"
    );

    // Restore network -> automatic reconnect must establish a fresh Transport Session with zero extra TOFU prompts.
    proxy.set_blackhole(false);

    let mut reconnected_sid = None;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(200), feed.rx_events.recv()).await
            && let SshEvent::TransportReconnected {
                host_id,
                transport_key,
                session_id,
                attempts,
            } = ev
        {
            assert_eq!(host_id, HostId(101));
            assert_eq!(transport_key, cfg.transport_key());
            assert!(attempts >= 1);
            reconnected_sid = Some(session_id);
            break;
        }
    }
    let new_sid = reconnected_sid.expect("expected TransportReconnected after blackhole recovery");
    assert_ne!(new_sid, first_sid);
    assert_eq!(
        tofu_count.load(Ordering::SeqCst),
        1,
        "known_hosts must match on reconnect without repeating TOFU prompt"
    );

    pool.disconnect_all().await;
    challenge_task.abort();
    proxy.abort();
    server.hard_stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abrupt_drop_uses_bounded_exponential_backoff_and_recovers_on_server_restart() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(ReconnectServerMetrics::default());
    let server = ControlledSshServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key.clone(),
        Arc::clone(&metrics),
    )
    .await;
    let addr = server.addr;

    let (pool, mut feed) = SessionPool::new(|| {});
    let challenge_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let mut cfg = SshConnectConfig::new(
        HostId(102),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(temp_known_hosts_path("backoff"));
    cfg.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_millis(60),
        max_backoff: Duration::from_millis(150),
        max_attempts: None,
        jitter_percent: 0,
    };

    let t1 = pool.acquire_session(&cfg).await.expect("initial connect");
    let sid1 = t1.session_id();

    // Hard-drop active connection and close listener on `addr`.
    server.hard_stop().await;

    let mut attempt_times: Vec<(u32, Instant)> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && attempt_times.len() < 3 {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(200), feed.rx_events.recv()).await
            && let SshEvent::StateChanged {
                host_id: HostId(102),
                state: TransportSessionState::Reconnecting { attempt },
            } = ev
        {
            attempt_times.push((attempt, Instant::now()));
        }
    }

    assert_eq!(
        attempt_times.iter().map(|(a, _)| *a).collect::<Vec<_>>(),
        vec![1, 2, 3],
        "expected sequential Reconnecting attempts 1, 2, 3"
    );
    let dt_1_to_2 = attempt_times[1].1.duration_since(attempt_times[0].1);
    let dt_2_to_3 = attempt_times[2].1.duration_since(attempt_times[1].1);
    assert!(
        dt_1_to_2 >= Duration::from_millis(45),
        "attempt 1 backoff should wait ~60ms, got {dt_1_to_2:?}"
    );
    assert!(
        dt_2_to_3 >= Duration::from_millis(95),
        "attempt 2 backoff should grow to ~120ms, got {dt_2_to_3:?}"
    );

    // Restart server on exact same port with same host key.
    let restarted = ControlledSshServer::start(addr, host_key, Arc::clone(&metrics)).await;

    let mut reconnected = None;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(200), feed.rx_events.recv()).await
            && let SshEvent::TransportReconnected {
                host_id: HostId(102),
                session_id,
                attempts,
                ..
            } = ev
        {
            reconnected = Some((session_id, attempts));
            break;
        }
    }
    let (sid2, attempts) = reconnected.expect("expected TransportReconnected after restart");
    assert_ne!(sid2, sid1);
    assert!(attempts >= 3);
    assert!(pool.contains_active(&cfg.transport_key()));

    pool.disconnect_all().await;
    challenge_task.abort();
    restarted.hard_stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_reconnect_wakes_long_backoff_immediately() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(ReconnectServerMetrics::default());
    let server = ControlledSshServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key.clone(),
        Arc::clone(&metrics),
    )
    .await;
    let addr = server.addr;

    let (pool, mut feed) = SessionPool::new(|| {});
    let challenge_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let mut cfg = SshConnectConfig::new(
        HostId(103),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(temp_known_hosts_path("manual"));
    // Very long initial backoff (30s) so only manual retry can reconnect quickly.
    cfg.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(60),
        max_attempts: None,
        jitter_percent: 0,
    };

    let _t1 = pool.acquire_session(&cfg).await.expect("initial connect");

    // Hard-drop server and immediately bring it back up on the same port.
    server.hard_stop().await;
    let restarted = ControlledSshServer::start(addr, host_key, Arc::clone(&metrics)).await;

    // Wait for pool to enter Reconnecting { attempt: 1 } (sleeping for 30s).
    let mut entered_reconnecting = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(150), feed.rx_events.recv()).await
            && matches!(
                ev,
                SshEvent::StateChanged {
                    host_id: HostId(103),
                    state: TransportSessionState::Reconnecting { attempt: 1 }
                }
            )
        {
            entered_reconnecting = true;
            break;
        }
    }
    assert!(
        entered_reconnecting,
        "expected Reconnecting {{ attempt: 1 }}"
    );

    // Trigger manual retry synchronously (non-blocking, UI-thread safe).
    let started_manual = Instant::now();
    assert!(
        pool.trigger_manual_reconnect(&cfg.transport_key()),
        "manual reconnect should wake active Reconnecting slot"
    );

    let mut reconnected = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(150), feed.rx_events.recv()).await
            && matches!(
                ev,
                SshEvent::TransportReconnected {
                    host_id: HostId(103),
                    ..
                }
            )
        {
            reconnected = true;
            break;
        }
    }
    assert!(
        reconnected,
        "expected immediate reconnect after manual trigger"
    );
    assert!(
        started_manual.elapsed() < Duration::from_secs(2),
        "manual retry must wake 30s backoff immediately, elapsed {:?}",
        started_manual.elapsed()
    );

    pool.disconnect_all().await;
    challenge_task.abort();
    restarted.hard_stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn intentional_disconnect_cancels_reconnect_loop() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(ReconnectServerMetrics::default());
    let server = ControlledSshServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key.clone(),
        Arc::clone(&metrics),
    )
    .await;
    let addr = server.addr;

    let (pool, mut feed) = SessionPool::new(|| {});
    let challenge_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let mut cfg = SshConnectConfig::new(
        HostId(104),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(temp_known_hosts_path("cancel"));
    cfg.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_millis(120),
        max_backoff: Duration::from_millis(500),
        max_attempts: None,
        jitter_percent: 0,
    };

    let _t1 = pool.acquire_session(&cfg).await.expect("initial connect");
    server.hard_stop().await;

    // Wait for Reconnecting state, then intentionally disconnect.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Some(SshEvent::StateChanged {
            host_id: HostId(104),
            state: TransportSessionState::Reconnecting { .. },
        })) = tokio::time::timeout(Duration::from_millis(150), feed.rx_events.recv()).await
        {
            break;
        }
    }

    pool.disconnect_session(&cfg.transport_key()).await;

    // Restart server and verify NO reconnect occurs.
    let restarted = ControlledSshServer::start(addr, host_key, Arc::clone(&metrics)).await;
    let auth_before = metrics.auth_count.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        metrics.auth_count.load(Ordering::SeqCst),
        auth_before,
        "intentional disconnect must stop reconnect loop permanently"
    );
    assert!(!pool.contains_active(&cfg.transport_key()));

    challenge_task.abort();
    restarted.hard_stop().await;
}
