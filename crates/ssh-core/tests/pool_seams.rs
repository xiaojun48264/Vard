use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use app_kernel::{HostId, PaneId};
use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty, Sig};
use ssh_core::{
    AuthChallengeKind, AuthResponse, SessionPool, SshAuthMethod, SshConnectConfig, TransportKey,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use vt_core::{PTY_OUTPUT_CHANNEL_CAPACITY, PTY_OUTPUT_CHUNK_MAX_BYTES, PtyOutbound, PtySignal};

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-pool-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Default)]
struct PoolServerMetrics {
    new_client_count: AtomicUsize,
    auth_count: AtomicUsize,
    channel_open_count: AtomicUsize,
    burst_bytes_sent: AtomicUsize,
    window_changes: Mutex<Vec<(ChannelId, u32, u32)>>,
    signals: Mutex<Vec<(ChannelId, String)>>,
}

#[derive(Clone)]
struct PoolTestServer {
    allowed_users: Vec<String>,
    allowed_password: String,
    metrics: Arc<PoolServerMetrics>,
    burst_size_bytes: usize,
    channel_tags: Arc<Mutex<HashMap<ChannelId, usize>>>,
}

impl russh::server::Server for PoolTestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.metrics.new_client_count.fetch_add(1, Ordering::SeqCst);
        self.clone()
    }
}

impl russh::server::Handler for PoolTestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.metrics.auth_count.fetch_add(1, Ordering::SeqCst);
        if self.allowed_users.iter().any(|u| u == user) && password == self.allowed_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let tag = self
            .metrics
            .channel_open_count
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        self.channel_tags.lock().await.insert(channel.id(), tag);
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
        let tag = self
            .channel_tags
            .lock()
            .await
            .get(&channel)
            .copied()
            .unwrap_or(0);
        session.data(channel, format!("READY-CH{tag}\r\n").into_bytes())?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.metrics
            .window_changes
            .lock()
            .await
            .push((channel, col_width, row_height));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.metrics
            .signals
            .lock()
            .await
            .push((channel, format!("{signal:?}")));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let tag = self
            .channel_tags
            .lock()
            .await
            .get(&channel)
            .copied()
            .unwrap_or(0);
        if data == b"BURST" && self.burst_size_bytes > 0 {
            let handle = session.handle();
            let total = self.burst_size_bytes;
            let metrics = Arc::clone(&self.metrics);
            tokio::spawn(async move {
                let chunk = vec![b'B'; 16 * 1024];
                let mut sent = 0usize;
                while sent < total {
                    let n = (total - sent).min(chunk.len());
                    if handle.data(channel, chunk[..n].to_vec()).await.is_err() {
                        break;
                    }
                    sent += n;
                    metrics.burst_bytes_sent.fetch_add(n, Ordering::SeqCst);
                }
            });
            return Ok(());
        }
        let mut resp = format!("CH{tag}:").into_bytes();
        resp.extend_from_slice(data);
        session.data(channel, resp)?;
        Ok(())
    }
}

async fn start_pool_server(
    host_key: PrivateKey,
    allowed_users: Vec<String>,
    password: &str,
    burst_size_bytes: usize,
) -> (
    SocketAddr,
    Arc<PoolServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    let metrics = Arc::new(PoolServerMetrics::default());
    let server = PoolTestServer {
        allowed_users,
        allowed_password: password.to_owned(),
        metrics: Arc::clone(&metrics),
        burst_size_bytes,
        channel_tags: Arc::new(Mutex::new(HashMap::new())),
    };
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let mut srv = server;
    let task = tokio::spawn(async move {
        let _ = srv.run_on_socket(config, &listener).await;
    });
    (addr, metrics, task)
}

async fn recv_until(
    rx: &mut tokio::sync::mpsc::Receiver<Bytes>,
    needle: &str,
    timeout: Duration,
) -> String {
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            buf.extend_from_slice(&chunk);
            let text = String::from_utf8_lossy(&buf);
            if text.contains(needle) {
                return text.into_owned();
            }
        }
    }
    panic!(
        "timed out waiting for {needle:?}, received: {:?}",
        String::from_utf8_lossy(&buf)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_pty_opens_for_same_transport_key_coalesce_to_single_handshake_and_auth() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, metrics, server_task) =
        start_pool_server(host_key.clone(), vec!["ops".to_owned()], "pw", 0).await;

    let kh_path = temp_known_hosts_path("pool-singleflight");
    let mut cfg = SshConnectConfig::new(
        HostId(10),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let (pool, mut feed) = SessionPool::new(|| {});

    // Accept the single TOFU challenge in the background while 4 callers race concurrently.
    let tofu_count = Arc::new(AtomicUsize::new(0));
    let tofu_count_bg = Arc::clone(&tofu_count);
    let challenge_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                tofu_count_bg.fetch_add(1, Ordering::SeqCst);
                // Small delay so all 4 concurrent callers definitely hit the Connecting slot!
                tokio::time::sleep(Duration::from_millis(40)).await;
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let (r1, r2, r3, r4) = tokio::join!(
        pool.open_pty(&cfg),
        pool.open_pty(&cfg),
        pool.open_pty(&cfg),
        pool.open_pty(&cfg),
    );
    let mut ch1 = r1.expect("ch1");
    let mut ch2 = r2.expect("ch2");
    let mut ch3 = r3.expect("ch3");
    let mut ch4 = r4.expect("ch4");

    // Strictly ONE handshake, ONE TOFU prompt, ONE auth callback, ONE active Transport Session!
    assert_eq!(metrics.new_client_count.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(tofu_count.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.channel_open_count.load(Ordering::SeqCst), 4);
    assert_eq!(pool.active_session_count(), 1);
    assert_eq!(ch1.session_id, ch2.session_id);
    assert_eq!(ch2.session_id, ch3.session_id);
    assert_eq!(ch3.session_id, ch4.session_id);

    // Wait for each channel's welcome banner and verify independent non-interfering I/O.
    let _ = recv_until(&mut ch1.rx_pty_output, "READY-CH", Duration::from_secs(3)).await;
    let _ = recv_until(&mut ch2.rx_pty_output, "READY-CH", Duration::from_secs(3)).await;
    let _ = recv_until(&mut ch3.rx_pty_output, "READY-CH", Duration::from_secs(3)).await;
    let _ = recv_until(&mut ch4.rx_pty_output, "READY-CH", Duration::from_secs(3)).await;

    ch1.tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"alpha")))
        .expect("send alpha");
    ch2.tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"beta")))
        .expect("send beta");
    ch3.tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"gamma")))
        .expect("send gamma");
    ch4.tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"delta")))
        .expect("send delta");

    let out1 = recv_until(&mut ch1.rx_pty_output, "alpha", Duration::from_secs(3)).await;
    let out2 = recv_until(&mut ch2.rx_pty_output, "beta", Duration::from_secs(3)).await;
    let out3 = recv_until(&mut ch3.rx_pty_output, "gamma", Duration::from_secs(3)).await;
    let out4 = recv_until(&mut ch4.rx_pty_output, "delta", Duration::from_secs(3)).await;
    assert!(!out1.contains("beta") && !out2.contains("alpha"));
    assert!(!out3.contains("delta") && !out4.contains("gamma"));

    // Resize + Signal on ch1 observed by server.
    ch1.tx_pty_input
        .try_send(PtyOutbound::Resize {
            cols: 132,
            rows: 45,
            pixel_w: 0,
            pixel_h: 0,
        })
        .expect("resize");
    ch1.tx_pty_input
        .try_send(PtyOutbound::Signal(PtySignal::Int))
        .expect("signal");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let wc = metrics.window_changes.lock().await;
        let sigs = metrics.signals.lock().await;
        if !wc.is_empty() && !sigs.is_empty() {
            assert_eq!(wc[0].1, 132);
            assert_eq!(wc[0].2, 45);
            assert_eq!(sigs[0].1, "INT");
            break;
        }
        drop(wc);
        drop(sigs);
        assert!(
            tokio::time::Instant::now() < deadline,
            "resize/signal timeout"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Closing ch1 MUST NOT disconnect the shared Transport Session; ch2..ch4 keep working!
    drop(ch1);
    ch2.tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"still-alive")))
        .expect("send still-alive");
    let after_close = recv_until(
        &mut ch2.rx_pty_output,
        "still-alive",
        Duration::from_secs(3),
    )
    .await;
    assert!(after_close.contains("still-alive"));
    assert_eq!(pool.active_session_count(), 1);

    drop(ch2);
    drop(ch3);
    drop(ch4);
    pool.disconnect_all().await;
    challenge_task.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_user_port_or_jump_chain_creates_distinct_transport_sessions() {
    let host_key_a = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key a");
    let host_key_b = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key b");
    let (addr_a, metrics_a, srv_a) = start_pool_server(
        host_key_a.clone(),
        vec!["alice".to_owned(), "bob".to_owned()],
        "pw",
        0,
    )
    .await;
    let (addr_b, metrics_b, srv_b) =
        start_pool_server(host_key_b.clone(), vec!["alice".to_owned()], "pw", 0).await;

    let kh_path = temp_known_hosts_path("pool-key-isolation");
    ssh_core::known_hosts::append_known_host(
        &addr_a.ip().to_string(),
        addr_a.port(),
        host_key_a.public_key(),
        &kh_path,
    )
    .expect("seed a");
    ssh_core::known_hosts::append_known_host(
        &addr_b.ip().to_string(),
        addr_b.port(),
        host_key_b.public_key(),
        &kh_path,
    )
    .expect("seed b");

    let (pool, _feed) = SessionPool::new(|| {});

    let mut cfg_alice_a = SshConnectConfig::new(
        HostId(20),
        addr_a.ip().to_string(),
        addr_a.port(),
        "alice",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg_alice_a.known_hosts_path = Some(kh_path.clone());

    let mut cfg_bob_a = cfg_alice_a.clone();
    cfg_bob_a.user = "bob".to_owned();

    let mut cfg_alice_b = cfg_alice_a.clone();
    cfg_alice_b.port = addr_b.port();

    let s1 = pool.acquire_session(&cfg_alice_a).await.expect("alice@a");
    let s1_again = pool
        .acquire_session(&cfg_alice_a)
        .await
        .expect("alice@a reuse");
    assert_eq!(s1.session_id(), s1_again.session_id());
    assert_eq!(metrics_a.auth_count.load(Ordering::SeqCst), 1);

    // Changing user MUST open a brand-new Transport Session.
    let s2 = pool.acquire_session(&cfg_bob_a).await.expect("bob@a");
    assert_ne!(s1.session_id(), s2.session_id());
    assert_eq!(metrics_a.auth_count.load(Ordering::SeqCst), 2);
    assert_eq!(pool.active_session_count(), 2);

    // Changing port MUST open a brand-new Transport Session.
    let s3 = pool.acquire_session(&cfg_alice_b).await.expect("alice@b");
    assert_ne!(s1.session_id(), s3.session_id());
    assert_ne!(s2.session_id(), s3.session_id());
    assert_eq!(metrics_b.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(pool.active_session_count(), 3);

    // Changing jump_chain MUST produce a distinct TransportKey so pool never reuses direct session.
    let key_direct = cfg_alice_a.transport_key();
    let key_jumped = TransportKey {
        jump_chain: vec![HostId(99)],
        ..key_direct.clone()
    };
    assert_ne!(key_direct, key_jumped);
    assert!(pool.contains_active(&key_direct));
    assert!(!pool.contains_active(&key_jumped));

    pool.disconnect_all().await;
    srv_a.abort();
    srv_b.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiplexed_pty_channel_enforces_bounded_backpressure_without_stalling_sibling_channel() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let burst_total = 4 * 1024 * 1024; // 4 MiB flood >> 64*16KiB (1 MiB) + 256 KiB window
    let (addr, metrics, server_task) =
        start_pool_server(host_key.clone(), vec!["ops".to_owned()], "pw", burst_total).await;

    let kh_path = temp_known_hosts_path("pool-backpressure");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed");

    let (pool, _feed) = SessionPool::new(|| {});
    let mut cfg = SshConnectConfig::new(
        HostId(30),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    cfg.window_size = 64 * 1024;
    cfg.channel_buffer_size = 4;

    let mut noisy = pool.open_pty(&cfg).await.expect("noisy ch");
    let mut interactive = pool.open_pty(&cfg).await.expect("interactive ch");
    assert_eq!(noisy.session_id, interactive.session_id);

    let _ = recv_until(&mut noisy.rx_pty_output, "READY-CH", Duration::from_secs(3)).await;
    let _ = recv_until(
        &mut interactive.rx_pty_output,
        "READY-CH",
        Duration::from_secs(3),
    )
    .await;

    // Trigger 4 MiB burst on `noisy` while NOT draining `noisy.rx_pty_output`.
    noisy
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"BURST")))
        .expect("trigger burst");

    // Phase 1: Pause `noisy` completely and verify bounded 64x16KiB + SSH2 WINDOW_ADJUST
    // backpressure prevents unbounded buffering on the multiplexed Transport Session.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let sent_while_paused = metrics.burst_bytes_sent.load(Ordering::SeqCst);
    let max_expected = (PTY_OUTPUT_CHANNEL_CAPACITY + 32) * PTY_OUTPUT_CHUNK_MAX_BYTES;
    assert!(
        sent_while_paused > 0
            && sent_while_paused < burst_total
            && sent_while_paused <= max_expected,
        "expected SSH2 WINDOW_ADJUST backpressure to cap flood: sent={sent_while_paused}, total={burst_total}, cap={max_expected}"
    );

    // Phase 2: Resume draining `noisy` concurrently (as a dedicated VT Worker OS thread does)
    // and verify sibling `interactive` channel on the SAME Transport Session remains responsive
    // while the full 4 MiB burst streams in <= 16 KiB chunks.
    let drain_task = tokio::spawn(async move {
        let mut drained = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while drained < burst_total && tokio::time::Instant::now() < deadline {
            if let Ok(Some(chunk)) =
                tokio::time::timeout(Duration::from_millis(500), noisy.rx_pty_output.recv()).await
            {
                assert!(chunk.len() <= PTY_OUTPUT_CHUNK_MAX_BYTES);
                drained += chunk.len();
            }
        }
        (drained, noisy)
    });

    interactive
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"ping-interactive")))
        .expect("send interactive");
    let reply = recv_until(
        &mut interactive.rx_pty_output,
        "ping-interactive",
        Duration::from_secs(5),
    )
    .await;
    assert!(reply.contains("ping-interactive"));

    let (drained, noisy) = drain_task.await.expect("drain task");
    assert_eq!(
        drained, burst_total,
        "expected full burst after resuming drain"
    );

    drop(noisy);
    drop(interactive);
    pool.disconnect_all().await;
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_leader_challenge_aborts_coalesced_callers_cleanly_and_allows_retry() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, _metrics, server_task) =
        start_pool_server(host_key.clone(), vec!["ops".to_owned()], "pw", 0).await;

    let kh_path = temp_known_hosts_path("pool-cancel-retry");
    let mut cfg = SshConnectConfig::new(
        HostId(40),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let (pool, mut feed) = SessionPool::new(|| {});

    let cancel_task = tokio::spawn(async move {
        // First challenge: drop it (cancels handshake).
        let first = tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
            .await
            .expect("first TOFU timeout")
            .expect("first TOFU missing");
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(first);

        // Second challenge (retry): accept it.
        let second = tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
            .await
            .expect("second TOFU timeout")
            .expect("second TOFU missing");
        let _ = second.reply.send(AuthResponse::Accept);
    });

    let (a, b) = tokio::join!(pool.acquire_session(&cfg), pool.acquire_session(&cfg));
    assert!(
        a.is_err(),
        "leader must fail when challenge oneshot dropped"
    );
    assert!(
        b.is_err(),
        "follower must fail when leader handshake cancelled"
    );
    assert_eq!(pool.active_session_count(), 0);

    // Retry must succeed cleanly without stale Connecting slot!
    let retry = pool
        .acquire_session(&cfg)
        .await
        .expect("retry after cancel");
    assert_eq!(pool.active_session_count(), 1);
    assert!(!retry.is_closed());

    pool.disconnect_all().await;
    cancel_task.await.expect("cancel task");
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnect_session_and_disconnect_all_cancel_in_flight_connecting_leader() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, _metrics, server_task) =
        start_pool_server(host_key.clone(), vec!["ops".to_owned()], "pw", 0).await;

    let kh_path = temp_known_hosts_path("pool-disconnect-inflight");
    let mut cfg = SshConnectConfig::new(
        HostId(41),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    let key = cfg.transport_key();

    let (pool, mut feed) = SessionPool::new(|| {});

    // 1. Hold TOFU challenge open so handshake stays in `Connecting` state, then call disconnect_session.
    let pool_for_leader = pool.clone();
    let cfg_for_leader = cfg.clone();
    let leader_task =
        tokio::spawn(async move { pool_for_leader.acquire_session(&cfg_for_leader).await });

    let _held_challenge =
        tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
            .await
            .expect("TOFU challenge timeout")
            .expect("TOFU challenge missing");

    pool.disconnect_session(&key).await;

    let leader_res = tokio::time::timeout(Duration::from_secs(2), leader_task)
        .await
        .expect("disconnect_session must cancel in-flight Connecting leader promptly")
        .expect("leader join");
    assert!(
        leader_res.is_err(),
        "cancelled in-flight leader must return error"
    );

    // 2. Same check for disconnect_all cancelling an in-flight Connecting leader.
    let pool_for_leader2 = pool.clone();
    let cfg_for_leader2 = cfg.clone();
    let leader_task2 =
        tokio::spawn(async move { pool_for_leader2.acquire_session(&cfg_for_leader2).await });

    let _held_challenge2 =
        tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
            .await
            .expect("second TOFU challenge timeout")
            .expect("second TOFU challenge missing");

    pool.disconnect_all().await;

    let leader_res2 = tokio::time::timeout(Duration::from_secs(2), leader_task2)
        .await
        .expect("disconnect_all must cancel in-flight Connecting leader promptly")
        .expect("leader2 join");
    assert!(
        leader_res2.is_err(),
        "disconnect_all cancelled leader must return error"
    );

    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_open_pty_for_pane_emits_channel_opened_on_reused_transport_and_scopes_channel_closed()
 {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, _metrics, server_task) =
        start_pool_server(host_key.clone(), vec!["ops".to_owned()], "pw", 0).await;

    let kh_path = temp_known_hosts_path("pool-pane-events");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(42),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let (pool, mut feed) = SessionPool::new(|| {});
    let rt = tokio::runtime::Handle::current();

    // Open Pane 1 first and wait for its ChannelOpened event.
    let p1 = pool.spawn_open_pty_for_pane(&rt, cfg.clone(), Some(PaneId(1)));
    let mut saw_p1_opened = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !saw_p1_opened && tokio::time::Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(200), feed.rx_events.recv()).await
            && ev
                == (ssh_core::SshEvent::ChannelOpened {
                    host_id: HostId(42),
                    pane_id: Some(PaneId(1)),
                })
        {
            saw_p1_opened = true;
        }
    }
    assert!(saw_p1_opened, "expected ChannelOpened for Pane 1");

    // Now open Pane 2 on the ALREADY-CONNECTED pooled Transport Session -> MUST emit ChannelOpened for Pane 2!
    let mut p2 = pool.spawn_open_pty_for_pane(&rt, cfg.clone(), Some(PaneId(2)));
    let mut saw_p2_opened = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !saw_p2_opened && tokio::time::Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(200), feed.rx_events.recv()).await
            && ev
                == (ssh_core::SshEvent::ChannelOpened {
                    host_id: HostId(42),
                    pane_id: Some(PaneId(2)),
                })
        {
            saw_p2_opened = true;
        }
    }
    assert!(
        saw_p2_opened,
        "reused Transport Session must emit ChannelOpened for Pane 2"
    );

    // Drop Pane 1's output receiver so Pane 1's channel closes -> ChannelClosed must carry pane_id: Some(PaneId(1)).
    drop(p1.rx_pty_output);
    let _ = p1
        .tx_pty_input
        .send(PtyOutbound::Bytes(Bytes::from_static(b"trigger-close\r\n")))
        .await;
    let mut saw_p1_closed = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !saw_p1_closed && tokio::time::Instant::now() < deadline {
        if let Ok(Some(ssh_core::SshEvent::ChannelClosed {
            host_id, pane_id, ..
        })) = tokio::time::timeout(Duration::from_millis(200), feed.rx_events.recv()).await
        {
            assert_eq!(host_id, HostId(42));
            assert_eq!(pane_id, Some(PaneId(1)));
            saw_p1_closed = true;
        }
    }
    assert!(saw_p1_closed, "expected ChannelClosed scoped to PaneId(1)");

    // Pane 2 remains live on the shared Transport Session.
    p2.tx_pty_input
        .send(PtyOutbound::Bytes(Bytes::from_static(b"still-live\r\n")))
        .await
        .expect("send pane 2");
    let echo = recv_until(&mut p2.rx_pty_output, "still-live", Duration::from_secs(3)).await;
    assert!(echo.contains("still-live"));

    drop(p1.handle);
    drop(p2);
    pool.disconnect_all().await;
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}
