use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use app_kernel::{Environment, FleetRunStatus, HostId};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{
    AuthChallengeKind, AuthResponse, FleetBatchRequest, FleetTarget, SessionPool, SshAuthMethod,
    SshConnectConfig, spawn_fleet_batch,
};
use tokio::net::TcpListener;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "vard-fleet-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct FleetServerMetrics {
    active_commands: Mutex<HashMap<ChannelId, String>>,
    closed_commands: Mutex<Vec<String>>,
    exec_commands: Mutex<Vec<String>>,
    opened_channels: AtomicU64,
    closed_channels: AtomicU64,
}

impl FleetServerMetrics {
    fn active_contains(&self, command: &str) -> bool {
        self.active_commands
            .lock()
            .expect("active lock")
            .values()
            .any(|c| c == command)
    }

    fn closed_contains(&self, command: &str) -> bool {
        self.closed_commands
            .lock()
            .expect("closed lock")
            .iter()
            .any(|c| c == command)
    }
}

#[derive(Clone)]
struct FleetServer {
    password: String,
    auth_delay: Duration,
    channel_open_delay: Duration,
    metrics: Arc<FleetServerMetrics>,
}

impl russh::server::Server for FleetServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for FleetServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if !self.auth_delay.is_zero() {
            tokio::time::sleep(self.auth_delay).await;
        }
        Ok(if user == "ops" && password == self.password {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.channel_open_delay.is_zero() {
            tokio::time::sleep(self.channel_open_delay).await;
        }
        self.metrics.opened_channels.fetch_add(1, Ordering::SeqCst);
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.metrics.closed_channels.fetch_add(1, Ordering::SeqCst);
        if let Some(command) = self
            .metrics
            .active_commands
            .lock()
            .expect("active lock")
            .remove(&channel)
        {
            self.metrics
                .closed_commands
                .lock()
                .expect("closed lock")
                .push(command);
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _cols: u32,
        _rows: u32,
        _pixel_w: u32,
        _pixel_h: u32,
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
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).to_string();
        self.metrics
            .exec_commands
            .lock()
            .expect("exec lock")
            .push(command.clone());
        session.channel_success(channel)?;
        if command.contains("slow") || command.contains("cancel") {
            let label = if command.contains("cancel") {
                "cancel".to_owned()
            } else {
                "slow".to_owned()
            };
            self.metrics
                .active_commands
                .lock()
                .expect("active lock")
                .insert(channel, label);
            let handle = session.handle();
            tokio::spawn(async move {
                for _ in 0..80 {
                    if handle.data(channel, b"heartbeat".to_vec()).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
            return Ok(());
        }
        if command.contains("no-exit-status") {
            session.data(channel, b"partial-before-drop".to_vec())?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let payload = format!("{}:{}", command.trim(), "X".repeat(128)).into_bytes();
        session.data(channel, payload)?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn start_server_with_delays(
    auth_delay: Duration,
    channel_open_delay: Duration,
) -> (
    SocketAddr,
    Arc<FleetServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(20)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let metrics = Arc::new(FleetServerMetrics::default());
    let mut server = FleetServer {
        password: "pw".to_owned(),
        auth_delay,
        channel_open_delay,
        metrics: Arc::clone(&metrics),
    };
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    (addr, metrics, task)
}

async fn start_server() -> (
    SocketAddr,
    Arc<FleetServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    start_server_with_delays(Duration::ZERO, Duration::ZERO).await
}

async fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if predicate() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    predicate()
}

fn config(host_id: HostId, addr: SocketAddr, known_hosts: PathBuf) -> SshConnectConfig {
    let mut config = SshConnectConfig::new(
        host_id,
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    config.known_hosts_path = Some(known_hosts);
    config
}

async fn accept_tofu(mut rx: tokio::sync::mpsc::Receiver<ssh_core::AuthChallenge>) {
    while let Some(challenge) = rx.recv().await {
        if matches!(challenge.kind, AuthChallengeKind::HostKeyTofu { .. }) {
            let _ = challenge.reply.send(AuthResponse::Accept);
        }
    }
}

fn target(host_id: HostId, label: &str, config: SshConnectConfig) -> FleetTarget {
    FleetTarget {
        host_id,
        host_label: label.to_owned(),
        environment: Environment::Dev,
        protected: false,
        config,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_exec_runs_on_multiple_real_hosts_with_caps_and_host_cancel() {
    let (addr_a, metrics_a, server_a) = start_server().await;
    let (addr_b, _metrics_b, server_b) = start_server().await;
    let (pool, feed) = SessionPool::new(|| {});
    tokio::spawn(accept_tofu(feed.rx_auth_challenges));
    let dir = TempDir::new();
    let targets = vec![
        target(
            HostId(701),
            "fleet-a",
            config(HostId(701), addr_a, dir.path().join("known_hosts-a")),
        ),
        target(
            HostId(702),
            "fleet-b",
            config(HostId(702), addr_b, dir.path().join("known_hosts-b")),
        ),
    ];
    let mut request =
        FleetBatchRequest::new("echo concurrent", targets, 2, Duration::from_secs(3), 24);
    request.preflight.confirmed = true;
    let mut batch = spawn_fleet_batch(
        &tokio::runtime::Handle::current(),
        pool.clone(),
        request,
        || {},
    );
    let mut saw_running = false;
    let mut final_results = Vec::new();
    while final_results.len() < 2 {
        let result = tokio::time::timeout(Duration::from_secs(3), batch.rx_results.recv())
            .await
            .expect("fleet result timeout")
            .expect("fleet result");
        if result.status == FleetRunStatus::Running {
            saw_running = true;
        } else {
            final_results.push(result);
        }
    }
    assert!(
        saw_running,
        "running progress rows must be emitted before final results"
    );
    let first = &final_results[0];
    let second = &final_results[1];
    assert_eq!(first.status, FleetRunStatus::Succeeded);
    assert_eq!(second.status, FleetRunStatus::Succeeded);
    assert!(first.stdout_truncated && second.stdout_truncated);
    assert_eq!(first.stdout.len(), 24);
    assert_eq!(second.stdout.len(), 24);

    let cancel_targets = vec![target(
        HostId(703),
        "cancel-me",
        config(HostId(703), addr_a, dir.path().join("known_hosts-c")),
    )];
    let mut request =
        FleetBatchRequest::new("cancel", cancel_targets, 1, Duration::from_secs(5), 128);
    request.preflight.confirmed = true;
    let mut batch_cancel = spawn_fleet_batch(
        &tokio::runtime::Handle::current(),
        pool.clone(),
        request,
        || {},
    );
    assert!(
        wait_until(Duration::from_secs(3), || {
            metrics_a.active_contains("cancel")
        })
        .await,
        "cancel target must open its exec channel before cancellation"
    );
    assert!(batch_cancel.cancel_host(HostId(703)));
    let cancelled = loop {
        let result = tokio::time::timeout(Duration::from_secs(3), batch_cancel.rx_results.recv())
            .await
            .expect("cancel result timeout")
            .expect("cancel result");
        if result.status != FleetRunStatus::Running {
            break result;
        }
    };
    assert_eq!(cancelled.status, FleetRunStatus::Cancelled);
    assert!(
        wait_until(Duration::from_secs(1), || {
            metrics_a.closed_contains("cancel")
        })
        .await,
        "cancelled fleet exec must explicitly close its remote Exec Channel"
    );

    let mut pty = pool
        .open_pty(&config(
            HostId(701),
            addr_a,
            dir.path().join("known_hosts-a"),
        ))
        .await
        .expect("shared PTY opens after Fleet cancel");
    pty.tx_pty_input
        .send(vt_core::PtyOutbound::Bytes(bytes::Bytes::from_static(
            b"still-alive",
        )))
        .await
        .expect("PTY input remains available");
    let output = tokio::time::timeout(Duration::from_secs(3), pty.rx_pty_output.recv())
        .await
        .expect("PTY output timeout")
        .expect("PTY output");
    assert!(String::from_utf8_lossy(&output).contains("still-alive"));
    server_a.abort();
    server_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_timeout_is_per_host_and_does_not_abort_other_transport_channels() {
    let (addr, metrics, server) = start_server().await;
    let (pool, feed) = SessionPool::new(|| {});
    tokio::spawn(accept_tofu(feed.rx_auth_challenges));
    let dir = TempDir::new();
    let mut request = FleetBatchRequest::new(
        "slow",
        vec![target(
            HostId(704),
            "slow-host",
            config(HostId(704), addr, dir.path().join("known_hosts")),
        )],
        1,
        Duration::from_millis(100),
        128,
    );
    request.preflight.confirmed = true;
    let mut batch = spawn_fleet_batch(
        &tokio::runtime::Handle::current(),
        pool.clone(),
        request,
        || {},
    );
    let result = loop {
        let result = tokio::time::timeout(Duration::from_secs(3), batch.rx_results.recv())
            .await
            .expect("timeout result timeout")
            .expect("timeout result");
        if result.status != FleetRunStatus::Running {
            break result;
        }
    };
    assert_eq!(result.status, FleetRunStatus::TimedOut);
    assert!(
        wait_until(Duration::from_secs(1), || metrics.closed_contains("slow")).await,
        "timed-out fleet exec must explicitly close its remote Exec Channel"
    );
    let mut pty = pool
        .open_pty(&config(HostId(704), addr, dir.path().join("known_hosts")))
        .await
        .expect("PTY remains usable after timeout");
    pty.tx_pty_input
        .send(vt_core::PtyOutbound::Bytes(bytes::Bytes::from_static(
            b"after-timeout",
        )))
        .await
        .expect("PTY input remains available");
    let output = tokio::time::timeout(Duration::from_secs(3), pty.rx_pty_output.recv())
        .await
        .expect("PTY output timeout")
        .expect("PTY output");
    assert!(String::from_utf8_lossy(&output).contains("after-timeout"));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_batch_cancel_wakes_permit_waiters_without_false_running_or_leaked_channels() {
    let (addr, metrics, server) = start_server().await;
    let (pool, feed) = SessionPool::new(|| {});
    tokio::spawn(accept_tofu(feed.rx_auth_challenges));
    let dir = TempDir::new();
    let targets = vec![
        target(
            HostId(711),
            "fleet-1",
            config(HostId(711), addr, dir.path().join("known_hosts-1")),
        ),
        target(
            HostId(712),
            "fleet-2",
            config(HostId(712), addr, dir.path().join("known_hosts-2")),
        ),
        target(
            HostId(713),
            "fleet-3",
            config(HostId(713), addr, dir.path().join("known_hosts-3")),
        ),
    ];
    let mut request =
        FleetBatchRequest::new("cancel-batch", targets, 1, Duration::from_secs(5), 128);
    request.preflight.confirmed = true;
    let mut batch = spawn_fleet_batch(
        &tokio::runtime::Handle::current(),
        pool.clone(),
        request,
        || {},
    );
    assert!(
        wait_until(Duration::from_secs(3), || metrics.active_contains("cancel")).await,
        "first target must occupy the single concurrency permit before cancellation"
    );
    // Give queued workers time to reach the semaphore wait before cancelling the whole batch.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        metrics.opened_channels.load(Ordering::SeqCst),
        1,
        "only one target may open an exec channel at max_concurrency = 1"
    );
    batch.cancel();

    let mut finals = HashMap::new();
    let mut running_hosts = Vec::new();
    while finals.len() < 3 {
        let result = tokio::time::timeout(Duration::from_secs(3), batch.rx_results.recv())
            .await
            .expect("batch cancel result timeout")
            .expect("batch cancel result");
        if result.status == FleetRunStatus::Running {
            running_hosts.push(result.host_id);
        } else {
            finals.insert(result.host_id, result.status);
        }
    }
    assert_eq!(
        running_hosts.len(),
        1,
        "queued targets must not emit Running"
    );
    for host_id in [HostId(711), HostId(712), HostId(713)] {
        assert_eq!(
            finals.get(&host_id),
            Some(&FleetRunStatus::Cancelled),
            "target {host_id:?} must finish as Cancelled"
        );
    }
    assert!(
        wait_until(Duration::from_secs(1), || metrics.closed_contains("cancel")).await,
        "batch cancellation must close the active Exec Channel"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        metrics.opened_channels.load(Ordering::SeqCst),
        1,
        "cancelled permit waiters must never acquire a permit and open an exec channel"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_handle_drop_cleans_up_worker_channels_and_keeps_shared_transport_usable() {
    let (addr, metrics, server) = start_server().await;
    let (pool, feed) = SessionPool::new(|| {});
    tokio::spawn(accept_tofu(feed.rx_auth_challenges));
    let dir = TempDir::new();
    let mut request = FleetBatchRequest::new(
        "slow",
        vec![target(
            HostId(721),
            "drop-host",
            config(HostId(721), addr, dir.path().join("known_hosts")),
        )],
        1,
        Duration::from_secs(5),
        128,
    );
    request.preflight.confirmed = true;
    let batch = spawn_fleet_batch(
        &tokio::runtime::Handle::current(),
        pool.clone(),
        request,
        || {},
    );
    assert!(
        wait_until(Duration::from_secs(3), || metrics.active_contains("slow")).await,
        "fleet exec must be active before dropping the handle"
    );
    drop(batch);
    assert!(
        wait_until(Duration::from_secs(1), || metrics.closed_contains("slow")).await,
        "dropping FleetBatchHandle must cancel workers and close their Exec Channels"
    );
    let mut pty = pool
        .open_pty(&config(HostId(721), addr, dir.path().join("known_hosts")))
        .await
        .expect("shared Transport Session remains usable after handle drop");
    pty.tx_pty_input
        .send(vt_core::PtyOutbound::Bytes(bytes::Bytes::from_static(
            b"after-drop",
        )))
        .await
        .expect("PTY input remains available");
    let output = tokio::time::timeout(Duration::from_secs(3), pty.rx_pty_output.recv())
        .await
        .expect("PTY output timeout")
        .expect("PTY output");
    assert!(String::from_utf8_lossy(&output).contains("after-drop"));
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_timeout_during_acquire_and_open_phases_never_opens_exec_channel() {
    let dir = TempDir::new();

    // 1. Timeout while acquiring/authenticating the Transport Session.
    let (addr_a, metrics_a, server_a) =
        start_server_with_delays(Duration::from_millis(500), Duration::ZERO).await;
    {
        let (pool, feed) = SessionPool::new(|| {});
        tokio::spawn(accept_tofu(feed.rx_auth_challenges));
        let mut request = FleetBatchRequest::new(
            "never-exec-acquire",
            vec![target(
                HostId(705),
                "acquire-slow",
                config(HostId(705), addr_a, dir.path().join("kh-acquire")),
            )],
            1,
            Duration::from_millis(80),
            128,
        );
        request.preflight.confirmed = true;
        let mut batch = spawn_fleet_batch(&tokio::runtime::Handle::current(), pool, request, || {});
        let result = loop {
            let result = tokio::time::timeout(Duration::from_secs(3), batch.rx_results.recv())
                .await
                .expect("acquire timeout result")
                .expect("result");
            if result.status != FleetRunStatus::Running {
                break result;
            }
        };
        assert_eq!(result.status, FleetRunStatus::TimedOut);
        assert!(
            metrics_a
                .exec_commands
                .lock()
                .expect("exec lock")
                .is_empty(),
            "acquire-phase timeout must never open/exec a remote channel"
        );
        assert_eq!(
            metrics_a.opened_channels.load(Ordering::SeqCst),
            0,
            "acquire-phase timeout must not leak an opened session channel"
        );
    }
    server_a.abort();

    // 2. Timeout while opening the session Channel (before exec is sent).
    let (addr_b, metrics_b, server_b) =
        start_server_with_delays(Duration::ZERO, Duration::from_millis(500)).await;
    {
        let (pool, feed) = SessionPool::new(|| {});
        tokio::spawn(accept_tofu(feed.rx_auth_challenges));
        let mut request = FleetBatchRequest::new(
            "never-exec-open",
            vec![target(
                HostId(706),
                "open-slow",
                config(HostId(706), addr_b, dir.path().join("kh-open")),
            )],
            1,
            Duration::from_millis(80),
            128,
        );
        request.preflight.confirmed = true;
        let mut batch = spawn_fleet_batch(&tokio::runtime::Handle::current(), pool, request, || {});
        let result = loop {
            let result = tokio::time::timeout(Duration::from_secs(3), batch.rx_results.recv())
                .await
                .expect("open timeout result")
                .expect("result");
            if result.status != FleetRunStatus::Running {
                break result;
            }
        };
        assert_eq!(result.status, FleetRunStatus::TimedOut);
        assert!(
            metrics_b
                .exec_commands
                .lock()
                .expect("exec lock")
                .is_empty(),
            "open-phase timeout must never send exec on a remote channel"
        );
        assert!(
            wait_until(Duration::from_secs(2), || {
                metrics_b.opened_channels.load(Ordering::SeqCst) > 0
                    && metrics_b.closed_channels.load(Ordering::SeqCst) > 0
            })
            .await,
            "late open completion after timeout must be closed instead of leaking a channel"
        );
    }
    server_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_exit_status_marks_failed_and_duplicate_host_ids_do_not_cancel_earlier_worker() {
    let dir = TempDir::new();
    let (addr, _metrics, server) = start_server().await;
    {
        let (pool, feed) = SessionPool::new(|| {});
        tokio::spawn(accept_tofu(feed.rx_auth_challenges));

        // 1. Remote channel closes without ExitStatus -> must NOT be treated as Succeeded.
        let mut req1 = FleetBatchRequest::new(
            "no-exit-status",
            vec![target(
                HostId(707),
                "drop-no-exit",
                config(HostId(707), addr, dir.path().join("kh-no-exit")),
            )],
            1,
            Duration::from_secs(5),
            256,
        );
        req1.preflight.confirmed = true;
        let mut batch1 = spawn_fleet_batch(
            &tokio::runtime::Handle::current(),
            pool.clone(),
            req1,
            || {},
        );
        let res1 = loop {
            let r = tokio::time::timeout(Duration::from_secs(3), batch1.rx_results.recv())
                .await
                .expect("recv")
                .expect("result");
            if r.status != FleetRunStatus::Running {
                break r;
            }
        };
        assert_eq!(res1.status, FleetRunStatus::Failed);
        assert_eq!(res1.exit_code, None);

        // 2. Duplicate HostId targets in request are deduplicated cleanly without self-cancelling.
        let dup_target = target(
            HostId(708),
            "dup-host",
            config(HostId(708), addr, dir.path().join("kh-dup")),
        );
        let mut req2 = FleetBatchRequest::new(
            "echo ok",
            vec![dup_target.clone(), dup_target],
            2,
            Duration::from_secs(5),
            256,
        );
        req2.preflight.confirmed = true;
        let mut batch2 = spawn_fleet_batch(&tokio::runtime::Handle::current(), pool, req2, || {});
        let mut finals = Vec::new();
        while let Some(r) = tokio::time::timeout(Duration::from_secs(3), batch2.rx_results.recv())
            .await
            .expect("recv dup")
        {
            if r.status != FleetRunStatus::Running {
                finals.push(r);
            }
        }
        assert_eq!(finals.len(), 1, "duplicate HostId must execute once");
        assert_eq!(finals[0].status, FleetRunStatus::Succeeded);
    }
    server.abort();
}
