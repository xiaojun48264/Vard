use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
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

#[derive(Clone)]
struct FleetServer {
    password: String,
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
        reply.accept().await;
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
        session.channel_success(channel)?;
        let payload = if command.contains("slow") {
            let handle = session.handle();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let _ = handle.data(channel, b"slow-output".to_vec()).await;
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
            return Ok(());
        } else if command.contains("cancel") {
            let handle = session.handle();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let _ = handle.data(channel, b"cancel-output".to_vec()).await;
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
            return Ok(());
        } else {
            format!("{}:{}", command.trim(), "X".repeat(128)).into_bytes()
        };
        session.data(channel, payload)?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn start_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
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
    let mut server = FleetServer {
        password: "pw".to_owned(),
    };
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    (addr, task)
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
    let (addr_a, server_a) = start_server().await;
    let (addr_b, server_b) = start_server().await;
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
    let (addr, server) = start_server().await;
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
