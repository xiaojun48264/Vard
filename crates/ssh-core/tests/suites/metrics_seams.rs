use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use app_kernel::{HostId, MetricsStatus, PaneId};
use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{
    METRICS_EXEC_COMMAND, MetricsCollector, MetricsPollerConfig, SessionPool, SshAuthMethod,
    SshConnectConfig, spawn_metrics_poller,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use vt_core::PtyOutbound;

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vard-metrics-ssh-{}-{id}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Clone)]
enum ExecBehavior {
    LinuxSequence,
    NonLinuxDarwin,
    MalformedGarbage,
    PartialMemOnly,
    RejectExec,
}

struct MetricsServerState {
    new_client_count: AtomicUsize,
    auth_count: AtomicUsize,
    exec_count: AtomicUsize,
    exec_commands: Mutex<Vec<String>>,
    behavior: Mutex<ExecBehavior>,
}

impl MetricsServerState {
    fn new(behavior: ExecBehavior) -> Self {
        Self {
            new_client_count: AtomicUsize::new(0),
            auth_count: AtomicUsize::new(0),
            exec_count: AtomicUsize::new(0),
            exec_commands: Mutex::new(Vec::new()),
            behavior: Mutex::new(behavior),
        }
    }
}

#[derive(Clone)]
struct MetricsTestServer {
    state: Arc<MetricsServerState>,
}

impl russh::server::Server for MetricsTestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.state.new_client_count.fetch_add(1, Ordering::SeqCst);
        self.clone()
    }
}

impl russh::server::Handler for MetricsTestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.state.auth_count.fetch_add(1, Ordering::SeqCst);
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
        session.data(channel, b"PTY-READY\r\n".to_vec())?;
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

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let seq = self.state.exec_count.fetch_add(1, Ordering::SeqCst) + 1;
        let cmd = String::from_utf8_lossy(data).into_owned();
        self.state.exec_commands.lock().await.push(cmd);

        let behavior = self.state.behavior.lock().await.clone();
        match behavior {
            ExecBehavior::RejectExec => {
                session.channel_failure(channel)?;
                session.close(channel)?;
                return Ok(());
            }
            ExecBehavior::LinuxSequence => {
                session.channel_success(channel)?;
                // Poll 1: total = 1000, idle = 800 (user=150, nice=0, sys=50, idle=780, iowait=20)
                // Poll 2+: total = 1400, idle = 1100 (delta_total=400, delta_idle=300 => busy=100 => 25.0%)
                let stat_line = if seq == 1 {
                    "cpu  150 0 50 780 20 0 0 0 0 0"
                } else {
                    "cpu  225 0 75 1070 30 0 0 0 0 0"
                };
                let payload = format!(
                    "===VARD_UNAME===\n\
                     Linux\n\
                     ===VARD_STAT===\n\
                     {stat_line}\n\
                     ===VARD_MEM===\n\
                     MemTotal:       16384000 kB\n\
                     MemFree:         2048000 kB\n\
                     MemAvailable:   10240000 kB\n\
                     Buffers:          512000 kB\n\
                     Cached:          4096000 kB\n\
                     ===VARD_DF===\n\
                     Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
                     devtmpfs           8192000         0   8192000       0% /dev\n\
                     /dev/sda1        104857600  41943040  62914560      40% /\n\
                     /dev/nvme0n1p1   209715200 157286400  52428800      75% /var/lib/data\n\
                     ===VARD_PS===\n\
                     102 postgres 4.2 3.1 262144 postgres\n\
                     42 nginx 18.5 1.4 65536 nginx: worker\n\
                     1 root 0.1 0.2 12000 systemd\n"
                );
                session.data(channel, payload.into_bytes())?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            }
            ExecBehavior::NonLinuxDarwin => {
                session.channel_success(channel)?;
                let payload = "===VARD_UNAME===\nDarwin\n===VARD_STAT===\n===VARD_MEM===\n===VARD_DF===\n===VARD_PS===\n";
                session.data(channel, payload.as_bytes().to_vec())?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            }
            ExecBehavior::MalformedGarbage => {
                session.channel_success(channel)?;
                session.data(channel, b"not-valid-metrics-payload!!!\n".to_vec())?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            }
            ExecBehavior::PartialMemOnly => {
                session.channel_success(channel)?;
                let payload = "===VARD_UNAME===\nLinux\n===VARD_STAT===\ncorrupt stat\n===VARD_MEM===\nMemTotal: 8192000 kB\nMemAvailable: 2048000 kB\n===VARD_DF===\ngarbage df line\n===VARD_PS===\n";
                session.data(channel, payload.as_bytes().to_vec())?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            }
        }
        Ok(())
    }
}

async fn start_metrics_server(
    host_key: PrivateKey,
    behavior: ExecBehavior,
) -> (
    SocketAddr,
    Arc<MetricsServerState>,
    tokio::task::JoinHandle<()>,
) {
    let state = Arc::new(MetricsServerState::new(behavior));
    let mut srv = MetricsTestServer {
        state: Arc::clone(&state),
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
    let task = tokio::spawn(async move {
        let _ = srv.run_on_socket(config, &listener).await;
    });
    (addr, state, task)
}

async fn recv_pty_until(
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
async fn exec_collector_reuses_transport_session_and_parses_linux_cpu_mem_disk_and_processes() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, srv_state, srv_task) =
        start_metrics_server(host_key.clone(), ExecBehavior::LinuxSequence).await;

    let kh_path = temp_known_hosts_path("reuse-and-parse");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let (pool, _feed) = SessionPool::new(|| {});
    let mut cfg = SshConnectConfig::new(
        HostId(101),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    // Open a PTY channel first, then reuse the exact same Transport Session for metrics Exec.
    let mut pty = pool.open_pty(&cfg).await.expect("open pty");
    let _ = recv_pty_until(&mut pty.rx_pty_output, "PTY-READY", Duration::from_secs(3)).await;

    let transport = pool.acquire_session(&cfg).await.expect("acquire pooled");
    assert_eq!(transport.session_id(), pty.session_id);

    let mut collector = MetricsCollector::new(transport, Some(PaneId(7)), Duration::from_secs(3));

    // Poll 1: establishes /proc/stat baseline, still returns memory, disks, and sorted processes.
    let s1 = collector.collect_once().await;
    assert_eq!(s1.host_id, HostId(101));
    assert_eq!(s1.pane_id, Some(PaneId(7)));
    assert_eq!(s1.status, MetricsStatus::Active);
    assert_eq!(s1.cpu_tenths, None);
    assert_eq!(s1.mem_total_kib, 16_384_000);
    assert_eq!(s1.mem_used_kib, 6_144_000);
    assert_eq!(s1.disks.len(), 2);
    assert_eq!(s1.disks[0].mount, "/");
    assert_eq!(s1.disks[0].used_kib, 41_943_040);
    assert_eq!(s1.disks[0].total_kib, 104_857_600);
    assert_eq!(s1.disks[1].mount, "/var/lib/data");
    assert_eq!(s1.processes.len(), 3);
    assert_eq!(s1.processes[0].pid, 42);
    assert_eq!(s1.processes[0].command, "nginx: worker");
    assert_eq!(s1.processes[0].cpu_tenths, 185);
    assert_eq!(s1.processes[1].pid, 102);

    // Poll 2: computes exact delta CPU % = (400 - 300) / 400 = 25.0% (250 tenths).
    let s2 = collector.collect_once().await;
    assert_eq!(s2.status, MetricsStatus::Active);
    assert_eq!(s2.cpu_tenths, Some(250));
    assert_eq!(s2.sample_seq, 2);

    // Strictly ONE Transport Session & ONE auth total across PTY + 2 metrics Exec channels!
    assert_eq!(srv_state.new_client_count.load(Ordering::SeqCst), 1);
    assert_eq!(srv_state.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(srv_state.exec_count.load(Ordering::SeqCst), 2);
    assert_eq!(pool.active_session_count(), 1);

    // Verify Exec command is strictly read-only and deploys zero remote agents.
    let cmds = srv_state.exec_commands.lock().await;
    assert_eq!(cmds[0], METRICS_EXEC_COMMAND);
    for forbidden in [
        "curl",
        "wget",
        "chmod",
        "systemctl",
        "nohup",
        "tee ",
        " >",
        ">>",
    ] {
        assert!(
            !METRICS_EXEC_COMMAND.contains(forbidden),
            "read-only metrics Exec command must never contain {forbidden:?}"
        );
    }
    // Every stderr redirect must only target `/dev/null`.
    assert!(
        METRICS_EXEC_COMMAND
            .replace("2>/dev/null", "")
            .find('>')
            .is_none(),
        "read-only metrics Exec command must never redirect output to any file"
    );

    drop(pty);
    pool.disconnect_all().await;
    srv_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabling_metrics_poller_aborts_immediately_and_sends_zero_further_exec_requests() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, srv_state, srv_task) =
        start_metrics_server(host_key.clone(), ExecBehavior::LinuxSequence).await;

    let kh_path = temp_known_hosts_path("hard-disable");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let (pool, _feed) = SessionPool::new(|| {});
    let mut cfg = SshConnectConfig::new(
        HostId(202),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut pty = pool.open_pty(&cfg).await.expect("open pty");
    let _ = recv_pty_until(&mut pty.rx_pty_output, "PTY-READY", Duration::from_secs(3)).await;
    let transport = pool.acquire_session(&cfg).await.expect("acquire pooled");

    let (wake_tx, mut wakes) = tokio::sync::mpsc::channel(2);
    let (mut poller, mut rx_samples) = spawn_metrics_poller(
        &tokio::runtime::Handle::current(),
        transport.clone(),
        Some(PaneId(1)),
        MetricsPollerConfig {
            interval: Duration::from_millis(40),
            sample_timeout: Duration::from_secs(2),
            channel_capacity: 16,
        },
        move || {
            let _ = wake_tx.try_send(());
        },
    );

    // Wait for at least 2 samples to confirm background polling is active.
    let first = tokio::time::timeout(Duration::from_secs(3), rx_samples.recv())
        .await
        .expect("sample 1 timeout")
        .expect("sample 1");
    let second = tokio::time::timeout(Duration::from_secs(3), rx_samples.recv())
        .await
        .expect("sample 2 timeout")
        .expect("sample 2");
    assert_eq!(first.status, MetricsStatus::Active);
    assert_eq!(second.cpu_tenths, Some(250));
    // The poller publishes each sample before invoking the wake callback. A receiver
    // on another executor thread may have already drained the second sample.
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(3), wakes.recv())
            .await
            .expect("wake timeout")
            .expect("poller stopped before waking");
    }

    // Hard one-click disable: stop() aborts the task immediately.
    poller.stop();
    assert!(!poller.is_running());

    // Give any already-dispatched kernel packet a brief 40ms settle window, then assert ZERO new Execs.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let exec_count_after_stop = srv_state.exec_count.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(260)).await;
    assert_eq!(
        srv_state.exec_count.load(Ordering::SeqCst),
        exec_count_after_stop,
        "disabling metrics MUST stop all scheduling and send zero further Exec requests"
    );

    // Also verify abort-on-drop semantics (used for pause/resume & reconnect recovery in #16).
    let (poller2, mut rx2) = spawn_metrics_poller(
        &tokio::runtime::Handle::current(),
        transport,
        Some(PaneId(1)),
        MetricsPollerConfig {
            interval: Duration::from_millis(40),
            sample_timeout: Duration::from_secs(2),
            channel_capacity: 16,
        },
        || {},
    );
    let _ = tokio::time::timeout(Duration::from_secs(3), rx2.recv())
        .await
        .expect("poller2 sample timeout")
        .expect("poller2 sample");
    drop(poller2);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let exec_count_after_drop = srv_state.exec_count.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert_eq!(
        srv_state.exec_count.load(Ordering::SeqCst),
        exec_count_after_drop,
        "dropping MetricsPollerHandle MUST abort polling and send zero further Exec requests"
    );

    // Sibling PTY channel sharing the Transport Session MUST remain healthy!
    pty.tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"alive")))
        .expect("send pty");
    let echo = recv_pty_until(&mut pty.rx_pty_output, "ECHO:alive", Duration::from_secs(3)).await;
    assert!(echo.contains("ECHO:alive"));
    assert_eq!(srv_state.auth_count.load(Ordering::SeqCst), 1);

    drop(pty);
    pool.disconnect_all().await;
    srv_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_linux_malformed_partial_and_rejected_exec_degrade_gracefully_without_disconnecting_transport()
 {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, srv_state, srv_task) =
        start_metrics_server(host_key.clone(), ExecBehavior::NonLinuxDarwin).await;

    let kh_path = temp_known_hosts_path("degrade-gracefully");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let (pool, _feed) = SessionPool::new(|| {});
    let mut cfg = SshConnectConfig::new(
        HostId(303),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let transport = pool.acquire_session(&cfg).await.expect("acquire");
    let mut collector = MetricsCollector::new(transport.clone(), None, Duration::from_secs(3));

    // 1. Non-Linux (Darwin) without /proc -> Unsupported.
    let darwin = collector.collect_once().await;
    assert!(
        matches!(darwin.status, MetricsStatus::Unsupported { ref reason } if reason.contains("Darwin")),
        "expected Unsupported for Darwin, got {:?}",
        darwin.status
    );

    // 2. Malformed garbage output -> Degraded.
    *srv_state.behavior.lock().await = ExecBehavior::MalformedGarbage;
    let garbage = collector.collect_once().await;
    assert!(
        matches!(garbage.status, MetricsStatus::Degraded { .. }),
        "expected Degraded for malformed output, got {:?}",
        garbage.status
    );

    // 3. Partial output (valid meminfo, broken stat & df) -> preserves meminfo + Degraded.
    *srv_state.behavior.lock().await = ExecBehavior::PartialMemOnly;
    let partial = collector.collect_once().await;
    assert!(
        matches!(partial.status, MetricsStatus::Degraded { .. }),
        "expected Degraded for partial output, got {:?}",
        partial.status
    );
    assert_eq!(partial.mem_total_kib, 8_192_000);
    assert_eq!(partial.mem_used_kib, 6_144_000);

    // 4. Server rejects Exec request -> Degraded without disconnecting Transport Session.
    *srv_state.behavior.lock().await = ExecBehavior::RejectExec;
    let rejected = collector.collect_once().await;
    assert!(
        matches!(rejected.status, MetricsStatus::Degraded { .. }),
        "expected Degraded when server rejects exec, got {:?}",
        rejected.status
    );
    assert!(!transport.is_closed());
    assert_eq!(srv_state.auth_count.load(Ordering::SeqCst), 1);

    pool.disconnect_all().await;
    srv_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[test]
fn metrics_exec_command_groups_posix_ps_fallback_before_head_pipe() {
    assert!(
        METRICS_EXEC_COMMAND.contains(
            "(ps -eo pid=,user=,pcpu=,pmem=,rss=,comm= --sort=-pcpu 2>/dev/null || ps -eo pid=,user=,pcpu=,pmem=,rss=,comm= 2>/dev/null || true) | head -n 15"
        ),
        "POSIX ps fallback must be grouped in a subshell before `| head -n 15` so non-GNU `ps --sort` failure is not masked by head exit 0: {METRICS_EXEC_COMMAND}"
    );
}
