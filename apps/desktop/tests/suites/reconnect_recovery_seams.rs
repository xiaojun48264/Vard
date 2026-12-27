use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Component, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, MetricsStatus, OpenHostTarget, PaneId,
    SftpTransferStatus, TunnelDraft, TunnelKind, TunnelStatus, WorkspaceHost,
};
use bytes::Bytes;
use rune::{Env, Runtime};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, start_stream};
use russh::{Channel, ChannelId, Pty};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};
use sha2::{Digest, Sha256};
use ssh_core::{
    MetricsPollerConfig, ReconnectPolicy, SshAuthMethod, SshConnectConfig, TransportSessionState,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use vard_desktop::auth_dialog::AuthDialogAction;
use vard_desktop::tick::{FrameCtx, TickInput, run_tick};
use vard_desktop::{
    AppState, DesktopApp, DesktopHost, RECONNECT_NOW_BUTTON_KEY, STATUS_BANNER_KEY,
    SshLaunchConfig, view,
};

// ---- Full-capability in-process SSH2 server (PTY + SFTP v3 + direct-tcpip + Exec Metrics) ----

#[derive(Default)]
struct FullServerMetrics {
    auth_count: AtomicUsize,
    pty_channel_count: AtomicUsize,
    sftp_subsystem_count: AtomicUsize,
    direct_tcpip_count: AtomicUsize,
    metrics_exec_count: AtomicUsize,
    sftp_writes_total: AtomicUsize,
    pty_received_inputs: Mutex<Vec<String>>,
}

struct FullFsSftpHandler {
    root: PathBuf,
    next_handle: AtomicU64,
    open_files: HashMap<SftpHandle, fs::File>,
    open_dirs: HashMap<SftpHandle, Option<Vec<File>>>,
    metrics: Arc<FullServerMetrics>,
    /// Optional gate: once `sftp_writes_total >= pause_writes_after`, signal `write_paused_notify`
    /// and pause subsequent writes until the connection is force-dropped (deterministic mid-transfer drop).
    pause_writes_after: Option<usize>,
    write_paused_notify: Arc<Notify>,
    pause_enabled: Arc<AtomicBool>,
}

impl FullFsSftpHandler {
    fn resolve_path(&self, remote_path: &str) -> Result<(PathBuf, String), StatusCode> {
        let mut rel = Vec::new();
        for seg in remote_path.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    rel.pop();
                }
                part => rel.push(part),
            }
        }
        let mut host_path = self.root.clone();
        for part in &rel {
            host_path.push(part);
        }
        for comp in host_path
            .strip_prefix(&self.root)
            .map_err(|_| StatusCode::PermissionDenied)?
            .components()
        {
            if matches!(comp, Component::ParentDir) {
                return Err(StatusCode::PermissionDenied);
            }
        }
        let canonical_remote = if rel.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", rel.join("/"))
        };
        Ok((host_path, canonical_remote))
    }

    fn metadata_to_attrs(meta: &fs::Metadata) -> FileAttributes {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(meta.len());
        if meta.is_dir() {
            attrs.set_dir(true);
            attrs.permissions = Some(attrs.permissions.unwrap_or(0) | 0o755);
        } else if meta.is_file() {
            attrs.set_regular(true);
            attrs.permissions = Some(attrs.permissions.unwrap_or(0) | 0o644);
        }
        if let Ok(modified) = meta.modified()
            && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
        {
            attrs.mtime = Some(dur.as_secs().min(u32::MAX as u64) as u32);
        }
        attrs
    }

    fn map_io_err(err: std::io::Error) -> StatusCode {
        match err.kind() {
            std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
            std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
            _ => StatusCode::Failure,
        }
    }

    fn ok_status(id: u32) -> Status {
        Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".to_owned(),
            language_tag: "en".to_owned(),
        }
    }
}

impl russh_sftp::server::Handler for FullFsSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version {
            version: version.min(3),
            extensions: HashMap::new(),
        })
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let (host_path, canonical) = self.resolve_path(&path)?;
        let attrs = fs::metadata(&host_path)
            .map(|m| Self::metadata_to_attrs(&m))
            .unwrap_or_else(|_| FileAttributes::empty());
        Ok(Name {
            id,
            files: vec![File::new(canonical, attrs)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let (host_path, _) = self.resolve_path(&path)?;
        let meta = fs::metadata(&host_path).map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: Self::metadata_to_attrs(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let (host_path, _) = self.resolve_path(&path)?;
        let mut entries = Vec::new();
        for entry in fs::read_dir(&host_path).map_err(Self::map_io_err)? {
            let entry = entry.map_err(Self::map_io_err)?;
            let meta = entry.metadata().map_err(Self::map_io_err)?;
            entries.push(File::new(
                entry.file_name().to_string_lossy().into_owned(),
                Self::metadata_to_attrs(&meta),
            ));
        }
        let handle = SftpHandle::from(format!(
            "dir-{}",
            self.next_handle.fetch_add(1, Ordering::Relaxed)
        ));
        self.open_dirs.insert(handle.clone(), Some(entries));
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let slot = self.open_dirs.get_mut(&handle).ok_or(StatusCode::Failure)?;
        match slot.take() {
            Some(files) => Ok(Name { id, files }),
            None => Err(StatusCode::Eof),
        }
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let (host_path, _) = self.resolve_path(&filename)?;
        if let Some(parent) = host_path.parent() {
            fs::create_dir_all(parent).map_err(Self::map_io_err)?;
        }
        let mut opts = fs::OpenOptions::new();
        if pflags.contains(OpenFlags::READ) || !pflags.contains(OpenFlags::WRITE) {
            opts.read(true);
        }
        if pflags.contains(OpenFlags::WRITE) {
            opts.write(true);
        }
        if pflags.contains(OpenFlags::CREATE) {
            opts.create(true);
        }
        if pflags.contains(OpenFlags::TRUNCATE) {
            opts.truncate(true);
        }
        let file = opts.open(&host_path).map_err(Self::map_io_err)?;
        let handle = SftpHandle::from(format!(
            "file-{}",
            self.next_handle.fetch_add(1, Ordering::Relaxed)
        ));
        self.open_files.insert(handle.clone(), file);
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let file = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(Self::map_io_err)?;
        let mut buf = vec![0u8; len as usize];
        let n = file.read(&mut buf).map_err(Self::map_io_err)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        if self.pause_enabled.load(Ordering::SeqCst)
            && let Some(limit) = self.pause_writes_after
            && self.metrics.sftp_writes_total.load(Ordering::SeqCst) >= limit
        {
            self.write_paused_notify.notify_waiters();
            // Hold the in-flight SFTP write open until the test drops the server connection.
            std::future::pending::<()>().await;
        }
        let file = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(Self::map_io_err)?;
        file.write_all(&data).map_err(Self::map_io_err)?;
        file.flush().map_err(Self::map_io_err)?;
        let total = self
            .metrics
            .sftp_writes_total
            .fetch_add(data.len(), Ordering::SeqCst)
            + data.len();
        if self.pause_enabled.load(Ordering::SeqCst)
            && let Some(limit) = self.pause_writes_after
            && total >= limit
        {
            self.write_paused_notify.notify_waiters();
        }
        Ok(Self::ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.open_files.remove(&handle);
        self.open_dirs.remove(&handle);
        Ok(Self::ok_status(id))
    }
}

#[derive(Clone)]
struct FullCapabilityHandler {
    sftp_root: PathBuf,
    generation: usize,
    metrics: Arc<FullServerMetrics>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    pty_channels: Arc<Mutex<HashSet<ChannelId>>>,
    pause_writes_after: Option<usize>,
    write_paused_notify: Arc<Notify>,
    pause_enabled: Arc<AtomicBool>,
}

impl russh::server::Handler for FullCapabilityHandler {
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
        self.pty_channels.lock().await.insert(channel);
        self.metrics
            .pty_channel_count
            .fetch_add(1, Ordering::SeqCst);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let banner = format!("SHELL-GEN-{}\r\n", self.generation);
        session.data(channel, banner.into_bytes())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.pty_channels.lock().await.contains(&channel) {
            return Ok(());
        }
        let text = String::from_utf8_lossy(data).into_owned();
        self.metrics.pty_received_inputs.lock().await.push(text);
        let mut resp = format!("G{}:", self.generation).into_bytes();
        resp.extend_from_slice(data);
        session.data(channel, resp)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let Some(channel) = self.channels.lock().await.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        self.metrics
            .sftp_subsystem_count
            .fetch_add(1, Ordering::SeqCst);
        session.channel_success(channel_id)?;
        let handler = FullFsSftpHandler {
            root: self.sftp_root.clone(),
            next_handle: AtomicU64::new(1),
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
            metrics: Arc::clone(&self.metrics),
            pause_writes_after: self.pause_writes_after,
            write_paused_notify: Arc::clone(&self.write_paused_notify),
            pause_enabled: Arc::clone(&self.pause_enabled),
        };
        tokio::spawn(async move {
            russh_sftp::server::run(channel.into_stream(), handler).await;
        });
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let seq = self
            .metrics
            .metrics_exec_count
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        session.channel_success(channel)?;
        let user_jiffies = 1000 + seq * 25;
        let idle_jiffies = 3000 + seq * 75;
        let payload = format!(
            "===VARD_UNAME===\nLinux\n\
             ===VARD_STAT===\ncpu  {user_jiffies} 0 500 {idle_jiffies} 0 0 0 0\n\
             ===VARD_MEM===\nMemTotal:       8192000 kB\nMemAvailable:   4096000 kB\n\
             ===VARD_DF===\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 104857600 41943040 62914560 40% /\n\
             ===VARD_PS===\n101 ops 12.5 4.2 128000 vard-worker\n"
        );
        session.data(channel, payload.into_bytes())?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.metrics
            .direct_tcpip_count
            .fetch_add(1, Ordering::SeqCst);
        let target = format!("{host_to_connect}:{port_to_connect}");
        let Ok(upstream) = TcpStream::connect(&target).await else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut ssh_stream = channel.into_stream();
            let mut tcp = upstream;
            let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut tcp).await;
        });
        Ok(())
    }
}

struct FullTestServer {
    addr: SocketAddr,
    stop_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl FullTestServer {
    #[allow(clippy::too_many_arguments)]
    async fn start(
        bind_addr: SocketAddr,
        host_key: PrivateKey,
        sftp_root: PathBuf,
        generation: usize,
        metrics: Arc<FullServerMetrics>,
        pause_writes_after: Option<usize>,
        write_paused_notify: Arc<Notify>,
        pause_enabled: Arc<AtomicBool>,
    ) -> Self {
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind(bind_addr).await.expect("bind server");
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
                                let handler = FullCapabilityHandler {
                                    sftp_root: sftp_root.clone(),
                                    generation,
                                    metrics: Arc::clone(&metrics),
                                    channels: Arc::new(Mutex::new(HashMap::new())),
                                    pty_channels: Arc::new(Mutex::new(HashSet::new())),
                                    pause_writes_after,
                                    write_paused_notify: Arc::clone(&write_paused_notify),
                                    pause_enabled: Arc::clone(&pause_enabled),
                                };
                                conns.spawn(async move {
                                    if let Ok((_handle, fut)) =
                                        start_stream(cfg, stream, handler).await
                                    {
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

async fn start_tcp_echo_server(prefix: &'static [u8]) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut out = Vec::with_capacity(prefix.len() + n);
                    out.extend_from_slice(prefix);
                    out.extend_from_slice(&buf[..n]);
                    if sock.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, task)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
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
fn full_multiplexed_reconnect_recovers_two_pty_panes_tunnel_sftp_and_metrics_with_divider() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");

    let remote_dir = TempDir::new().expect("remote dir");
    let local_dir = TempDir::new().expect("local dir");
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(FullServerMetrics::default());
    let write_paused_notify = Arc::new(Notify::new());
    let pause_enabled = Arc::new(AtomicBool::new(true));

    // Create a 384 KiB payload to upload; server pauses after >= 96 KiB so the transfer is mid-flight at drop.
    let payload: Vec<u8> = (0..(384 * 1024))
        .map(|i| ((i * 53 + 17) % 251) as u8)
        .collect();
    let expected_sha256 = sha256_hex(&payload);
    let local_file = local_dir.path().join("release-bundle.bin");
    fs::write(&local_file, &payload).expect("write local payload");

    let (ssh_addr, echo_addr, server1, echo_task) = server_rt.block_on(async {
        let (echo_addr, echo_task) = start_tcp_echo_server(b"TUN:").await;
        let server1 = FullTestServer::start(
            "127.0.0.1:0".parse().expect("addr"),
            host_key.clone(),
            remote_dir.path().to_path_buf(),
            1,
            Arc::clone(&metrics),
            Some(96 * 1024),
            Arc::clone(&write_paused_notify),
            Arc::clone(&pause_enabled),
        )
        .await;
        (server1.addr, echo_addr, server1, echo_task)
    });

    let mut connect = SshConnectConfig::new(
        HostId(500),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    connect.known_hosts_path = Some(local_dir.path().join("known_hosts"));
    connect.keepalive_interval = Some(Duration::from_secs(5));
    connect.keepalive_max = 2;
    // Long initial backoff (30s) so we also verify manual `AppCommand::ReconnectHost` wakes it immediately.
    connect.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(60),
        max_attempts: None,
        jitter_percent: 0,
    };

    let launch = SshLaunchConfig {
        host_label: "prod-app-01".to_owned(),
        environment: Environment::Prod,
        connect,
    };

    // 1. Open Pane 1 on HostId(500) + fast metrics polling.
    let mut host = DesktopHost::connect_ssh(PaneId(1), launch.clone());
    host.set_metrics_poller_config_for_test(MetricsPollerConfig {
        interval: Duration::from_millis(60),
        sample_timeout: Duration::from_secs(2),
        channel_capacity: 16,
    });
    let mut state = AppState::from_layout(&host.workspace_layout());
    state.transport_state = TransportSessionState::Connecting;
    let mut now = 0.0;

    // Open Pane 2 targeting the SAME HostId(500) on the SAME shared Transport Session.
    let pane2_out = host
        .open_pooled_pane_with_launch(launch, OpenHostTarget::CurrentTabSplit)
        .expect("open second pooled pane");
    let pane2_id = pane2_out.pane_id;
    state.terminals.insert(
        pane2_id,
        feature_terminal_surface::TerminalSurfaceState::with_initial_state(pane2_id, true, false),
    );
    state.workspace_layout = host.workspace_layout();
    // Operator explicitly unlocked both prod Panes for this reconnect-recovery scenario.
    state.set_pane_read_only_lock(PaneId(1), false);
    state.set_pane_read_only_lock(pane2_id, false);

    // Wait for BOTH Panes to receive initial gen-1 shell banner and initial metrics sample.
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(5),
        |st, _h, _ev| {
            let p1 = st
                .terminal(PaneId(1))
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("SHELL-GEN-1"));
            let p2 = st
                .terminal(pane2_id)
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("SHELL-GEN-1"));
            let metrics_ok = *st.metrics_bar.status() == MetricsStatus::Active;
            p1 && p2 && metrics_ok
        },
    );

    assert_eq!(
        metrics.auth_count.load(Ordering::SeqCst),
        1,
        "2 PTY Panes + Metrics must multiplex over ONE authenticated Transport Session"
    );

    // Write distinct pre-disconnect scrollback markers into BOTH Panes.
    state.push_input(TickInput::Command(AppCommand::SendPtyBytes {
        pane_id: PaneId(1),
        bytes: Bytes::from_static(b"PRE-DROP-PANE-1\r\n"),
    }));
    state.push_input(TickInput::Command(AppCommand::SendPtyBytes {
        pane_id: pane2_id,
        bytes: Bytes::from_static(b"PRE-DROP-PANE-2\r\n"),
    }));
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(4),
        |st, _h, _ev| {
            let p1 = st
                .terminal(PaneId(1))
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("PRE-DROP-PANE-1"));
            let p2 = st
                .terminal(pane2_id)
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("PRE-DROP-PANE-2"));
            p1 && p2
        },
    );

    // 2. Start 1 `-L` Tunnel bound to an explicit free local port so we verify exact port rebuild.
    let tunnel_bind_port = server_rt.block_on(async {
        let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe port");
        probe.local_addr().expect("probe addr").port()
    });
    state.push_input(TickInput::Command(AppCommand::TunnelSave {
        draft: TunnelDraft {
            id: None,
            host_id: HostId(500),
            name: "Local Echo".to_owned(),
            kind: TunnelKind::Local,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: tunnel_bind_port,
            target_host: Some(echo_addr.ip().to_string()),
            target_port: Some(echo_addr.port()),
            auto_start: false,
        },
    }));
    let save_events = pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(3),
        |_st, _h, evs| {
            evs.iter()
                .any(|e| matches!(e, AppEvent::TunnelSaved { .. }))
        },
    );
    let tunnel_id = save_events
        .iter()
        .find_map(|e| match e {
            AppEvent::TunnelSaved { tunnel_id, .. } => Some(*tunnel_id),
            _ => None,
        })
        .expect("tunnel saved");

    state.push_input(TickInput::Command(AppCommand::TunnelStart { tunnel_id }));
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(4),
        |_st, _h, evs| {
            evs.iter().any(|e| {
                matches!(
                    e,
                    AppEvent::TunnelStatusChanged {
                        tunnel_id: tid,
                        status: TunnelStatus::Active,
                        ..
                    } if *tid == tunnel_id
                )
            })
        },
    );

    // Verify -L Tunnel works before drop.
    server_rt.block_on(async {
        let mut s = TcpStream::connect(("127.0.0.1", tunnel_bind_port))
            .await
            .expect("connect -L before drop");
        s.write_all(b"before-drop").await.expect("write");
        let mut buf = [0u8; 15];
        s.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"TUN:before-drop");
    });

    // 3. Start large-file SFTP upload and pump ticks until >= 96 KiB written & paused mid-flight.
    state.push_input(TickInput::Command(AppCommand::SftpUploadFiles {
        host_id: HostId(500),
        local_paths: vec![local_file],
        remote_dir: "/".to_owned(),
    }));
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(5),
        |_st, _h, _ev| metrics.sftp_writes_total.load(Ordering::SeqCst) >= 96 * 1024,
    );
    assert!(
        metrics.sftp_writes_total.load(Ordering::SeqCst) >= 96 * 1024
            && metrics.sftp_writes_total.load(Ordering::SeqCst) < payload.len(),
        "SFTP transfer should be partially uploaded before disconnect (written={})",
        metrics.sftp_writes_total.load(Ordering::SeqCst)
    );

    // 4. FORCE-DROP THE SERVER CONNECTION!
    server_rt.block_on(server1.hard_stop());

    // Verify transition into Reconnecting while preserving BOTH Panes' VT scrollback!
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
    assert!(
        matches!(
            state.transport_state,
            TransportSessionState::Reconnecting { attempt: 1 }
        ),
        "expected Reconnecting {{ attempt: 1 }}, got {:?}",
        state.transport_state
    );
    assert!(
        state
            .terminal(PaneId(1))
            .expect("pane 1")
            .snapshot()
            .grid
            .plain_text()
            .contains("PRE-DROP-PANE-1"),
        "Pane 1 VT scrollback MUST be preserved during Reconnecting"
    );
    assert!(
        state
            .terminal(pane2_id)
            .expect("pane 2")
            .snapshot()
            .grid
            .plain_text()
            .contains("PRE-DROP-PANE-2"),
        "Pane 2 VT scrollback MUST be preserved during Reconnecting"
    );
    assert!(
        !host.is_metrics_polling(),
        "metrics poller should pause while Transport Session is Reconnecting"
    );

    // 5. Restart server on the EXACT SAME port (gen 2, SFTP write pause disabled) and trigger
    // manual `AppCommand::ReconnectHost` to wake the 30s backoff immediately!
    pause_enabled.store(false, Ordering::SeqCst);
    let exec_count_before_reconnect = metrics.metrics_exec_count.load(Ordering::SeqCst);
    let server2 = server_rt.block_on(FullTestServer::start(
        ssh_addr,
        host_key,
        remote_dir.path().to_path_buf(),
        2,
        Arc::clone(&metrics),
        None,
        Arc::clone(&write_paused_notify),
        Arc::clone(&pause_enabled),
    ));

    let manual_start = Instant::now();
    state.push_input(TickInput::Command(AppCommand::ReconnectHost {
        host_id: HostId(500),
    }));

    // Wait for TransportReconnected + BOTH Panes receiving divider & SHELL-GEN-2 + SFTP Completed + new metrics!
    let recovery_events = pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(8),
        |st, _h, _ev| {
            let p1_text = st
                .terminal(PaneId(1))
                .map(|t| t.snapshot().grid.plain_text())
                .unwrap_or_default();
            let p2_text = st
                .terminal(pane2_id)
                .map(|t| t.snapshot().grid.plain_text())
                .unwrap_or_default();
            let p1_ok = p1_text.contains("PRE-DROP-PANE-1")
                && p1_text.contains("Reconnected to prod-app-01")
                && p1_text.contains("SHELL-GEN-2");
            let p2_ok = p2_text.contains("PRE-DROP-PANE-2")
                && p2_text.contains("Reconnected to prod-app-01")
                && p2_text.contains("SHELL-GEN-2");
            let sftp_done = st
                .sftp
                .transfers()
                .iter()
                .any(|t| t.status == SftpTransferStatus::Completed);
            let metrics_resumed =
                metrics.metrics_exec_count.load(Ordering::SeqCst) > exec_count_before_reconnect;
            p1_ok && p2_ok && sftp_done && metrics_resumed
        },
    );

    assert!(
        manual_start.elapsed() < Duration::from_secs(8),
        "manual ReconnectHost must wake 30s backoff immediately"
    );
    assert!(
        recovery_events.iter().any(|e| matches!(
            e,
            AppEvent::HostReconnected {
                host_id: HostId(500),
                ..
            }
        )),
        "expected AppEvent::HostReconnected"
    );

    // 6. Verify BOTH Panes preserve scrollback, show divider, AND accept fresh interactive input!
    state.push_input(TickInput::Command(AppCommand::SendPtyBytes {
        pane_id: PaneId(1),
        bytes: Bytes::from_static(b"AFTER-P1\r\n"),
    }));
    state.push_input(TickInput::Command(AppCommand::SendPtyBytes {
        pane_id: pane2_id,
        bytes: Bytes::from_static(b"AFTER-P2\r\n"),
    }));
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(4),
        |st, _h, _ev| {
            let p1 = st
                .terminal(PaneId(1))
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("G2:AFTER-P1"));
            let p2 = st
                .terminal(pane2_id)
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("G2:AFTER-P2"));
            p1 && p2
        },
    );
    let p1_final = state
        .terminal(PaneId(1))
        .expect("pane 1")
        .snapshot()
        .grid
        .plain_text();
    let p2_final = state
        .terminal(pane2_id)
        .expect("pane 2")
        .snapshot()
        .grid
        .plain_text();
    assert!(p1_final.contains("PRE-DROP-PANE-1") && p1_final.contains("G2:AFTER-P1"));
    assert!(p2_final.contains("PRE-DROP-PANE-2") && p2_final.contains("G2:AFTER-P2"));

    // 7. Verify `-L` Tunnel automatically resumed forwarding on the rebuilt Transport Session!
    server_rt.block_on(async {
        let mut s = TcpStream::connect(("127.0.0.1", tunnel_bind_port))
            .await
            .expect("connect rebuilt -L tunnel after reconnect");
        s.write_all(b"after-reconnect").await.expect("write");
        let mut buf = [0u8; 19];
        s.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"TUN:after-reconnect");
    });

    // 8. Verify SFTP resumed from partial offset and final remote file has exact byte + SHA-256 integrity!
    let completed_transfer = state
        .sftp
        .transfers()
        .iter()
        .find(|t| t.status == SftpTransferStatus::Completed)
        .expect("completed SFTP transfer");
    assert!(
        completed_transfer.resumed_from_offset > 0
            && completed_transfer.resumed_from_offset < payload.len() as u64,
        "expected SFTP transfer to resume from partial offset, got {}",
        completed_transfer.resumed_from_offset
    );
    let uploaded_bytes =
        fs::read(remote_dir.path().join("release-bundle.bin")).expect("read uploaded remote file");
    assert_eq!(uploaded_bytes.len(), payload.len());
    assert_eq!(sha256_hex(&uploaded_bytes), expected_sha256);

    // 9. Verify lightweight Metrics resumed active polling over the new Transport Session!
    assert!(host.is_metrics_polling());
    assert!(
        metrics.metrics_exec_count.load(Ordering::SeqCst) > exec_count_before_reconnect,
        "expected metrics Exec samples to resume after reconnect"
    );

    drop(host);
    echo_task.abort();
    server_rt.block_on(server2.hard_stop());
}

#[test]
fn auto_tmux_attach_mode_preserves_scrollback_and_runs_tmux_attach_after_reconnect() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");

    let remote_dir = TempDir::new().expect("remote dir");
    let local_dir = TempDir::new().expect("local dir");
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(FullServerMetrics::default());
    let notify = Arc::new(Notify::new());
    let pause_flag = Arc::new(AtomicBool::new(false));

    let server1 = server_rt.block_on(FullTestServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key.clone(),
        remote_dir.path().to_path_buf(),
        1,
        Arc::clone(&metrics),
        None,
        Arc::clone(&notify),
        Arc::clone(&pause_flag),
    ));
    let ssh_addr = server1.addr;

    let mut connect = SshConnectConfig::new(
        HostId(501),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    connect.known_hosts_path = Some(local_dir.path().join("known_hosts"));
    connect.auto_tmux_session = Some("prod-ops".to_owned());
    connect.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(150),
        max_attempts: None,
        jitter_percent: 0,
    };

    let launch = SshLaunchConfig {
        host_label: "tmux-host".to_owned(),
        environment: Environment::Staging,
        connect,
    };

    let mut host = DesktopHost::connect_ssh(PaneId(1), launch);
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

    state.push_input(TickInput::Command(AppCommand::SendPtyBytes {
        pane_id: PaneId(1),
        bytes: Bytes::from_static(b"KEEP-TMUX-HISTORY\r\n"),
    }));
    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(4),
        |st, _h, _ev| {
            st.terminal(PaneId(1))
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("KEEP-TMUX-HISTORY"))
        },
    );

    // Drop and restart on same port.
    server_rt.block_on(server1.hard_stop());
    let server2 = server_rt.block_on(FullTestServer::start(
        ssh_addr,
        host_key,
        remote_dir.path().to_path_buf(),
        2,
        Arc::clone(&metrics),
        None,
        Arc::clone(&notify),
        Arc::clone(&pause_flag),
    ));

    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(6),
        |st, _h, _ev| {
            let text = st
                .terminal(PaneId(1))
                .map(|t| t.snapshot().grid.plain_text())
                .unwrap_or_default();
            text.contains("SHELL-GEN-2")
                && text.contains("KEEP-TMUX-HISTORY")
                && text.contains("tmux attach -t 'prod-ops'")
        },
    );

    let received_inputs =
        server_rt.block_on(async { metrics.pty_received_inputs.lock().await.clone() });
    let tmux_count = received_inputs
        .iter()
        .filter(|s| s.contains("tmux attach -t 'prod-ops' || tmux new -s 'prod-ops'"))
        .count();
    assert!(
        tmux_count >= 2,
        "expected server PTY to receive automatic tmux attach command on both initial open and reconnect, got {received_inputs:?}"
    );
    let final_text = state
        .terminal(PaneId(1))
        .expect("pane 1")
        .snapshot()
        .grid
        .plain_text();
    assert!(
        final_text.contains("KEEP-TMUX-HISTORY"),
        "auto_tmux_session reconnect must still preserve prior VT scrollback"
    );

    drop(host);
    server_rt.block_on(server2.hard_stop());
}

#[test]
fn disabled_metrics_remains_silent_after_reconnect() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");

    let remote_dir = TempDir::new().expect("remote dir");
    let local_dir = TempDir::new().expect("local dir");
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(FullServerMetrics::default());
    let notify = Arc::new(Notify::new());
    let pause_flag = Arc::new(AtomicBool::new(false));

    let server1 = server_rt.block_on(FullTestServer::start(
        "127.0.0.1:0".parse().expect("addr"),
        host_key.clone(),
        remote_dir.path().to_path_buf(),
        1,
        Arc::clone(&metrics),
        None,
        Arc::clone(&notify),
        Arc::clone(&pause_flag),
    ));
    let ssh_addr = server1.addr;

    let mut connect = SshConnectConfig::new(
        HostId(502),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    connect.known_hosts_path = Some(local_dir.path().join("known_hosts"));
    connect.reconnect_policy = ReconnectPolicy {
        enabled: true,
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(150),
        max_attempts: None,
        jitter_percent: 0,
    };

    let mut host = DesktopHost::connect_ssh(
        PaneId(1),
        SshLaunchConfig {
            host_label: "silent-metrics".to_owned(),
            environment: Environment::Dev,
            connect,
        },
    );
    host.set_metrics_poller_config_for_test(MetricsPollerConfig {
        interval: Duration::from_millis(50),
        sample_timeout: Duration::from_secs(2),
        channel_capacity: 16,
    });
    let mut state = AppState::from_layout(&host.workspace_layout());
    state.transport_state = TransportSessionState::Connecting;
    let mut now = 0.0;

    // Disable metrics explicitly before reconnect.
    state.push_input(TickInput::Command(AppCommand::SetMetricsEnabled(false)));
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
    assert!(!host.is_metrics_polling());
    let exec_before = metrics.metrics_exec_count.load(Ordering::SeqCst);

    server_rt.block_on(server1.hard_stop());
    let server2 = server_rt.block_on(FullTestServer::start(
        ssh_addr,
        host_key,
        remote_dir.path().to_path_buf(),
        2,
        Arc::clone(&metrics),
        None,
        Arc::clone(&notify),
        Arc::clone(&pause_flag),
    ));

    pump_until(
        &mut state,
        &mut host,
        &mut now,
        Duration::from_secs(6),
        |st, _h, _ev| {
            st.terminal(PaneId(1))
                .is_some_and(|t| t.snapshot().grid.plain_text().contains("SHELL-GEN-2"))
        },
    );
    std::thread::sleep(Duration::from_millis(200));

    assert!(
        !host.is_metrics_polling(),
        "disabled metrics must NOT re-enable on reconnect"
    );
    assert_eq!(
        metrics.metrics_exec_count.load(Ordering::SeqCst),
        exec_before,
        "ZERO metrics Exec requests may fire after reconnect when disabled"
    );

    drop(host);
    server_rt.block_on(server2.hard_stop());
}

#[test]
fn headless_reconnecting_banner_renders_within_bounds_and_triggers_manual_reconnect_command() {
    let mut app = DesktopApp::new_loopback();
    let host_id = app.host.summary().host_id;
    app.app_state
        .host_transport_states
        .insert(host_id, TransportSessionState::Reconnecting { attempt: 2 });
    app.app_state
        .host_transport_errors
        .insert(host_id, "SSH keepalive timeout".to_owned());
    app.step_tick_for_test(0.05);

    let mut rt = Runtime::new(app, view, (960.0, 620.0), Env::new(true, 1.0));
    rt.frame(1.0 / 60.0);

    let [bx, by, bw, bh] = rt
        .presented(STATUS_BANNER_KEY)
        .expect("reconnecting status banner must be rendered")
        .0;
    assert!(bw > 0.0 && bh > 0.0);
    assert!(bx >= -0.5 && by >= -0.5 && bx + bw <= 960.5 && by + bh <= 620.5);

    let [rx, ry, rw, rh] = rt
        .presented(RECONNECT_NOW_BUTTON_KEY)
        .expect("manual Reconnect Now button must be rendered in Reconnecting banner")
        .0;
    assert!(rw > 0.0 && rh > 0.0);
    assert!(rx >= -0.5 && ry >= -0.5 && rx + rw <= 960.5 && ry + rh <= 620.5);

    // Click the Reconnect Now button via Rune headless click seam and verify AppCommand::ReconnectHost runs.
    let before_count = rt.state.app_state.manual_reconnect_count;
    rt.click(RECONNECT_NOW_BUTTON_KEY);
    rt.frame(2.0 / 60.0);
    assert_eq!(
        rt.state.app_state.manual_reconnect_count,
        before_count + 1,
        "clicking Reconnect Now must dispatch AppCommand::ReconnectHost through the tick loop"
    );
}
