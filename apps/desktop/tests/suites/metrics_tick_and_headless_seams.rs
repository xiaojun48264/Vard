use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, DiskUsageSample, Environment, HostId, HostSummary, MetricsHost,
    MetricsSample, MetricsStatus, MetricsTarget, PaneId, PaneSummary, ProcessSample, PtySendResult,
    TabId, TerminalHost, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode,
    WorkspaceHost, WorkspaceSummary,
};
use feature_metrics_bar::{
    METRICS_BAR_KEY, METRICS_CPU_MEM_CHART_KEY, METRICS_DISK_CHART_KEY, METRICS_HEADER_KEY,
    METRICS_PROCESS_TABLE_KEY, METRICS_STATUS_BADGE_KEY, METRICS_TOGGLE_BTN_KEY,
};
use rune::{Env, Runtime};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{MetricsPollerConfig, SessionPool, SshAuthMethod, SshConnectConfig};
use tokio::net::TcpListener;
use vard_desktop::metrics_runtime::DesktopMetricsRuntime;
use vard_desktop::tick::{
    AppState, FrameCtx, TickHost, TickInput, phase_derive, phase_react, run_tick,
};
use vard_desktop::{DesktopApp, DesktopHost, SshLaunchConfig, on_key, view};
use vt_core::{GridPos, PtyOutbound, RenderSnapshot, VtControl, VtEffectEvent};

struct FakeMetricsTickHost {
    panes: BTreeMap<PaneId, PaneSummary>,
    focused: Option<PaneId>,
    queued_samples: Vec<MetricsSample>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    sync_calls: Vec<(bool, Option<PaneId>)>,
}

impl FakeMetricsTickHost {
    fn two_panes() -> Self {
        let mut panes = BTreeMap::new();
        panes.insert(
            PaneId(1),
            PaneSummary {
                pane_id: PaneId(1),
                tab_id: TabId(1),
                host_id: HostId(10),
                host_label: "dev-node".to_owned(),
                environment: Environment::Dev,
                title: "bash".to_owned(),
                cwd: Some("/home/dev".to_owned()),
                connected: true,
            },
        );
        panes.insert(
            PaneId(2),
            PaneSummary {
                pane_id: PaneId(2),
                tab_id: TabId(1),
                host_id: HostId(20),
                host_label: "prod-db".to_owned(),
                environment: Environment::Prod,
                title: "psql".to_owned(),
                cwd: Some("/var/lib/pg".to_owned()),
                connected: true,
            },
        );
        Self {
            panes,
            focused: Some(PaneId(1)),
            queued_samples: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
            sync_calls: Vec::new(),
        }
    }
}

impl TerminalHost for FakeMetricsTickHost {
    fn take_dirty_snapshot(&mut self, _pane_id: PaneId) -> Option<RenderSnapshot> {
        None
    }

    fn drain_vt_events(&mut self, _pane_id: PaneId) -> Vec<VtEffectEvent> {
        Vec::new()
    }

    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl WorkspaceHost for FakeMetricsTickHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: TabId(1),
            focused_pane_id: self.focused,
        }
    }

    fn focused_pane(&self) -> Option<PaneId> {
        self.focused
    }

    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        self.panes.get(&pane_id).cloned()
    }

    fn set_focused_pane(&mut self, pane_id: PaneId) {
        self.focused = Some(pane_id);
    }

    fn update_pane_title(&mut self, _pane_id: PaneId, _title: String) {}
    fn update_pane_cwd(&mut self, _pane_id: PaneId, _cwd: String) {}
    fn mark_layout_dirty(&mut self) {}
}

impl VaultHost for FakeMetricsTickHost {
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: 2,
            snippet_count: 0,
            tunnel_count: 0,
            ssh_config_diagnostics: Vec::new(),
            managed_export_enabled: false,
            managed_include_configured: false,
            auto_lock_timeout_secs: None,
            sync_right_drawer_across_tabs: false,
            last_error: None,
        }
    }

    fn host_summaries(&self) -> Vec<HostSummary> {
        Vec::new()
    }

    fn mark_vault_dirty(&mut self) {}
    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl app_kernel::HostExplorerHost for FakeMetricsTickHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SftpHost for FakeMetricsTickHost {
    fn drain_sftp_events(&mut self) -> Vec<app_kernel::SftpEvent> {
        Vec::new()
    }

    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_sftp_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl MetricsHost for FakeMetricsTickHost {
    fn drain_metrics_samples(&mut self) -> Vec<MetricsSample> {
        std::mem::take(&mut self.queued_samples)
    }

    fn focused_metrics_target(&self) -> Option<MetricsTarget> {
        let pane_id = self.focused?;
        let summary = self.panes.get(&pane_id)?;
        Some(MetricsTarget {
            pane_id,
            host_id: summary.host_id,
            host_label: summary.host_label.clone(),
        })
    }

    fn queue_metrics_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_metrics_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::TunnelHost for FakeMetricsTickHost {
    fn drain_tunnel_events(&mut self) -> Vec<app_kernel::TunnelEvent> {
        Vec::new()
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        None
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SnippetsHost for FakeMetricsTickHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        self.panes.values().cloned().collect()
    }

    fn snippet_focused_pane(&self) -> Option<PaneId> {
        self.focused
    }

    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeMetricsTickHost {
    fn send_vt_control(&mut self, _pane_id: PaneId, _ctrl: VtControl) -> bool {
        true
    }

    fn try_send_pty(&mut self, _pane_id: PaneId, _outbound: PtyOutbound) -> PtySendResult {
        PtySendResult::Sent
    }

    fn request_copy_selection(&mut self, _pane_id: PaneId, _start: GridPos, _end: GridPos) -> bool {
        false
    }

    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        Vec::new()
    }

    fn pop_command(&mut self) -> Option<AppCommand> {
        self.commands.pop_front()
    }

    fn take_layout_dirty(&mut self) -> bool {
        false
    }

    fn schedule_async_persist(&mut self) {}

    fn sync_metrics_collection(&mut self, enabled: bool, target_pane: Option<PaneId>) {
        self.sync_calls.push((enabled, target_pane));
    }
}

fn realistic_sample(host_id: HostId, pane_id: PaneId, seq: u64, cpu_tenths: u16) -> MetricsSample {
    MetricsSample {
        host_id,
        pane_id: Some(pane_id),
        sample_seq: seq,
        status: MetricsStatus::Active,
        cpu_tenths: Some(cpu_tenths),
        mem_used_kib: 6_291_456,
        mem_total_kib: 16_777_216,
        disks: vec![
            DiskUsageSample {
                mount: "/".to_owned(),
                filesystem: "/dev/sda1".to_owned(),
                used_kib: 40_000_000,
                total_kib: 100_000_000,
            },
            DiskUsageSample {
                mount: "/var/data".to_owned(),
                filesystem: "/dev/nvme0n1p1".to_owned(),
                used_kib: 72_000_000,
                total_kib: 100_000_000,
            },
        ],
        processes: vec![
            ProcessSample {
                pid: 412,
                user: "www-data".to_owned(),
                cpu_tenths: 245,
                mem_tenths: 28,
                rss_kib: 131_072,
                command: "nginx".to_owned(),
            },
            ProcessSample {
                pid: 891,
                user: "postgres".to_owned(),
                cpu_tenths: 112,
                mem_tenths: 94,
                rss_kib: 786_432,
                command: "postgres".to_owned(),
            },
        ],
    }
}

#[test]
fn tick_ingests_metrics_switches_target_on_focus_change_and_hard_disables_via_command() {
    let mut host = FakeMetricsTickHost::two_panes();
    let mut state = AppState::new(PaneId(1));
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    // Tick 1: Derive binds target to Pane 1 (Host 10) and notifies host poller sync.
    assert!(run_tick(&mut state, &mut host, &frame));
    assert_eq!(
        state.metrics_bar.target().map(|t| t.pane_id),
        Some(PaneId(1))
    );
    assert_eq!(host.sync_calls, vec![(true, Some(PaneId(1)))]);

    // Tick 2: Ingest drains metrics sample for Pane 1.
    host.queued_samples
        .push(realistic_sample(HostId(10), PaneId(1), 1, 320));
    assert!(run_tick(&mut state, &mut host, &frame));
    assert_eq!(state.metrics_bar.status(), &MetricsStatus::Active);
    assert_eq!(state.metrics_bar.latest_cpu_percent(), Some(32.0));

    // Tick 3: Switch focus to Pane 2 -> Derive switches monitoring target & syncs host poller.
    host.sync_calls.clear();
    state.push_input(TickInput::Command(AppCommand::FocusPane(PaneId(2))));
    assert!(run_tick(&mut state, &mut host, &frame));
    // Next tick derives focus change onto metrics target cleanly (or same tick via react).
    let _ = run_tick(&mut state, &mut host, &frame);
    assert_eq!(
        state.metrics_bar.target().map(|t| t.pane_id),
        Some(PaneId(2))
    );
    assert_eq!(
        state.metrics_bar.target().map(|t| t.host_id),
        Some(HostId(20))
    );
    assert!(host.sync_calls.contains(&(true, Some(PaneId(2)))));

    // Tick 4: One-click disable via AppCommand::SetMetricsEnabled(false).
    host.sync_calls.clear();
    state.push_input(TickInput::Command(AppCommand::SetMetricsEnabled(false)));
    assert!(run_tick(&mut state, &mut host, &frame));
    assert!(!state.metrics_bar.is_enabled());
    assert_eq!(state.metrics_bar.status(), &MetricsStatus::Disabled);
    assert_eq!(host.sync_calls, vec![(false, None)]);
}

#[test]
fn phase_derive_is_pure_and_defers_metrics_poller_sync_to_phase_react() {
    let mut host = FakeMetricsTickHost::two_panes();
    let mut state = AppState::new(PaneId(1));
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    // Calling phase_derive directly must compute the desired MetricsTarget purely with ZERO
    // side-effecting sync_metrics_collection calls!
    assert!(phase_derive(&mut state, &mut host, &frame));
    assert_eq!(
        state.metrics_bar.target().map(|t| t.pane_id),
        Some(PaneId(1))
    );
    assert!(
        host.sync_calls.is_empty(),
        "phase_derive must be pure and never spawn/abort metrics pollers, got {:?}",
        host.sync_calls
    );

    // Phase 3 (`React`) executes the side-effecting metrics poller synchronization.
    assert!(phase_react(&mut state, &mut host, &frame));
    assert_eq!(host.sync_calls, vec![(true, Some(PaneId(1)))]);

    // Changing focus after Derive must NOT be re-derived inside React: the projection waits for
    // the next frame's Derive phase, and React only flushes effects queued by that Derive.
    host.sync_calls.clear();
    host.focused = Some(PaneId(2));
    assert!(!phase_react(&mut state, &mut host, &frame));
    assert_eq!(
        state.metrics_bar.target().map(|t| t.pane_id),
        Some(PaneId(1)),
        "phase_react must never call feature derive"
    );
    assert!(
        host.sync_calls.is_empty(),
        "phase_react must not resync metrics without a new Derive projection"
    );
    assert!(phase_derive(&mut state, &mut host, &frame));
    assert_eq!(
        state.metrics_bar.target().map(|t| t.pane_id),
        Some(PaneId(2))
    );
    assert!(phase_react(&mut state, &mut host, &frame));
    assert_eq!(host.sync_calls, vec![(true, Some(PaneId(2)))]);
}

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_kh_path(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vard-desktop-metrics-{}-{id}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Clone)]
struct SimpleMetricsServer {
    exec_count: Arc<AtomicUsize>,
    auth_count: Arc<AtomicUsize>,
}

impl russh::server::Server for SimpleMetricsServer {
    type Handler = Self;
    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for SimpleMetricsServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.auth_count.fetch_add(1, Ordering::SeqCst);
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
        session.data(channel, b"ssh-ready\r\n".to_vec())?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let seq = self.exec_count.fetch_add(1, Ordering::SeqCst) + 1;
        session.channel_success(channel)?;
        let stat = if seq == 1 {
            "cpu  100 0 100 800 0 0 0 0 0 0"
        } else {
            "cpu  150 0 150 1100 0 0 0 0 0 0"
        };
        let payload = format!(
            "===VARD_UNAME===\nLinux\n===VARD_STAT===\n{stat}\n\
             ===VARD_MEM===\nMemTotal: 8192000 kB\nMemAvailable: 4096000 kB\n\
             ===VARD_DF===\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000000 500000 500000 50% /\n\
             ===VARD_PS===\n10 root 12.5 1.0 32768 sshd\n"
        );
        session.data(channel, payload.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desktop_metrics_runtime_polls_pooled_transport_and_sends_zero_exec_after_disable() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let exec_count = Arc::new(AtomicUsize::new(0));
    let auth_count = Arc::new(AtomicUsize::new(0));
    let mut srv = SimpleMetricsServer {
        exec_count: Arc::clone(&exec_count),
        auth_count: Arc::clone(&auth_count),
    };
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key.clone()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = srv.run_on_socket(config, &listener).await;
    });

    let kh_path = temp_kh_path("runtime-disable");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let (pool, _feed) = SessionPool::new(|| {});
    let mut cfg = SshConnectConfig::new(
        HostId(77),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    let transport = pool.acquire_session(&cfg).await.expect("acquire");

    let waker_slot = Arc::new(parking_lot::Mutex::new(None));
    let mut metrics_rt = DesktopMetricsRuntime::with_config(
        waker_slot,
        MetricsPollerConfig {
            interval: Duration::from_millis(40),
            sample_timeout: Duration::from_secs(2),
            channel_capacity: 16,
        },
    );
    metrics_rt.start_for_transport(
        &tokio::runtime::Handle::current(),
        transport,
        MetricsTarget {
            pane_id: PaneId(1),
            host_id: HostId(77),
            host_label: "ops@test".to_owned(),
        },
    );
    assert!(metrics_rt.is_polling());

    // Wait for at least 2 drained samples.
    let mut collected = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while collected.len() < 2 && Instant::now() < deadline {
        collected.extend(metrics_rt.drain_samples());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(collected.len() >= 2);
    assert_eq!(collected[1].status, MetricsStatus::Active);
    assert_eq!(collected[1].cpu_tenths, Some(250));
    assert_eq!(auth_count.load(Ordering::SeqCst), 1);

    // Hard disable -> immediately stops polling and sends ZERO further Exec requests.
    metrics_rt.set_enabled(false);
    assert!(!metrics_rt.is_polling());
    tokio::time::sleep(Duration::from_millis(40)).await;
    let count_after_disable = exec_count.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(240)).await;
    assert_eq!(exec_count.load(Ordering::SeqCst), count_after_disable);

    pool.disconnect_all().await;
    srv_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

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

#[test]
fn headless_metrics_bar_renders_charts_and_table_within_bounds_and_toggles_cleanly() {
    let win_w = 1040.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Inject realistic Linux samples into DesktopHost's metrics runtime and ingest via tick.
    let target = rt
        .state
        .app_state
        .metrics_bar
        .target()
        .cloned()
        .expect("focused pane target");
    rt.update(|app, _tx| {
        app.host.inject_metrics_sample_for_test(realistic_sample(
            target.host_id,
            target.pane_id,
            1,
            220,
        ));
        app.host.inject_metrics_sample_for_test(realistic_sample(
            target.host_id,
            target.pane_id,
            2,
            415,
        ));
        app.step_tick_for_test(t);
    });
    t += 1.0 / 60.0;
    rt.frame(t);

    assert_eq!(
        rt.state.app_state.metrics_bar.status(),
        &MetricsStatus::Active
    );
    assert_eq!(rt.state.app_state.metrics_bar.history().len(), 2);

    // Click the compact footer metrics summary trigger to open the floating 388px Metrics Popover.
    assert_within_window(
        &rt,
        feature_metrics_bar::METRICS_FOOTER_BTN_KEY,
        win_w,
        win_h,
    );
    let (fx, fy) = rt
        .find(feature_metrics_bar::METRICS_FOOTER_BTN_KEY)
        .expect("metrics footer trigger");
    rt.pointer_move(fx, fy);
    rt.pointer_down(fx, fy);
    rt.pointer_up(fx, fy);
    for _ in 0..45 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }

    // Verify MetricsBar popover, header, badge, toggle button, LineChart, BarChart, and Process Table all
    // render strictly within window bounds with zero overflow!
    for key in [
        METRICS_BAR_KEY,
        METRICS_HEADER_KEY,
        METRICS_STATUS_BADGE_KEY,
        METRICS_TOGGLE_BTN_KEY,
        METRICS_CPU_MEM_CHART_KEY,
        METRICS_DISK_CHART_KEY,
        METRICS_PROCESS_TABLE_KEY,
    ] {
        assert_within_window(&rt, key, win_w, win_h);
    }

    let bar_rect_open = assert_within_window(&rt, METRICS_BAR_KEY, win_w, win_h);

    // Click the one-click toggle button -> disables metrics, collapses charts/table cleanly.
    let (bx, by) = rt
        .find(METRICS_TOGGLE_BTN_KEY)
        .expect("metrics toggle button");
    rt.pointer_move(bx, by);
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    for _ in 0..45 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }

    assert!(!rt.state.app_state.metrics_bar.is_enabled());
    assert_eq!(
        rt.state.app_state.metrics_bar.status(),
        &MetricsStatus::Disabled
    );
    assert!(rt.presented(METRICS_CPU_MEM_CHART_KEY).is_none());
    assert!(rt.presented(METRICS_DISK_CHART_KEY).is_none());
    assert!(rt.presented(METRICS_PROCESS_TABLE_KEY).is_none());
    let bar_rect_closed = assert_within_window(&rt, METRICS_BAR_KEY, win_w, win_h);
    assert!(
        bar_rect_closed[3] < bar_rect_open[3],
        "disabled metrics bar should collapse vertically: open={bar_rect_open:?}, closed={bar_rect_closed:?}"
    );

    // Click toggle button again -> re-enables metrics and remounts charts/table within bounds.
    let (bx2, by2) = rt
        .find(METRICS_TOGGLE_BTN_KEY)
        .expect("re-enable metrics toggle button");
    rt.pointer_move(bx2, by2);
    rt.pointer_down(bx2, by2);
    rt.pointer_up(bx2, by2);
    for _ in 0..45 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }

    assert!(rt.state.app_state.metrics_bar.is_enabled());
    assert_within_window(&rt, METRICS_CPU_MEM_CHART_KEY, win_w, win_h);
    assert_within_window(&rt, METRICS_DISK_CHART_KEY, win_w, win_h);
    assert_within_window(&rt, METRICS_PROCESS_TABLE_KEY, win_w, win_h);
}

#[test]
fn desktop_host_connect_ssh_auto_streams_pooled_metrics_and_stops_on_disable() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let exec_count = Arc::new(AtomicUsize::new(0));
    let auth_count = Arc::new(AtomicUsize::new(0));

    let (addr, srv_task) = server_rt.block_on(async {
        let mut srv = SimpleMetricsServer {
            exec_count: Arc::clone(&exec_count),
            auth_count: Arc::clone(&auth_count),
        };
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key.clone()],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let _ = srv.run_on_socket(config, &listener).await;
        });
        (addr, task)
    });

    let kh_path = temp_kh_path("connect-ssh-auto-metrics");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(91),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    let launch = SshLaunchConfig {
        host_label: "ops@pooled-metrics".to_owned(),
        environment: Environment::Prod,
        connect: cfg,
    };

    let mut host = DesktopHost::connect_ssh(PaneId(1), launch);
    host.set_metrics_poller_config_for_test(MetricsPollerConfig {
        interval: Duration::from_millis(40),
        sample_timeout: Duration::from_secs(2),
        channel_capacity: 16,
    });
    let mut state = AppState::from_layout(&host.workspace_layout());
    let mut now = 0.0;

    // Wait for DesktopHost to connect via DesktopSessionBridge and automatically stream
    // at least 2 Exec metrics samples (delta CPU% becomes Some(25.0)) over the single transport.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        now += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
        if state.metrics_bar.status() == &MetricsStatus::Active
            && state.metrics_bar.latest_cpu_percent() == Some(25.0)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    assert!(host.is_metrics_polling());
    assert_eq!(state.metrics_bar.status(), &MetricsStatus::Active);
    assert_eq!(state.metrics_bar.latest_cpu_percent(), Some(25.0));
    assert_eq!(
        auth_count.load(Ordering::SeqCst),
        1,
        "metrics Exec must reuse the pooled SSH Transport Session with zero repeat auth"
    );
    assert_eq!(host.active_pooled_transport_count(), 1);

    // One-click disable via AppCommand -> stops poller immediately with ZERO further Execs.
    state.push_input(TickInput::Command(AppCommand::SetMetricsEnabled(false)));
    now += 0.02;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );
    assert!(!host.is_metrics_polling());
    assert_eq!(state.metrics_bar.status(), &MetricsStatus::Disabled);

    std::thread::sleep(Duration::from_millis(50));
    let exec_after_disable = exec_count.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(220));
    assert_eq!(
        exec_count.load(Ordering::SeqCst),
        exec_after_disable,
        "ZERO further Exec requests may be issued after disabling metrics"
    );

    drop(host);
    srv_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}
