use app_kernel::{
    AppCommand, AppEvent, DiskUsageSample, Environment, HostId, MetricsHost, MetricsSample,
    MetricsStatus, MetricsTarget, PaneId, ProcessSample,
};
use app_kit::EnvironmentTokens;
use feature_metrics_bar::{
    MAX_HISTORY_POINTS, METRICS_BAR_KEY, METRICS_CPU_MEM_CHART_KEY, METRICS_DISK_CHART_KEY,
    METRICS_PROCESS_TABLE_KEY, METRICS_TOGGLE_BTN_KEY, MetricsBarState,
};
use rune::TxHandler;
use rune_kit::SortDir;

struct FakeMetricsHost {
    target: Option<MetricsTarget>,
    queued_samples: Vec<MetricsSample>,
    commands: Vec<AppCommand>,
    events: Vec<AppEvent>,
}

impl FakeMetricsHost {
    fn new(target: Option<MetricsTarget>) -> Self {
        Self {
            target,
            queued_samples: Vec::new(),
            commands: Vec::new(),
            events: Vec::new(),
        }
    }
}

impl MetricsHost for FakeMetricsHost {
    fn drain_metrics_samples(&mut self) -> Vec<MetricsSample> {
        std::mem::take(&mut self.queued_samples)
    }

    fn focused_metrics_target(&self) -> Option<MetricsTarget> {
        self.target.clone()
    }

    fn queue_metrics_command(&mut self, cmd: AppCommand) {
        self.commands.push(cmd);
    }

    fn emit_metrics_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

fn sample_for(
    host_id: HostId,
    pane_id: PaneId,
    seq: u64,
    cpu_tenths: Option<u16>,
) -> MetricsSample {
    MetricsSample {
        host_id,
        pane_id: Some(pane_id),
        sample_seq: seq,
        status: MetricsStatus::Active,
        cpu_tenths,
        mem_used_kib: 6_000_000,
        mem_total_kib: 16_000_000,
        disks: vec![
            DiskUsageSample {
                mount: "/".to_owned(),
                filesystem: "/dev/sda1".to_owned(),
                used_kib: 40_000_000,
                total_kib: 100_000_000,
            },
            DiskUsageSample {
                mount: "/data".to_owned(),
                filesystem: "/dev/sdb1".to_owned(),
                used_kib: 75_000_000,
                total_kib: 100_000_000,
            },
        ],
        processes: vec![
            ProcessSample {
                pid: 42,
                user: "www-data".to_owned(),
                cpu_tenths: 215,
                mem_tenths: 14,
                rss_kib: 64_000,
                command: "nginx".to_owned(),
            },
            ProcessSample {
                pid: 108,
                user: "postgres".to_owned(),
                cpu_tenths: 95,
                mem_tenths: 82,
                rss_kib: 512_000,
                command: "postgres".to_owned(),
            },
        ],
    }
}

#[test]
fn derive_sync_target_is_pure_and_react_emits_target_changed_event() {
    let mut state = MetricsBarState::new();
    let mut host = FakeMetricsHost::new(Some(MetricsTarget {
        pane_id: PaneId(3),
        host_id: HostId(30),
        host_label: "prod-api".to_owned(),
    }));

    assert!(state.sync_target(&host));
    assert_eq!(state.target().map(|t| t.host_id), Some(HostId(30)));
    assert!(
        host.events.is_empty(),
        "Derive sync_target must not emit host events directly"
    );

    assert!(state.react_sync_target(&mut host));
    assert_eq!(
        host.events,
        vec![AppEvent::MetricsTargetChanged {
            pane_id: Some(PaneId(3)),
            host_id: Some(HostId(30)),
        }]
    );
    assert!(!state.react_sync_target(&mut host));
}

#[test]
fn ingest_updates_rolling_history_disk_bars_and_sortable_process_table_projection() {
    let mut state = MetricsBarState::new();
    let mut host = FakeMetricsHost::new(Some(MetricsTarget {
        pane_id: PaneId(1),
        host_id: HostId(10),
        host_label: "prod-api-1".to_owned(),
    }));

    assert!(state.sync_target(&host));
    assert_eq!(state.target().map(|t| t.host_id), Some(HostId(10)));

    // Feed more than MAX_HISTORY_POINTS samples to verify bounded rolling window.
    for seq in 1..=(MAX_HISTORY_POINTS as u64 + 5) {
        host.queued_samples.push(sample_for(
            HostId(10),
            PaneId(1),
            seq,
            Some(((seq % 100) * 10) as u16),
        ));
    }
    assert!(state.ingest(&mut host));
    assert_eq!(state.status(), &MetricsStatus::Active);
    assert_eq!(state.history().len(), MAX_HISTORY_POINTS);
    assert_eq!(state.disks().len(), 2);
    assert!((state.disks()[0].usage_percent() - 40.0).abs() < 0.01);
    assert_eq!(state.processes().len(), 2);
    // Default sort is CPU descending -> nginx (21.5%) first.
    assert_eq!(state.processes()[0].pid, 42);

    // Re-sort by RSS descending -> postgres (512 MiB) first.
    state.sort_processes("rss", SortDir::Descending);
    assert_eq!(state.processes()[0].pid, 108);

    assert!(host.events.iter().any(|ev| matches!(
        ev,
        AppEvent::MetricsSampleIngested {
            host_id: HostId(10),
            status: MetricsStatus::Active
        }
    )));
}

#[test]
fn switching_focused_pane_switches_monitoring_target_and_isolates_stale_samples() {
    let mut state = MetricsBarState::new();
    let mut host = FakeMetricsHost::new(Some(MetricsTarget {
        pane_id: PaneId(1),
        host_id: HostId(10),
        host_label: "dev-1".to_owned(),
    }));
    state.sync_target(&host);
    host.queued_samples
        .push(sample_for(HostId(10), PaneId(1), 1, Some(300)));
    assert!(state.ingest(&mut host));
    assert_eq!(state.history().len(), 1);

    // Switch focus to Pane 2 (Host 20).
    host.target = Some(MetricsTarget {
        pane_id: PaneId(2),
        host_id: HostId(20),
        host_label: "prod-2".to_owned(),
    });
    assert!(state.sync_target(&host));
    assert_eq!(state.target().map(|t| t.pane_id), Some(PaneId(2)));
    assert_eq!(state.status(), &MetricsStatus::Idle);
    assert!(
        state.history().is_empty(),
        "switching target Host must clear previous Host's rolling history"
    );

    // Late/stale sample from old Host 10 must be ignored; new Host 20 sample accepted.
    host.queued_samples
        .push(sample_for(HostId(10), PaneId(1), 2, Some(990)));
    host.queued_samples
        .push(sample_for(HostId(20), PaneId(2), 1, Some(450)));
    assert!(state.ingest(&mut host));
    assert_eq!(state.history().len(), 1);
    assert_eq!(state.latest_cpu_percent(), Some(45.0));
}

#[test]
fn one_click_disable_emits_command_clears_state_and_discards_late_samples() {
    let mut state = MetricsBarState::new();
    let mut host = FakeMetricsHost::new(Some(MetricsTarget {
        pane_id: PaneId(1),
        host_id: HostId(10),
        host_label: "staging-1".to_owned(),
    }));
    state.sync_target(&host);
    host.queued_samples
        .push(sample_for(HostId(10), PaneId(1), 1, Some(250)));
    assert!(state.ingest(&mut host));
    assert!(state.is_enabled());

    // Toggle OFF via narrow MetricsHost seam.
    assert!(state.react_toggle_enabled(&mut host));
    assert!(!state.is_enabled());
    assert_eq!(state.status(), &MetricsStatus::Disabled);
    assert!(state.history().is_empty());
    assert!(state.disks().is_empty());
    assert!(state.processes().is_empty());
    assert_eq!(host.commands, vec![AppCommand::SetMetricsEnabled(false)]);
    assert!(
        host.events
            .contains(&AppEvent::MetricsEnabledChanged { enabled: false })
    );

    // Any late samples arriving in-flight while disabled MUST be ignored.
    host.queued_samples
        .push(sample_for(HostId(10), PaneId(1), 2, Some(500)));
    assert!(!state.ingest(&mut host));
    assert_eq!(state.status(), &MetricsStatus::Disabled);
    assert!(state.history().is_empty());

    // Toggle back ON.
    host.commands.clear();
    assert!(state.react_toggle_enabled(&mut host));
    assert!(state.is_enabled());
    assert_eq!(state.status(), &MetricsStatus::Idle);
    assert_eq!(host.commands, vec![AppCommand::SetMetricsEnabled(true)]);
}

#[test]
fn unsupported_and_malformed_samples_degrade_gracefully_and_build_panel_without_panic() {
    struct Wrapper {
        metrics: MetricsBarState,
    }

    let mut wrapper = Wrapper {
        metrics: MetricsBarState::new(),
    };
    let mut host = FakeMetricsHost::new(Some(MetricsTarget {
        pane_id: PaneId(1),
        host_id: HostId(30),
        host_label: "freebsd-box".to_owned(),
    }));
    wrapper.metrics.sync_target(&host);

    // 1. Unsupported OS sample -> graceful Unsupported status, zero panic.
    host.queued_samples.push(MetricsSample {
        host_id: HostId(30),
        pane_id: Some(PaneId(1)),
        sample_seq: 1,
        status: MetricsStatus::Unsupported {
            reason: "unsupported remote OS: FreeBSD".to_owned(),
        },
        cpu_tenths: None,
        mem_used_kib: 0,
        mem_total_kib: 0,
        disks: Vec::new(),
        processes: Vec::new(),
    });
    assert!(wrapper.metrics.ingest(&mut host));
    assert!(matches!(
        wrapper.metrics.status(),
        MetricsStatus::Unsupported { .. }
    ));

    // 2. Degraded sample with zero totals -> no division-by-zero / NaN panics.
    host.queued_samples.push(MetricsSample {
        host_id: HostId(30),
        pane_id: Some(PaneId(1)),
        sample_seq: 2,
        status: MetricsStatus::Degraded {
            reason: "malformed output".to_owned(),
        },
        cpu_tenths: None,
        mem_used_kib: 0,
        mem_total_kib: 0,
        disks: vec![DiskUsageSample {
            mount: "/".to_owned(),
            filesystem: "/dev/null".to_owned(),
            used_kib: 100,
            total_kib: 0,
        }],
        processes: Vec::new(),
    });
    assert!(wrapper.metrics.ingest(&mut host));
    assert!(matches!(
        wrapper.metrics.status(),
        MetricsStatus::Degraded { .. }
    ));

    // 3. Build Rune panel with real LineChart, BarChart, and TableState without panicking.
    let tokens = EnvironmentTokens::for_environment(Environment::Prod, true);
    let el = feature_metrics_bar::build_metrics_panel(
        &wrapper,
        |w: &Wrapper| &w.metrics,
        |w: &mut Wrapper| &mut w.metrics,
        &tokens,
        TxHandler::new(|_: &mut Wrapper, _| {}),
    );
    assert_eq!(el.key.as_deref(), Some(METRICS_BAR_KEY));
    // Verify exported widget keys are non-empty constants.
    assert!(!METRICS_TOGGLE_BTN_KEY.is_empty());
    assert!(!METRICS_CPU_MEM_CHART_KEY.is_empty());
    assert!(!METRICS_DISK_CHART_KEY.is_empty());
    assert!(!METRICS_PROCESS_TABLE_KEY.is_empty());
}
