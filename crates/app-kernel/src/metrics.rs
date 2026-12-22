//! Narrow `MetricsHost` seam and read-only lightweight monitoring projections (`ADR-0003`,
//! `docs/architecture.md` §6).
//!
//! All types here are protocol-agnostic (zero `russh` dependency) and support strict `Eq` for
//! deterministic 4-phase tick assertions.

use crate::{AppCommand, AppEvent, HostId, PaneId};

/// Observable collection health status of lightweight remote **Host** monitoring.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum MetricsStatus {
    /// Explicitly disabled by the operator — zero background Exec channels are scheduled.
    Disabled,
    /// Enabled and waiting for the first sample (or focused **Pane** has no SSH transport).
    #[default]
    Idle,
    /// Healthy samples are arriving from the remote **Host**.
    Active,
    /// Partial data or transient parse/Exec error — degrades gracefully without disconnecting.
    Degraded { reason: String },
    /// Remote **Host** does not expose Linux `/proc` metrics (e.g. non-Linux OS).
    Unsupported { reason: String },
}

impl MetricsStatus {
    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Disabled => "OFF",
            Self::Idle => "IDLE",
            Self::Active => "LIVE",
            Self::Degraded { .. } => "DEGRADED",
            Self::Unsupported { .. } => "UNSUPPORTED",
        }
    }
}

/// Read-only filesystem mount usage snapshot parsed from `df -Pk`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskUsageSample {
    pub mount: String,
    pub filesystem: String,
    pub used_kib: u64,
    pub total_kib: u64,
}

impl DiskUsageSample {
    /// Returns disk utilization percentage clamped to `0.0..=100.0`.
    pub fn usage_percent(&self) -> f32 {
        if self.total_kib == 0 {
            return 0.0;
        }
        ((self.used_kib as f64 / self.total_kib as f64) * 100.0).clamp(0.0, 100.0) as f32
    }
}

/// Read-only remote process row parsed from `ps`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSample {
    pub pid: u32,
    pub user: String,
    /// CPU usage in tenths of a percent (`125` == `12.5%`).
    pub cpu_tenths: u16,
    /// Memory usage in tenths of a percent (`42` == `4.2%`).
    pub mem_tenths: u16,
    /// Resident set size in KiB.
    pub rss_kib: u64,
    pub command: String,
}

impl ProcessSample {
    pub fn cpu_percent(&self) -> f32 {
        f32::from(self.cpu_tenths) / 10.0
    }

    pub fn mem_percent(&self) -> f32 {
        f32::from(self.mem_tenths) / 10.0
    }
}

/// One low-frequency read-only telemetry sample collected over an Exec **Channel** reusing the
/// focused **Pane**'s existing **Transport Session**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricsSample {
    pub host_id: HostId,
    pub pane_id: Option<PaneId>,
    /// Monotonically increasing sequence number per collector instance.
    pub sample_seq: u64,
    pub status: MetricsStatus,
    /// Aggregate CPU usage in tenths of a percent (`0..=1000` => `0.0%..=100.0%`), or `None` on
    /// the initial `/proc/stat` baseline sample / when unavailable.
    pub cpu_tenths: Option<u16>,
    pub mem_used_kib: u64,
    pub mem_total_kib: u64,
    pub disks: Vec<DiskUsageSample>,
    pub processes: Vec<ProcessSample>,
}

impl MetricsSample {
    /// Aggregate CPU percentage (`0.0..=100.0`), if a `/proc/stat` delta was computed.
    pub fn cpu_percent(&self) -> Option<f32> {
        self.cpu_tenths
            .map(|tenths| (f32::from(tenths) / 10.0).clamp(0.0, 100.0))
    }

    /// Memory utilization percentage (`0.0..=100.0`), or `None` if `mem_total_kib == 0`.
    pub fn mem_percent(&self) -> Option<f32> {
        if self.mem_total_kib == 0 {
            return None;
        }
        Some(
            ((self.mem_used_kib as f64 / self.mem_total_kib as f64) * 100.0).clamp(0.0, 100.0)
                as f32,
        )
    }
}

/// Read-only identity of the focused **Pane** targeted by lightweight monitoring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricsTarget {
    pub pane_id: PaneId,
    pub host_id: HostId,
    pub host_label: String,
}

/// Narrow non-generic host interface for `feature-metrics-bar` (`ADR-0003`, Red Line #2).
///
/// Method names are scoped to avoid ambiguity on Tier-4 hosts implementing multiple `*Host` traits.
pub trait MetricsHost {
    /// Non-blocking drain of newly collected `MetricsSample`s during Phase 1 (`Ingest`).
    fn drain_metrics_samples(&mut self) -> Vec<MetricsSample>;
    /// Returns the currently focused **Pane**'s monitoring target, if any.
    fn focused_metrics_target(&self) -> Option<MetricsTarget>;
    /// Queues an `AppCommand` for deterministic routing in Phase 3 (`React`).
    fn queue_metrics_command(&mut self, cmd: AppCommand);
    /// Emits an observable `AppEvent`.
    fn emit_metrics_event(&mut self, event: AppEvent);
}
