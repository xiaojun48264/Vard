//! Agentless, read-only SSH2 Exec **Channel** metrics collector and low-frequency background
//! poller reusing a pooled **Transport Session** (`docs/architecture.md` §4.1, §6).
//!
//! Design invariants:
//! - Strictly read-only standard POSIX/Linux commands (`/proc/stat`, `/proc/meminfo`, `df -Pk`,
//!   `ps`): NEVER writes files or installs any remote agent/daemon.
//! - Reuses an already-authenticated [`PooledTransportHandle`] via `open_session_channel()` ->
//!   `exec(true, ...)` so opening metrics triggers ZERO additional handshakes or auth prompts.
//! - Hard one-click disable & abort-on-drop: [`MetricsPollerHandle::stop`] (and `Drop`) sets the
//!   cancellation flag and aborts the background Tokio task immediately so ZERO further Exec
//!   requests are sent to the remote **Host**.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use app_kernel::{DiskUsageSample, HostId, MetricsSample, MetricsStatus, PaneId, ProcessSample};
use russh::ChannelMsg;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::pool::PooledTransportHandle;

/// Default low-frequency polling cadence for remote lightweight monitoring.
pub const DEFAULT_METRICS_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Per-sample timeout guarding against hung remote Exec channels.
pub const DEFAULT_METRICS_SAMPLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded sample channel capacity toward UI `Ingest` (Red Line #3: never unbounded).
pub const METRICS_SAMPLE_CHANNEL_CAPACITY: usize = 16;
/// Hard cap on stdout bytes accepted from a single metrics Exec response (128 KiB).
pub const MAX_METRICS_EXEC_BYTES: usize = 128 * 1024;
/// Maximum number of top processes retained per sample.
pub const MAX_PROCESS_ROWS: usize = 15;

const MARKER_UNAME: &str = "===VARD_UNAME===";
const MARKER_STAT: &str = "===VARD_STAT===";
const MARKER_MEM: &str = "===VARD_MEM===";
const MARKER_DF: &str = "===VARD_DF===";
const MARKER_PS: &str = "===VARD_PS===";

/// Strictly read-only POSIX/Linux command run over an ephemeral SSH2 Exec **Channel**.
pub const METRICS_EXEC_COMMAND: &str = concat!(
    "sh -c '",
    "printf \"===VARD_UNAME===\\n\"; uname -s 2>/dev/null || true; ",
    "printf \"===VARD_STAT===\\n\"; head -n 1 /proc/stat 2>/dev/null || true; ",
    "printf \"===VARD_MEM===\\n\"; grep -E \"^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SReclaimable):\" /proc/meminfo 2>/dev/null || true; ",
    "printf \"===VARD_DF===\\n\"; df -Pk 2>/dev/null || true; ",
    "printf \"===VARD_PS===\\n\"; ps -eo pid=,user=,pcpu=,pmem=,rss=,comm= --sort=-pcpu 2>/dev/null | head -n 15 || ps -eo pid=,user=,pcpu=,pmem=,rss=,comm= 2>/dev/null | head -n 15 || true",
    "'"
);

/// Cumulative Linux `/proc/stat` aggregate CPU jiffies used to compute inter-sample CPU %.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTimes {
    pub total: u64,
    pub idle: u64,
}

impl CpuTimes {
    /// Computes busy CPU utilization in tenths of a percent (`0..=1000` => `0.0%..=100.0%`)
    /// between `prev` and `self`.
    pub fn delta_cpu_tenths(self, prev: Self) -> Option<u16> {
        let delta_total = self.total.checked_sub(prev.total)?;
        if delta_total == 0 {
            return None;
        }
        let delta_idle = self.idle.saturating_sub(prev.idle).min(delta_total);
        let busy = delta_total.saturating_sub(delta_idle);
        let tenths = ((busy as f64 / delta_total as f64) * 1000.0)
            .round()
            .clamp(0.0, 1000.0) as u16;
        Some(tenths)
    }
}

/// Configuration for [`spawn_metrics_poller`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetricsPollerConfig {
    pub interval: Duration,
    pub sample_timeout: Duration,
    pub channel_capacity: usize,
}

impl Default for MetricsPollerConfig {
    fn default() -> Self {
        Self {
            interval: DEFAULT_METRICS_POLL_INTERVAL,
            sample_timeout: DEFAULT_METRICS_SAMPLE_TIMEOUT,
            channel_capacity: METRICS_SAMPLE_CHANNEL_CAPACITY,
        }
    }
}

/// Stateful single-shot agentless metrics collector reusing a pooled **Transport Session**.
pub struct MetricsCollector {
    transport: PooledTransportHandle,
    pane_id: Option<PaneId>,
    sample_timeout: Duration,
    prev_cpu: Option<CpuTimes>,
    sample_seq: u64,
}

impl MetricsCollector {
    pub fn new(
        transport: PooledTransportHandle,
        pane_id: Option<PaneId>,
        sample_timeout: Duration,
    ) -> Self {
        Self {
            transport,
            pane_id,
            sample_timeout,
            prev_cpu: None,
            sample_seq: 0,
        }
    }

    pub fn host_id(&self) -> HostId {
        self.transport.key().host_id
    }

    pub fn pane_id(&self) -> Option<PaneId> {
        self.pane_id
    }

    /// Executes one read-only metrics Exec **Channel** over the existing **Transport Session**
    /// and parses the response into a structured [`MetricsSample`].
    ///
    /// Never disconnects the underlying **Transport Session** on Exec failure or malformed output.
    pub async fn collect_once(&mut self) -> MetricsSample {
        self.sample_seq = self.sample_seq.saturating_add(1);
        let host_id = self.host_id();
        let pane_id = self.pane_id;
        let sample_seq = self.sample_seq;

        if self.transport.is_closed() {
            return degraded_sample(host_id, pane_id, sample_seq, "transport session closed");
        }

        let exec_result = tokio::time::timeout(self.sample_timeout, self.run_exec_channel()).await;

        match exec_result {
            Ok(Ok(raw)) => {
                let (sample, next_cpu) =
                    parse_metrics_output(host_id, pane_id, sample_seq, &raw, self.prev_cpu);
                if let Some(cpu) = next_cpu {
                    self.prev_cpu = Some(cpu);
                }
                sample
            }
            Ok(Err(reason)) => degraded_sample(host_id, pane_id, sample_seq, reason),
            Err(_) => degraded_sample(host_id, pane_id, sample_seq, "metrics exec timed out"),
        }
    }

    async fn run_exec_channel(&self) -> Result<String, String> {
        let mut channel = self
            .transport
            .open_session_channel()
            .await
            .map_err(|err| format!("failed to open metrics exec channel: {err}"))?;

        if let Err(err) = channel.exec(true, METRICS_EXEC_COMMAND).await {
            let _ = channel.close().await;
            return Err(format!("metrics exec request failed: {err}"));
        }

        let mut stdout = Vec::with_capacity(4096);
        let mut rejected = false;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    let remaining = MAX_METRICS_EXEC_BYTES.saturating_sub(stdout.len());
                    if remaining > 0 {
                        let take = data.len().min(remaining);
                        stdout.extend_from_slice(&data[..take]);
                    }
                }
                ChannelMsg::Failure => {
                    rejected = true;
                    break;
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }

        let _ = channel.close().await;

        if rejected {
            return Err("remote host rejected metrics exec request".to_owned());
        }

        Ok(String::from_utf8_lossy(&stdout).into_owned())
    }
}

/// Abort-on-drop handle owning a background low-frequency metrics polling task.
///
/// Calling [`Self::stop`] or dropping this handle cancels scheduling immediately and aborts any
/// in-flight Exec channel so ZERO further Exec requests reach the remote **Host**.
pub struct MetricsPollerHandle {
    host_id: HostId,
    pane_id: Option<PaneId>,
    cancelled: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}

impl MetricsPollerHandle {
    pub fn host_id(&self) -> HostId {
        self.host_id
    }

    pub fn pane_id(&self) -> Option<PaneId> {
        self.pane_id
    }

    /// Returns `true` if the background polling task is still active and has not been stopped.
    pub fn is_running(&self) -> bool {
        !self.cancelled.load(Ordering::SeqCst)
            && self.task.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Hard-disables polling immediately, setting the cancellation flag and aborting the Tokio task.
    pub fn stop(&mut self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for MetricsPollerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Spawns a low-frequency read-only Exec metrics poller on `rt` reusing `transport` and returning
/// `(handle, rx_samples)`.
///
/// Invokes `wake` whenever a new [`MetricsSample`] is pushed into the bounded channel so the Rune
/// GPU frame loop ingests it promptly without blocking.
pub fn spawn_metrics_poller<W>(
    rt: &tokio::runtime::Handle,
    transport: PooledTransportHandle,
    pane_id: Option<PaneId>,
    config: MetricsPollerConfig,
    wake: W,
) -> (MetricsPollerHandle, mpsc::Receiver<MetricsSample>)
where
    W: Fn() + Send + Sync + 'static,
{
    let host_id = transport.key().host_id;
    let capacity = config.channel_capacity.max(1);
    let interval = config.interval.max(Duration::from_millis(20));
    let (tx, rx) = mpsc::channel(capacity);
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_bg = Arc::clone(&cancelled);

    let task = rt.spawn(async move {
        let mut collector = MetricsCollector::new(transport, pane_id, config.sample_timeout);

        loop {
            if cancelled_bg.load(Ordering::SeqCst) || tx.is_closed() {
                break;
            }

            let sample = collector.collect_once().await;

            if cancelled_bg.load(Ordering::SeqCst) || tx.is_closed() {
                break;
            }

            match tx.try_send(sample) {
                Ok(()) => wake(),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Bounded queue full (e.g. UI hidden/paused): drop sample rather than blocking.
                    wake();
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }

            if cancelled_bg.load(Ordering::SeqCst) {
                break;
            }

            tokio::time::sleep(interval).await;
        }
    });

    (
        MetricsPollerHandle {
            host_id,
            pane_id,
            cancelled,
            task: Some(task),
        },
        rx,
    )
}

/// Pure, deterministic parser converting raw delimited output from [`METRICS_EXEC_COMMAND`] into a
/// structured [`MetricsSample`] and updated [`CpuTimes`] baseline.
pub fn parse_metrics_output(
    host_id: HostId,
    pane_id: Option<PaneId>,
    sample_seq: u64,
    raw: &str,
    prev_cpu: Option<CpuTimes>,
) -> (MetricsSample, Option<CpuTimes>) {
    let sections = split_sections(raw);
    let uname = sections
        .uname
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");

    let next_cpu = parse_proc_stat(sections.stat);
    let mem = parse_proc_meminfo(sections.mem);
    let disks = parse_df_pk(sections.df);
    let processes = parse_ps(sections.ps);

    // Non-Linux host with no `/proc` stats/meminfo -> graceful `Unsupported`.
    if !uname.is_empty()
        && !uname.eq_ignore_ascii_case("linux")
        && next_cpu.is_none()
        && mem.is_none()
    {
        return (
            MetricsSample {
                host_id,
                pane_id,
                sample_seq,
                status: MetricsStatus::Unsupported {
                    reason: format!("unsupported remote OS: {uname}"),
                },
                cpu_tenths: None,
                mem_used_kib: 0,
                mem_total_kib: 0,
                disks,
                processes,
            },
            None,
        );
    }

    let cpu_tenths = match (prev_cpu, next_cpu) {
        (Some(prev), Some(curr)) => curr.delta_cpu_tenths(prev),
        _ => None,
    };

    let (mem_used_kib, mem_total_kib) = mem.unwrap_or((0, 0));

    let status = match (next_cpu.is_some(), mem.is_some()) {
        (true, true) => {
            if !sections.df.trim().is_empty() && disks.is_empty() {
                MetricsStatus::Degraded {
                    reason: "could not parse disk usage output".to_owned(),
                }
            } else {
                MetricsStatus::Active
            }
        }
        (false, false) => MetricsStatus::Degraded {
            reason: "malformed or empty metrics output".to_owned(),
        },
        (false, true) => MetricsStatus::Degraded {
            reason: "missing /proc/stat CPU data".to_owned(),
        },
        (true, false) => MetricsStatus::Degraded {
            reason: "missing /proc/meminfo memory data".to_owned(),
        },
    };

    (
        MetricsSample {
            host_id,
            pane_id,
            sample_seq,
            status,
            cpu_tenths,
            mem_used_kib,
            mem_total_kib,
            disks,
            processes,
        },
        next_cpu,
    )
}

fn degraded_sample(
    host_id: HostId,
    pane_id: Option<PaneId>,
    sample_seq: u64,
    reason: impl Into<String>,
) -> MetricsSample {
    MetricsSample {
        host_id,
        pane_id,
        sample_seq,
        status: MetricsStatus::Degraded {
            reason: reason.into(),
        },
        cpu_tenths: None,
        mem_used_kib: 0,
        mem_total_kib: 0,
        disks: Vec::new(),
        processes: Vec::new(),
    }
}

struct Sections<'a> {
    uname: &'a str,
    stat: &'a str,
    mem: &'a str,
    df: &'a str,
    ps: &'a str,
}

fn split_sections(raw: &str) -> Sections<'_> {
    let extract = |marker: &str, next_markers: &[&str]| -> &str {
        let Some(pos) = raw.find(marker) else {
            return "";
        };
        let after_marker = &raw[pos + marker.len()..];
        let body = after_marker
            .strip_prefix("\r\n")
            .or_else(|| after_marker.strip_prefix('\n'))
            .unwrap_or(after_marker);
        let end = next_markers
            .iter()
            .filter_map(|m| body.find(m))
            .min()
            .unwrap_or(body.len());
        &body[..end]
    };

    Sections {
        uname: extract(
            MARKER_UNAME,
            &[MARKER_STAT, MARKER_MEM, MARKER_DF, MARKER_PS],
        ),
        stat: extract(MARKER_STAT, &[MARKER_MEM, MARKER_DF, MARKER_PS]),
        mem: extract(MARKER_MEM, &[MARKER_DF, MARKER_PS]),
        df: extract(MARKER_DF, &[MARKER_PS]),
        ps: extract(MARKER_PS, &[]),
    }
}

fn parse_proc_stat(section: &str) -> Option<CpuTimes> {
    for line in section.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("cpu") {
            continue;
        }
        let values: Vec<u64> = parts.filter_map(|p| p.parse::<u64>().ok()).collect();
        if values.len() < 4 {
            continue;
        }
        // user, nice, system, idle, [iowait, irq, softirq, steal]
        let idle = values[3].saturating_add(values.get(4).copied().unwrap_or(0));
        let total = values
            .iter()
            .take(8)
            .copied()
            .fold(0u64, u64::saturating_add);
        if total > 0 {
            return Some(CpuTimes { total, idle });
        }
    }
    None
}

fn parse_proc_meminfo(section: &str) -> Option<(u64, u64)> {
    let mut mem_total = None;
    let mut mem_available = None;
    let mut mem_free = 0u64;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    let mut sreclaimable = 0u64;

    for line in section.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => mem_total = Some(val),
            "MemAvailable:" => mem_available = Some(val),
            "MemFree:" => mem_free = val,
            "Buffers:" => buffers = val,
            "Cached:" => cached = val,
            "SReclaimable:" => sreclaimable = val,
            _ => {}
        }
    }

    let total = mem_total.filter(|&t| t > 0)?;
    let available = mem_available.unwrap_or_else(|| {
        mem_free
            .saturating_add(buffers)
            .saturating_add(cached)
            .saturating_add(sreclaimable)
            .min(total)
    });
    let used = total.saturating_sub(available.min(total));
    Some((used, total))
}

fn is_pseudo_filesystem(fs: &str) -> bool {
    matches!(
        fs,
        "tmpfs"
            | "devtmpfs"
            | "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "efivarfs"
            | "squashfs"
            | "devpts"
            | "debugfs"
            | "securityfs"
            | "pstore"
            | "mqueue"
            | "hugetlbfs"
            | "tracefs"
            | "fusectl"
            | "configfs"
            | "bpf"
    )
}

fn parse_df_pk(section: &str) -> Vec<DiskUsageSample> {
    let mut out = Vec::new();
    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Filesystem") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let filesystem = parts[0];
        if is_pseudo_filesystem(filesystem) {
            continue;
        }
        let Ok(total_kib) = parts[1].parse::<u64>() else {
            continue;
        };
        let Ok(used_kib) = parts[2].parse::<u64>() else {
            continue;
        };
        if total_kib == 0 {
            continue;
        }
        let mount = parts[5..].join(" ");
        out.push(DiskUsageSample {
            mount,
            filesystem: filesystem.to_owned(),
            used_kib: used_kib.min(total_kib),
            total_kib,
        });
    }
    out
}

fn parse_ps(section: &str) -> Vec<ProcessSample> {
    let mut rows = Vec::new();
    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut iter = trimmed.split_whitespace();
        let Some(pid_str) = iter.next() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let Some(user) = iter.next() else {
            continue;
        };
        let Some(pcpu) = iter.next().and_then(|s| s.parse::<f32>().ok()) else {
            continue;
        };
        let Some(pmem) = iter.next().and_then(|s| s.parse::<f32>().ok()) else {
            continue;
        };
        let Some(rss_kib) = iter.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        let command = iter.collect::<Vec<_>>().join(" ");
        if command.is_empty() {
            continue;
        }
        let cpu_tenths = if pcpu.is_finite() {
            (pcpu.clamp(0.0, 6500.0) * 10.0).round() as u16
        } else {
            0
        };
        let mem_tenths = if pmem.is_finite() {
            (pmem.clamp(0.0, 100.0) * 10.0).round() as u16
        } else {
            0
        };
        rows.push(ProcessSample {
            pid,
            user: user.to_owned(),
            cpu_tenths,
            mem_tenths,
            rss_kib,
            command,
        });
    }

    rows.sort_by(|a, b| {
        b.cpu_tenths
            .cmp(&a.cpu_tenths)
            .then_with(|| b.rss_kib.cmp(&a.rss_kib))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    rows.truncate(MAX_PROCESS_ROWS);
    rows
}
