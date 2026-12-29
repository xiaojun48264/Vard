//! Bounded headless Fleet Batch Run over pooled Transport Sessions.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{Environment, FleetDangerPreflight, FleetHostResult, FleetRunStatus, HostId};
use russh::ChannelMsg;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::{PooledTransportHandle, SessionPool, SshConnectConfig};

const RESULT_QUEUE_CAPACITY: usize = 64;
const MAX_REQUEST_TARGETS: usize = 512;
/// Bounded wait for sending EOF/Close on a cancelled or timed-out Exec Channel.
const EXEC_CHANNEL_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Debug)]
pub struct FleetTarget {
    pub host_id: HostId,
    pub host_label: String,
    pub environment: Environment,
    pub protected: bool,
    pub config: SshConnectConfig,
}

#[derive(Clone, Debug)]
pub struct FleetBatchRequest {
    pub command: String,
    pub targets: Vec<FleetTarget>,
    pub max_concurrency: usize,
    pub per_host_timeout: Duration,
    pub output_limit: usize,
    pub preflight: FleetDangerPreflight,
}

impl FleetBatchRequest {
    pub fn new(
        command: impl Into<String>,
        targets: Vec<FleetTarget>,
        max_concurrency: usize,
        per_host_timeout: Duration,
        output_limit: usize,
    ) -> Self {
        let command = command.into();
        let preflight = FleetDangerPreflight::evaluate(
            &command,
            targets.iter().map(|target| {
                (
                    target.host_label.clone(),
                    target.environment,
                    target.protected,
                )
            }),
        );
        Self {
            command,
            targets,
            max_concurrency,
            per_host_timeout,
            output_limit,
            preflight,
        }
    }

    pub fn bounded(mut self) -> Self {
        self.targets.truncate(MAX_REQUEST_TARGETS);
        self.max_concurrency = self.max_concurrency.clamp(1, 16);
        self.output_limit = self.output_limit.max(1);
        self
    }

    pub fn is_dispatch_allowed(&self) -> bool {
        !self.preflight.requires_confirmation || self.preflight.confirmed
    }
}

pub struct FleetBatchHandle {
    pub rx_results: mpsc::Receiver<FleetHostResult>,
    cancel_all: watch::Sender<bool>,
    cancel_hosts: HashMap<HostId, watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
}

impl FleetBatchHandle {
    pub fn cancel(&self) {
        let _ = self.cancel_all.send(true);
    }

    pub fn cancel_host(&self, host_id: HostId) -> bool {
        self.cancel_hosts
            .get(&host_id)
            .is_some_and(|tx| tx.send(true).is_ok())
    }
}

impl Drop for FleetBatchHandle {
    fn drop(&mut self) {
        let _ = self.cancel_all.send(true);
        // Never abort the coordinator: it owns the worker `JoinSet` and must await every worker so
        // cancelled/timed-out targets can close their Exec Channels cleanly. Dropping the
        // `JoinHandle` only detaches the coordinator, which exits once all workers finish.
        let _ = self.task.take();
    }
}

pub fn spawn_fleet_batch(
    runtime: &tokio::runtime::Handle,
    pool: SessionPool,
    request: FleetBatchRequest,
    wake: impl Fn() + Send + Sync + 'static,
) -> FleetBatchHandle {
    let mut request = request.bounded();
    // Deduplicate targets by HostId (preserving first occurrence) so duplicate IDs never overwrite
    // and drop an earlier host's cancellation sender.
    let mut seen_hosts = std::collections::HashSet::with_capacity(request.targets.len());
    request
        .targets
        .retain(|target| seen_hosts.insert(target.host_id));
    let (tx_results, rx_results) = mpsc::channel(RESULT_QUEUE_CAPACITY);
    let (cancel_all, all_rx) = watch::channel(false);
    let mut cancel_hosts = HashMap::with_capacity(request.targets.len());
    let mut host_receivers = HashMap::with_capacity(request.targets.len());
    for target in &request.targets {
        let (tx, rx) = watch::channel(false);
        cancel_hosts.insert(target.host_id, tx);
        host_receivers.insert(target.host_id, rx);
    }

    let task = runtime.spawn(run_fleet_batch(
        pool,
        request,
        tx_results,
        all_rx,
        host_receivers,
        Arc::new(wake),
    ));
    FleetBatchHandle {
        rx_results,
        cancel_all,
        cancel_hosts,
        task: Some(task),
    }
}

async fn run_fleet_batch(
    pool: SessionPool,
    request: FleetBatchRequest,
    tx_results: mpsc::Sender<FleetHostResult>,
    all_rx: watch::Receiver<bool>,
    host_receivers: HashMap<HostId, watch::Receiver<bool>>,
    wake: Arc<dyn Fn() + Send + Sync>,
) {
    if !request.is_dispatch_allowed() {
        for target in request.targets {
            let _ = tx_results
                .send(FleetHostResult {
                    host_id: target.host_id,
                    host_label: target.host_label,
                    environment: target.environment,
                    status: FleetRunStatus::Cancelled,
                    exit_code: None,
                    elapsed_ms: 0,
                    stdout: String::new(),
                    stderr: "高危防护需要确认后才能打开远程执行通道".to_owned(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                })
                .await;
            wake();
        }
        return;
    }
    let semaphore = Arc::new(Semaphore::new(request.max_concurrency));
    let shared = WorkerShared {
        pool,
        semaphore,
        command: request.command,
        timeout: request.per_host_timeout,
        output_limit: request.output_limit,
        tx_results,
        wake,
    };
    let mut workers = JoinSet::new();
    for target in request.targets {
        let all_rx = all_rx.clone();
        let host_rx = host_receivers
            .get(&target.host_id)
            .cloned()
            .expect("cancel receiver");
        let worker = shared.for_host(target);
        workers.spawn(async move {
            run_target_worker(worker, all_rx, host_rx).await;
        });
    }
    while workers.join_next().await.is_some() {}
}

struct WorkerShared {
    pool: SessionPool,
    semaphore: Arc<Semaphore>,
    command: String,
    timeout: Duration,
    output_limit: usize,
    tx_results: mpsc::Sender<FleetHostResult>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

struct HostWorker {
    pool: SessionPool,
    semaphore: Arc<Semaphore>,
    target: FleetTarget,
    command: String,
    timeout: Duration,
    output_limit: usize,
    tx_results: mpsc::Sender<FleetHostResult>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl WorkerShared {
    fn for_host(&self, host: FleetTarget) -> HostWorker {
        HostWorker {
            pool: self.pool.clone(),
            semaphore: Arc::clone(&self.semaphore),
            target: host,
            command: self.command.clone(),
            timeout: self.timeout,
            output_limit: self.output_limit,
            tx_results: self.tx_results.clone(),
            wake: Arc::clone(&self.wake),
        }
    }
}

fn base_result(target: &FleetTarget, status: FleetRunStatus) -> FleetHostResult {
    FleetHostResult {
        host_id: target.host_id,
        host_label: target.host_label.clone(),
        environment: target.environment,
        status,
        exit_code: None,
        elapsed_ms: 0,
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

async fn send_result(
    tx: &mpsc::Sender<FleetHostResult>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    result: FleetHostResult,
) {
    let _ = tx.send(result).await;
    wake.as_ref()();
}

async fn run_target_worker(
    worker: HostWorker,
    mut all_rx: watch::Receiver<bool>,
    mut host_rx: watch::Receiver<bool>,
) {
    // Waiting for a concurrency permit must observe cancellation: a cancelled queued target must
    // never emit a false `Running` state nor retain a scheduling permit.
    let permit = tokio::select! {
        biased;
        _ = wait_for_cancellation(&mut all_rx, &mut host_rx) => {
            send_result(
                &worker.tx_results,
                &worker.wake,
                base_result(&worker.target, FleetRunStatus::Cancelled),
            )
            .await;
            return;
        }
        acquired = worker.semaphore.acquire_owned() => match acquired {
            Ok(permit) => permit,
            Err(_) => {
                send_result(
                    &worker.tx_results,
                    &worker.wake,
                    base_result(&worker.target, FleetRunStatus::Failed),
                )
                .await;
                return;
            }
        }
    };
    if *all_rx.borrow() || *host_rx.borrow() {
        drop(permit);
        send_result(
            &worker.tx_results,
            &worker.wake,
            base_result(&worker.target, FleetRunStatus::Cancelled),
        )
        .await;
        return;
    }
    // Progress rows are best-effort and never block cancellation on a full result queue.
    if worker
        .tx_results
        .try_send(base_result(&worker.target, FleetRunStatus::Running))
        .is_ok()
    {
        worker.wake.as_ref()();
    }
    let result = execute_host(
        &worker.pool,
        worker.target,
        worker.command,
        worker.timeout,
        worker.output_limit,
        all_rx,
        host_rx,
    )
    .await;
    // Release the concurrency slot before potentially backpressured result delivery.
    drop(permit);
    send_result(&worker.tx_results, &worker.wake, result).await;
}

async fn wait_for_cancellation(
    all_rx: &mut watch::Receiver<bool>,
    host_rx: &mut watch::Receiver<bool>,
) -> FleetRunStatus {
    loop {
        if *all_rx.borrow() || *host_rx.borrow() {
            return FleetRunStatus::Cancelled;
        }
        tokio::select! {
            changed = all_rx.changed() => {
                if changed.is_err() {
                    return FleetRunStatus::Cancelled;
                }
            }
            changed = host_rx.changed() => {
                if changed.is_err() {
                    return FleetRunStatus::Cancelled;
                }
            }
        }
    }
}

async fn close_exec_channel(channel: RusshChannel) {
    // Explicitly EOF + close the Exec Channel so the remote command stops and the channel is
    // released without tearing down the shared Transport Session or sibling Channels.
    let _ = tokio::time::timeout(EXEC_CHANNEL_CLOSE_TIMEOUT, async {
        let _ = channel.eof().await;
        let _ = channel.close().await;
    })
    .await;
}

type RusshChannel = russh::Channel<russh::client::Msg>;

/// Opens a session channel without leaking either a remote channel or an unbounded detached task
/// if cancellation or timeout drops the waiter.
///
/// When the waiter drops `rx_open`, `tx_open.closed()` switches the helper into a strictly bounded
/// cleanup window (`EXEC_CHANNEL_CLOSE_TIMEOUT`): any late-arriving `CHANNEL_OPEN_CONFIRMATION` is
/// closed via `close_exec_channel`, and a permanently stalled transport exits when the bound
/// elapses.
async fn open_channel_cancellable(
    transport: PooledTransportHandle,
    all_rx: &mut watch::Receiver<bool>,
    host_rx: &mut watch::Receiver<bool>,
) -> Result<RusshChannel, FleetRunStatus> {
    let (mut tx_open, mut rx_open) = oneshot::channel::<Result<RusshChannel, ()>>();
    tokio::spawn(async move {
        let open_fut = transport.open_session_channel();
        tokio::pin!(open_fut);
        tokio::select! {
            res = &mut open_fut => match res {
                Ok(channel) => {
                    if let Err(Ok(channel)) = tx_open.send(Ok(channel)) {
                        close_exec_channel(channel).await;
                    }
                }
                Err(_) => {
                    let _ = tx_open.send(Err(()));
                }
            },
            _ = tx_open.closed() => {
                if let Ok(Ok(channel)) =
                    tokio::time::timeout(EXEC_CHANNEL_CLOSE_TIMEOUT, &mut open_fut).await
                {
                    close_exec_channel(channel).await;
                }
            }
        }
    });
    tokio::select! {
        biased;
        status = wait_for_cancellation(all_rx, host_rx) => {
            rx_open.close();
            if let Ok(Ok(channel)) = rx_open.try_recv() {
                close_exec_channel(channel).await;
            }
            Err(status)
        }
        opened = &mut rx_open => match opened {
            Ok(Ok(channel)) => Ok(channel),
            _ => Err(FleetRunStatus::Failed),
        }
    }
}

fn format_ssh_signal(signal: &russh::Sig) -> &str {
    match signal {
        russh::Sig::ABRT => "ABRT",
        russh::Sig::ALRM => "ALRM",
        russh::Sig::FPE => "FPE",
        russh::Sig::HUP => "HUP",
        russh::Sig::ILL => "ILL",
        russh::Sig::INT => "INT",
        russh::Sig::KILL => "KILL",
        russh::Sig::PIPE => "PIPE",
        russh::Sig::QUIT => "QUIT",
        russh::Sig::SEGV => "SEGV",
        russh::Sig::TERM => "TERM",
        russh::Sig::USR1 => "USR1",
        russh::Sig::Custom(name) if !name.is_empty() => name.as_str(),
        russh::Sig::Custom(_) => "未知信号",
    }
}

async fn execute_host(
    pool: &SessionPool,
    target: FleetTarget,
    command: String,
    timeout: Duration,
    output_limit: usize,
    mut all_rx: watch::Receiver<bool>,
    mut host_rx: watch::Receiver<bool>,
) -> FleetHostResult {
    let started = Instant::now();
    let mut result = FleetHostResult {
        host_id: target.host_id,
        host_label: target.host_label,
        environment: target.environment,
        status: FleetRunStatus::Running,
        exit_code: None,
        elapsed_ms: 0,
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    let mut channel_slot: Option<RusshChannel> = None;

    let operation = async {
        if *all_rx.borrow() || *host_rx.borrow() {
            return Err(FleetRunStatus::Cancelled);
        }
        let transport = tokio::select! {
            biased;
            status = wait_for_cancellation(&mut all_rx, &mut host_rx) => return Err(status),
            acquired = pool.acquire_session(&target.config) => {
                acquired.map_err(|_| FleetRunStatus::Failed)?
            }
        };
        if *all_rx.borrow() || *host_rx.borrow() {
            return Err(FleetRunStatus::Cancelled);
        }
        let opened = open_channel_cancellable(transport, &mut all_rx, &mut host_rx).await?;
        channel_slot = Some(opened);
        {
            let channel = channel_slot.as_mut().expect("exec channel opened");
            tokio::select! {
                biased;
                status = wait_for_cancellation(&mut all_rx, &mut host_rx) => return Err(status),
                exec = channel.exec(true, command.as_str()) => {
                    exec.map_err(|_| FleetRunStatus::Failed)?;
                }
            }
        }
        loop {
            let channel = channel_slot.as_mut().expect("exec channel present");
            tokio::select! {
                biased;
                changed = all_rx.changed() => {
                    if changed.is_err() || *all_rx.borrow() {
                        return Err(FleetRunStatus::Cancelled);
                    }
                }
                changed = host_rx.changed() => {
                    if changed.is_err() || *host_rx.borrow() {
                        return Err(FleetRunStatus::Cancelled);
                    }
                }
                message = channel.wait() => {
                    let Some(message) = message else { break; };
                    match message {
                        ChannelMsg::Data { data } => append_capped(&mut result.stdout, &data, output_limit, &mut result.stdout_truncated),
                        ChannelMsg::ExtendedData { data, .. } => append_capped(&mut result.stderr, &data, output_limit, &mut result.stderr_truncated),
                        ChannelMsg::ExitStatus { exit_status } => result.exit_code = Some(exit_status),
                        ChannelMsg::ExitSignal { signal_name, .. } => {
                            if result.stderr.is_empty() {
                                result.stderr = format!(
                                    "远端命令因信号终止（{}）",
                                    format_ssh_signal(&signal_name)
                                );
                            }
                            return Err(FleetRunStatus::Failed);
                        }
                        ChannelMsg::Failure => return Err(FleetRunStatus::Failed),
                        // RFC 4254 §6.10 allows `Data -> Eof -> ExitStatus -> Close`; keep
                        // draining after `Eof` so a trailing `ExitStatus` is never lost.
                        ChannelMsg::Eof => {}
                        ChannelMsg::Close => break,
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    };

    let outcome = tokio::time::timeout(timeout, operation).await;
    if let Some(channel) = channel_slot.take() {
        close_exec_channel(channel).await;
    }
    result.status = match outcome {
        Ok(Ok(())) => match result.exit_code {
            Some(0) => FleetRunStatus::Succeeded,
            Some(_) => FleetRunStatus::Failed,
            None => {
                if result.stderr.is_empty() {
                    result.stderr = "远端命令未返回退出码即关闭通道".to_owned();
                }
                FleetRunStatus::Failed
            }
        },
        Ok(Err(status)) => status,
        Err(_) => FleetRunStatus::TimedOut,
    };
    result.elapsed_ms = started.elapsed().as_millis();
    result
}

fn append_capped(output: &mut String, data: &[u8], limit: usize, truncated: &mut bool) {
    if *truncated {
        return;
    }
    let remaining = limit.saturating_sub(output.len());
    if remaining == 0 {
        if !data.is_empty() {
            *truncated = true;
        }
        return;
    }
    let text = String::from_utf8_lossy(data);
    if text.len() <= remaining {
        output.push_str(&text);
        return;
    }
    *truncated = true;
    let mut end = remaining;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    output.push_str(&text[..end]);
}

#[cfg(test)]
mod tests {
    use super::{append_capped, format_ssh_signal};

    #[test]
    fn output_cap_is_independent_and_marks_truncation() {
        let mut output = String::new();
        let mut truncated = false;
        append_capped(&mut output, b"abcdef", 4, &mut truncated);
        assert_eq!(output, "abcd");
        assert!(truncated);
    }

    #[test]
    fn output_cap_respects_multibyte_utf8_boundaries_without_exceeding_limit() {
        let mut output = String::new();
        let mut truncated = false;
        // Each Chinese character is 3 UTF-8 bytes; limit = 5 must keep only 1 char (3 bytes).
        append_capped(&mut output, "你好世界".as_bytes(), 5, &mut truncated);
        assert_eq!(output, "你");
        assert!(output.len() <= 5);
        assert!(truncated);
    }

    #[test]
    fn output_cap_short_circuits_later_short_chunks_after_truncation() {
        let mut output = String::new();
        let mut truncated = false;
        append_capped(&mut output, "你".as_bytes(), 5, &mut truncated);
        assert_eq!(output, "你");
        assert!(!truncated);
        append_capped(&mut output, "好".as_bytes(), 5, &mut truncated);
        assert_eq!(output, "你");
        assert!(truncated);
        // A later 2-byte ASCII chunk fits remaining bytes, but must be dropped to preserve order.
        append_capped(&mut output, b"ok", 5, &mut truncated);
        assert_eq!(output, "你");
        assert!(truncated);
    }

    #[test]
    fn format_ssh_signal_avoids_rust_debug_syntax() {
        assert_eq!(format_ssh_signal(&russh::Sig::KILL), "KILL");
        assert_eq!(format_ssh_signal(&russh::Sig::TERM), "TERM");
        assert_eq!(
            format_ssh_signal(&russh::Sig::Custom("USR2".to_owned())),
            "USR2"
        );
        assert_eq!(
            format_ssh_signal(&russh::Sig::Custom(String::new())),
            "未知信号"
        );
    }
}
