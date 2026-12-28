//! Bounded headless Fleet Batch Run over pooled Transport Sessions.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{Environment, FleetDangerPreflight, FleetHostResult, FleetRunStatus, HostId};
use russh::ChannelMsg;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::{SessionPool, SshConnectConfig};

const RESULT_QUEUE_CAPACITY: usize = 64;
const MAX_REQUEST_TARGETS: usize = 512;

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
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub fn spawn_fleet_batch(
    runtime: &tokio::runtime::Handle,
    pool: SessionPool,
    request: FleetBatchRequest,
    wake: impl Fn() + Send + Sync + 'static,
) -> FleetBatchHandle {
    let request = request.bounded();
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
                    stderr: "命令防护需要确认后才能打开远程执行通道".to_owned(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                })
                .await;
            wake();
        }
        return;
    }
    let semaphore = Arc::new(Semaphore::new(request.max_concurrency));
    let mut workers = Vec::with_capacity(request.targets.len());
    for target in request.targets {
        let pool = pool.clone();
        let permit = Arc::clone(&semaphore);
        let tx = tx_results.clone();
        let all_rx = all_rx.clone();
        let host_rx = host_receivers
            .get(&target.host_id)
            .cloned()
            .expect("cancel receiver");
        let command = request.command.clone();
        let timeout = request.per_host_timeout;
        let output_limit = request.output_limit;
        let wake = Arc::clone(&wake);
        workers.push(tokio::spawn(async move {
            let _permit = permit.acquire_owned().await.ok();
            let running = FleetHostResult {
                host_id: target.host_id,
                host_label: target.host_label.clone(),
                environment: target.environment,
                status: FleetRunStatus::Running,
                exit_code: None,
                elapsed_ms: 0,
                stdout: String::new(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            };
            let _ = tx.send(running).await;
            wake();
            let result = execute_target(
                &pool,
                target,
                command,
                timeout,
                output_limit,
                all_rx,
                host_rx,
            )
            .await;
            let _ = tx.send(result).await;
            wake();
        }));
    }
    for worker in workers {
        let _ = worker.await;
    }
}

async fn execute_target(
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

    let operation = async {
        if *all_rx.borrow() || *host_rx.borrow() {
            return Err(FleetRunStatus::Cancelled);
        }
        let transport = pool
            .acquire_session(&target.config)
            .await
            .map_err(|_| FleetRunStatus::Failed)?;
        let mut channel = transport
            .open_session_channel()
            .await
            .map_err(|_| FleetRunStatus::Failed)?;
        channel
            .exec(true, command.as_str())
            .await
            .map_err(|_| FleetRunStatus::Failed)?;
        loop {
            tokio::select! {
                changed = all_rx.changed() => {
                    if changed.is_ok() && *all_rx.borrow() { return Err(FleetRunStatus::Cancelled); }
                }
                changed = host_rx.changed() => {
                    if changed.is_ok() && *host_rx.borrow() { return Err(FleetRunStatus::Cancelled); }
                }
                message = channel.wait() => {
                    let Some(message) = message else { break; };
                    match message {
                        ChannelMsg::Data { data } => append_capped(&mut result.stdout, &data, output_limit, &mut result.stdout_truncated),
                        ChannelMsg::ExtendedData { data, .. } => append_capped(&mut result.stderr, &data, output_limit, &mut result.stderr_truncated),
                        ChannelMsg::ExitStatus { exit_status } => result.exit_code = Some(exit_status),
                        ChannelMsg::Failure => return Err(FleetRunStatus::Failed),
                        ChannelMsg::Eof | ChannelMsg::Close => break,
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    };

    result.status = match tokio::time::timeout(timeout, operation).await {
        Ok(Ok(())) => {
            if result.exit_code.unwrap_or(0) == 0 {
                FleetRunStatus::Succeeded
            } else {
                FleetRunStatus::Failed
            }
        }
        Ok(Err(status)) => status,
        Err(_) => FleetRunStatus::TimedOut,
    };
    result.elapsed_ms = started.elapsed().as_millis();
    result
}

fn append_capped(output: &mut String, data: &[u8], limit: usize, truncated: &mut bool) {
    let remaining = limit.saturating_sub(output.len());
    if remaining < data.len() {
        *truncated = true;
    }
    if remaining > 0 {
        output.push_str(&String::from_utf8_lossy(&data[..data.len().min(remaining)]));
    }
}

#[cfg(test)]
mod tests {
    use super::append_capped;

    #[test]
    fn output_cap_is_independent_and_marks_truncation() {
        let mut output = String::new();
        let mut truncated = false;
        append_capped(&mut output, b"abcdef", 4, &mut truncated);
        assert_eq!(output, "abcd");
        assert!(truncated);
    }
}
