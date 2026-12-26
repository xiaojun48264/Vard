//! Reproducible headless benchmark modes invoked via `--bench <launch|panes4|flood>`.
//!
//! Designed to execute through `vard-desktop-thin` -> `vard_desktop` so external harnesses
//! (`scripts/bench.ps1`, `scripts/bench.sh`) measure true OS working-set / peak RSS alongside
//! internal throughput and frame-pacing latencies with zero `unsafe` and zero UI-thread blocking.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{AppCommand, SplitAxis};
use bytes::Bytes;
use rune::{Env, Runtime};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use vt_core::{PTY_OUTPUT_CHANNEL_CAPACITY, VtWorkerConfig, spawn_vt_worker};

use crate::tick::TickInput;
use crate::{DEFAULT_WINDOW_SIZE, DesktopApp, view};

const FLOOD_LINE_COUNT: usize = 500_000;
const FLOOD_CHUNK_BYTES: usize = 16 * 1024;
const FLOOD_SENTINEL: &str = "__VARD_BENCH_FLOOD_DONE__";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchMode {
    Launch,
    Panes4,
    Flood,
}

/// Parses `--bench <launch|panes4|flood>` or `--bench=<mode>` from CLI arguments.
pub fn parse_bench_mode(args: &[String]) -> Result<Option<BenchMode>, String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let raw_mode = if arg == "--bench" {
            Some(
                iter.next()
                    .ok_or_else(|| {
                        "missing value after --bench (expected: launch|panes4|flood)".to_owned()
                    })?
                    .as_str(),
            )
        } else {
            arg.strip_prefix("--bench=")
        };
        if let Some(raw) = raw_mode {
            let mode = match raw {
                "launch" => BenchMode::Launch,
                "panes4" => BenchMode::Panes4,
                "flood" => BenchMode::Flood,
                other => {
                    return Err(format!(
                        "unknown --bench mode `{other}` (expected: launch|panes4|flood)"
                    ));
                }
            };
            return Ok(Some(mode));
        }
    }
    Ok(None)
}

/// Executes the requested benchmark workload and emits a single JSON line on stdout.
pub fn run_bench_mode(mode: BenchMode) -> Result<(), String> {
    match mode {
        BenchMode::Launch => run_launch_bench(),
        BenchMode::Panes4 => run_panes4_bench(),
        BenchMode::Flood => run_flood_bench(),
    }
}

fn run_launch_bench() -> Result<(), String> {
    let started = Instant::now();
    let mut app = DesktopApp::new_loopback();
    app.app_state.shell_ui.launch_mode = true;
    let mut rt = Runtime::new(app, view, DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    rt.state.step_tick_for_test(0.0);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
    let elements = rt.elements().len();
    println!(
        "{{\"mode\":\"launch\",\"first_frame_ms\":{elapsed_ms:.3},\"elements\":{elements},\"panes\":0}}"
    );
    Ok(())
}

fn run_panes4_bench() -> Result<(), String> {
    let started = Instant::now();
    let app = DesktopApp::new_loopback();
    let mut rt = Runtime::new(app, view, DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Build a 4-pane split grid (2x2) with 4 live vt-core VT Workers.
    let p1 = rt
        .state
        .app_state
        .focused_pane_id()
        .ok_or_else(|| "missing initial pane".to_owned())?;
    t += 1.0 / 60.0;
    rt.state
        .app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: p1,
            axis: SplitAxis::Horizontal,
        }));
    rt.state.step_tick_for_test(t);
    let p2 = rt
        .state
        .app_state
        .focused_pane_id()
        .ok_or_else(|| "missing pane 2".to_owned())?;

    t += 1.0 / 60.0;
    rt.state
        .app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: p1,
            axis: SplitAxis::Vertical,
        }));
    rt.state.step_tick_for_test(t);

    t += 1.0 / 60.0;
    rt.state
        .app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: p2,
            axis: SplitAxis::Vertical,
        }));
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    let pane_count = rt.state.app_state.terminals.len();
    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "{{\"mode\":\"panes4\",\"setup_and_render_ms\":{elapsed_ms:.3},\"panes\":{pane_count}}}"
    );
    Ok(())
}

fn run_flood_bench() -> Result<(), String> {
    let (tx_pty_out, rx_pty_out) = mpsc::channel::<Bytes>(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicU64::new(0));
    let wakes_for_worker = Arc::clone(&wakes);
    let producer_done = Arc::new(AtomicBool::new(false));
    let producer_done_bg = Arc::clone(&producer_done);
    let backpressure_yields = Arc::new(AtomicU64::new(0));
    let bp_yields_bg = Arc::clone(&backpressure_yields);
    let total_bytes_sent = Arc::new(AtomicU64::new(0));
    let bytes_sent_bg = Arc::clone(&total_bytes_sent);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 120,
            rows: 36,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_for_worker.fetch_add(1, Ordering::Relaxed);
        },
    );

    let started = Instant::now();

    // Producer pushes 500,000 realistic ANSI-colored log lines in 16 KiB chunks across the
    // exact 64 x 16 KiB bounded channel contract without using any blocking_send call.
    let producer = std::thread::Builder::new()
        .name("vard-bench-flood-producer".to_owned())
        .spawn(move || {
            let line = "\x1b[32m2026-12-26T12:00:00Z INFO\x1b[0m service=api req=9f3a1c latency_ms=2.4 ok\r\n";
            let mut batch = Vec::with_capacity(FLOOD_CHUNK_BYTES + line.len());
            let mut total_bytes = 0u64;
            let mut yields = 0u64;

            for i in 0..FLOOD_LINE_COUNT {
                batch.extend_from_slice(line.as_bytes());
                if batch.len() >= FLOOD_CHUNK_BYTES || i + 1 == FLOOD_LINE_COUNT {
                    let mut chunk = Bytes::from(std::mem::take(&mut batch));
                    total_bytes += chunk.len() as u64;
                    loop {
                        match tx_pty_out.try_send(chunk) {
                            Ok(()) => break,
                            Err(TrySendError::Full(returned)) => {
                                yields += 1;
                                chunk = returned;
                                std::thread::yield_now();
                            }
                            Err(TrySendError::Closed(_)) => return,
                        }
                    }
                    batch = Vec::with_capacity(FLOOD_CHUNK_BYTES + line.len());
                }
            }

            let mut sentinel = Bytes::from(format!("\r\n{FLOOD_SENTINEL}\r\n"));
            total_bytes += sentinel.len() as u64;
            loop {
                match tx_pty_out.try_send(sentinel) {
                    Ok(()) => break,
                    Err(TrySendError::Full(returned)) => {
                        yields += 1;
                        sentinel = returned;
                        std::thread::yield_now();
                    }
                    Err(TrySendError::Closed(_)) => break,
                }
            }

            bytes_sent_bg.store(total_bytes, Ordering::Release);
            bp_yields_bg.store(yields, Ordering::Release);
            producer_done_bg.store(true, Ordering::Release);
        })
        .map_err(|e| format!("failed to spawn flood producer thread: {e}"))?;

    // Concurrently sample UI snapshot reads at ~60 Hz pacing while the flood streams.
    let mut snapshot_latencies_us: Vec<f64> = Vec::with_capacity(512);
    let mut frames_sampled: u64 = 0;
    let mut saw_sentinel = false;
    let deadline = Instant::now() + Duration::from_secs(60);

    while Instant::now() < deadline {
        if worker.bridge.dirty.swap(false, Ordering::Acquire) {
            let t0 = Instant::now();
            let snap = worker.bridge.snapshot.lock().clone();
            let dt_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
            snapshot_latencies_us.push(dt_us);
            frames_sampled += 1;
            if producer_done.load(Ordering::Acquire) {
                for row in &snap.grid.rows {
                    if row.plain_text().contains(FLOOD_SENTINEL) {
                        saw_sentinel = true;
                        break;
                    }
                }
                if saw_sentinel {
                    break;
                }
            }
        } else if producer_done.load(Ordering::Acquire) {
            let snap = worker.bridge.snapshot.lock().clone();
            if snap
                .grid
                .rows
                .iter()
                .any(|row| row.plain_text().contains(FLOOD_SENTINEL))
            {
                saw_sentinel = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        } else {
            std::thread::sleep(Duration::from_millis(4));
        }
    }

    let elapsed = started.elapsed();
    let _ = producer.join();
    worker.join();

    if !saw_sentinel {
        return Err("flood benchmark timed out before VT worker observed sentinel".to_owned());
    }

    snapshot_latencies_us.sort_by(|a, b| a.total_cmp(b));
    let p50_us = percentile(&snapshot_latencies_us, 0.50);
    let p95_us = percentile(&snapshot_latencies_us, 0.95);
    let max_us = snapshot_latencies_us.last().copied().unwrap_or(0.0);

    let elapsed_secs = elapsed.as_secs_f64().max(1e-6);
    let elapsed_ms = elapsed_secs * 1_000.0;
    let total_bytes = total_bytes_sent.load(Ordering::Acquire);
    let total_mib = total_bytes as f64 / (1024.0 * 1024.0);
    let lines_per_sec = FLOOD_LINE_COUNT as f64 / elapsed_secs;
    let mib_per_sec = total_mib / elapsed_secs;
    let yields = backpressure_yields.load(Ordering::Acquire);
    let total_wakes = wakes.load(Ordering::Acquire);

    println!(
        "{{\"mode\":\"flood\",\"lines\":{FLOOD_LINE_COUNT},\"total_mib\":{total_mib:.2},\"elapsed_ms\":{elapsed_ms:.2},\"lines_per_sec\":{lines_per_sec:.0},\"mib_per_sec\":{mib_per_sec:.2},\"channel_capacity\":{PTY_OUTPUT_CHANNEL_CAPACITY},\"backpressure_yields\":{yields},\"ui_wakes\":{total_wakes},\"frames_sampled\":{frames_sampled},\"snapshot_read_p50_us\":{p50_us:.1},\"snapshot_read_p95_us\":{p95_us:.1},\"snapshot_read_max_us\":{max_us:.1}}}"
    );
    Ok(())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::{BenchMode, parse_bench_mode};

    #[test]
    fn parse_bench_mode_supports_separate_and_equals_forms_and_rejects_unknown() {
        assert_eq!(parse_bench_mode(&[]), Ok(None));
        assert_eq!(
            parse_bench_mode(&["--bench".to_owned(), "launch".to_owned()]),
            Ok(Some(BenchMode::Launch))
        );
        assert_eq!(
            parse_bench_mode(&["--bench=panes4".to_owned()]),
            Ok(Some(BenchMode::Panes4))
        );
        assert_eq!(
            parse_bench_mode(&["--bench=flood".to_owned()]),
            Ok(Some(BenchMode::Flood))
        );
        assert!(parse_bench_mode(&["--bench".to_owned()]).is_err());
        assert!(parse_bench_mode(&["--bench=unknown".to_owned()]).is_err());
    }
}
