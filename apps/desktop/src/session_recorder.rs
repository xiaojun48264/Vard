//! Non-blocking asciinema v2 (`.cast`) session transcript recorder.
//!
//! Architecture invariants:
//! - Red Line #3: Strictly bounded `crossbeam_channel::bounded` writer queue (zero unbounded
//!   channels); saturated disks drop recording chunks cleanly rather than stalling PTY or UI.
//! - Red Line #4: Zero synchronous disk I/O on the Rune UI thread; directory creation, file
//!   creation, header writing, streaming event flushes, and close all execute on a dedicated
//!   background writer thread.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use app_kernel::PaneId;
use bytes::Bytes;
use crossbeam_channel::{Sender, TrySendError, bounded};
use parking_lot::Mutex;

const RECORDER_QUEUE_CAPACITY: usize = 256;
static RECORDING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Non-blocking stream event delivered to a Pane's background `.cast` writer thread.
#[derive(Clone, Debug)]
pub enum RecorderMsg {
    Output(Bytes),
    Input(Bytes),
    Resize { cols: u16, rows: u16 },
    Stop,
}

/// Shared non-blocking tap attached to a Pane's PTY stream (`O(1)` lock-free skip when `None`).
pub type PaneRecordTap = Arc<Mutex<Option<Sender<RecorderMsg>>>>;

/// Creates an initially inactive recording tap for a Pane.
pub fn new_pane_record_tap() -> PaneRecordTap {
    Arc::new(Mutex::new(None))
}

/// Non-blockingly taps a PTY byte chunk into `tap` if recording is active (zero blocking).
pub fn tap_record_output(tap: &PaneRecordTap, chunk: &Bytes) {
    if chunk.is_empty() {
        return;
    }
    let guard = tap.lock();
    if let Some(tx) = guard.as_ref() {
        let _ = tx.try_send(RecorderMsg::Output(chunk.clone()));
    }
}

/// Non-blockingly taps an outbound PTY input byte chunk into `tap` if recording is active.
pub fn tap_record_input(tap: &PaneRecordTap, chunk: &Bytes) {
    if chunk.is_empty() {
        return;
    }
    let guard = tap.lock();
    if let Some(tx) = guard.as_ref() {
        let _ = tx.try_send(RecorderMsg::Input(chunk.clone()));
    }
}

/// Non-blockingly taps a terminal resize event into `tap` if recording is active.
pub fn tap_record_resize(tap: &PaneRecordTap, cols: u16, rows: u16) {
    let guard = tap.lock();
    if let Some(tx) = guard.as_ref() {
        let _ = tx.try_send(RecorderMsg::Resize { cols, rows });
    }
}

/// Active asciinema v2 `.cast` session recorder owned by `DesktopHost` for one **Pane**.
pub struct SessionRecorderHandle {
    tx: Option<Sender<RecorderMsg>>,
    output_path: PathBuf,
    started_at: Instant,
    dropped_events: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl SessionRecorderHandle {
    /// Starts a non-blocking asciinema v2 `.cast` recording inside `log_dir`.
    ///
    /// Performs zero synchronous disk I/O on the calling (UI) thread: path naming happens in
    /// memory, and directory creation + file creation + header serialization run on the spawned
    /// writer thread.
    pub fn start(
        log_dir: PathBuf,
        host_label: &str,
        pane_id: PaneId,
        cols: u16,
        rows: u16,
    ) -> Self {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let seq = RECORDING_SEQ.fetch_add(1, Ordering::Relaxed);
        let slug = sanitize_host_slug(host_label);
        let filename = format!("{slug}-{now_unix}-p{}-{seq}.cast", pane_id.0);
        let output_path = log_dir.join(filename);
        let title = format!("Vard · {host_label}");

        let (tx, rx) = bounded::<RecorderMsg>(RECORDER_QUEUE_CAPACITY);
        let dropped_events = Arc::new(AtomicU64::new(0));
        let started_at = Instant::now();
        let path_for_thread = output_path.clone();

        let thread = thread::Builder::new()
            .name(format!("vard-cast-rec-{}", pane_id.0))
            .spawn(move || {
                run_cast_writer(
                    &path_for_thread,
                    cols.max(1),
                    rows.max(1),
                    now_unix,
                    &title,
                    started_at,
                    rx,
                );
            })
            .ok();

        Self {
            tx: Some(tx),
            output_path,
            started_at,
            dropped_events,
            thread,
        }
    }

    pub fn sender(&self) -> Option<Sender<RecorderMsg>> {
        self.tx.clone()
    }

    pub fn path(&self) -> &Path {
        &self.output_path
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    pub fn try_record(&self, msg: RecorderMsg) {
        if let Some(tx) = self.tx.as_ref()
            && matches!(tx.try_send(msg), Err(TrySendError::Full(_)))
        {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Stops recording and flushes/closes the `.cast` file on a background reaper thread so the
    /// Rune UI thread never blocks on disk flush (Red Line #4).
    pub fn stop_nonblocking(mut self) -> PathBuf {
        let path = self.output_path.clone();
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(RecorderMsg::Stop);
            drop(tx);
        }
        if let Some(handle) = self.thread.take() {
            let _ = thread::Builder::new()
                .name("vard-cast-reaper".to_owned())
                .spawn(move || {
                    let _ = handle.join();
                });
        }
        path
    }

    /// Stops recording and synchronously waits for flush/close (for background reapers and tests).
    pub fn stop_and_join(mut self) -> PathBuf {
        let path = self.output_path.clone();
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(RecorderMsg::Stop);
            drop(tx);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        path
    }
}

impl Drop for SessionRecorderHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(RecorderMsg::Stop);
            drop(tx);
        }
        if let Some(handle) = self.thread.take() {
            let _ = thread::Builder::new()
                .name("vard-cast-reaper".to_owned())
                .spawn(move || {
                    let _ = handle.join();
                });
        }
    }
}

/// Formats an asciinema v2 `.cast` JSON header line (RFC 8259 compliant, zero extra deps).
pub fn format_cast_header(cols: u16, rows: u16, timestamp: u64, title: &str) -> String {
    format!(
        "{{\"version\":2,\"width\":{},\"height\":{},\"timestamp\":{},\"title\":{}}}",
        cols.max(1),
        rows.max(1),
        timestamp,
        json_quote_string(title),
    )
}

/// Formats a single asciinema v2 `.cast` JSON event array line `[elapsed, kind, payload]`.
pub fn format_cast_event(elapsed_secs: f64, event_type: &str, payload: &str) -> String {
    let rounded = (elapsed_secs * 1_000_000.0).round() / 1_000_000.0;
    format!(
        "[{rounded},{},{}]",
        json_quote_string(event_type),
        json_quote_string(payload),
    )
}

fn json_quote_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Resolves the effective session recording output directory (`configured` or `<base>/recordings`).
pub fn resolve_session_log_dir(configured: Option<&str>, default_base_dir: &Path) -> PathBuf {
    if let Some(raw) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
            && let Some(home) = std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from)
        {
            return home.join(rest);
        }
        return PathBuf::from(raw);
    }
    default_base_dir.join("recordings")
}

fn sanitize_host_slug(host_label: &str) -> String {
    let slug: String = host_label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() {
        "session".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn run_cast_writer(
    output_path: &Path,
    cols: u16,
    rows: u16,
    timestamp: u64,
    title: &str,
    started_at: Instant,
    rx: crossbeam_channel::Receiver<RecorderMsg>,
) {
    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
        && fs::create_dir_all(parent).is_err()
    {
        return;
    }
    let Ok(file) = File::create(output_path) else {
        return;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(output_path, fs::Permissions::from_mode(0o600));
    }

    let mut writer = BufWriter::new(file);
    let header = format_cast_header(cols, rows, timestamp, title);
    if writeln!(writer, "{header}").is_err() {
        return;
    }
    let _ = writer.flush();

    while let Ok(msg) = rx.recv() {
        let elapsed = started_at.elapsed().as_secs_f64();
        let line = match msg {
            RecorderMsg::Output(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                format_cast_event(elapsed, "o", &text)
            }
            RecorderMsg::Input(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                format_cast_event(elapsed, "i", &text)
            }
            RecorderMsg::Resize { cols, rows } => {
                format_cast_event(elapsed, "r", &format!("{}x{}", cols.max(1), rows.max(1)))
            }
            RecorderMsg::Stop => break,
        };
        if writeln!(writer, "{line}").is_err() {
            break;
        }
    }
    let _ = writer.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cast_recorder_writes_valid_asciinema_v2_header_and_events_and_flushes_on_stop() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rec = SessionRecorderHandle::start(
            tmp.path().to_path_buf(),
            "prod-web-01",
            PaneId(7),
            100,
            32,
        );
        rec.try_record(RecorderMsg::Output(Bytes::from_static(
            b"\x1b[32mhello\x1b[0m\r\n",
        )));
        rec.try_record(RecorderMsg::Input(Bytes::from_static(b"ls -la\r")));
        rec.try_record(RecorderMsg::Resize {
            cols: 120,
            rows: 40,
        });

        let path = rec.stop_and_join();
        assert!(path.is_file(), "recording file must be flushed on stop");
        let content = fs::read_to_string(&path).expect("read .cast");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 4, "expected header + 3 event lines: {content}");

        let header: serde_json::Value = serde_json::from_str(lines[0]).expect("valid header json");
        assert_eq!(header["version"], 2);
        assert_eq!(header["width"], 100);
        assert_eq!(header["height"], 32);
        assert!(header["timestamp"].is_u64());
        assert_eq!(header["title"], "Vard · prod-web-01");

        let ev_out: serde_json::Value = serde_json::from_str(lines[1]).expect("valid output json");
        assert_eq!(ev_out[1], "o");
        assert_eq!(ev_out[2], "\x1b[32mhello\x1b[0m\r\n");

        let ev_in: serde_json::Value = serde_json::from_str(lines[2]).expect("valid input json");
        assert_eq!(ev_in[1], "i");
        assert_eq!(ev_in[2], "ls -la\r");

        let ev_resize: serde_json::Value =
            serde_json::from_str(lines[3]).expect("valid resize json");
        assert_eq!(ev_resize[1], "r");
        assert_eq!(ev_resize[2], "120x40");
    }
}
