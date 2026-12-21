use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;
use vt_core::{
    PTY_OUTPUT_CHANNEL_CAPACITY, PtyOutbound, Rgb, VtControl, VtEffectEvent, VtWorkerConfig,
    spawn_vt_worker,
};

fn wait_until_dirty(dirty: &AtomicBool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if dirty.swap(false, Ordering::Acquire) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    false
}

fn collect_pty_replies(rx: &mut mpsc::Receiver<PtyOutbound>, timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    while Instant::now() < deadline {
        match rx.try_recv() {
            Ok(PtyOutbound::Bytes(b)) => out.extend_from_slice(&b),
            Ok(_) => {}
            Err(_) => {
                if !out.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
    out
}

#[test]
fn vt_worker_renders_ansi_truecolor_and_marks_dirty_rows() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 40,
            rows: 6,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_clone.fetch_add(1, Ordering::Relaxed);
        },
    );

    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b[1;38;2;255;128;64mHello\x1b[0m\r\n\xe4\xb8\xad\xe6\x96\x87",
        ))
        .expect("send bytes to bounded channel");

    assert!(
        wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)),
        "expected VT worker to mark snapshot dirty"
    );

    let snap = worker.bridge.snapshot.lock().clone();
    assert_eq!(snap.cols, 40);
    assert_eq!(snap.rows, 6);
    assert_eq!(snap.grid.row_text(0).as_deref(), Some("Hello"));
    assert_eq!(snap.grid.row_text(1).as_deref(), Some("中文"));
    assert!(snap.dirty_rows[0], "row 0 should be marked dirty");
    assert!(snap.dirty_rows[1], "row 1 should be marked dirty");

    let first_cell = &snap.grid.rows[0].cells[0];
    assert_eq!(first_cell.text, "H");
    assert_eq!(first_cell.style.fg, Rgb::new(255, 128, 64));
    assert!(first_cell.style.bold);
    assert!(wakes.load(Ordering::Relaxed) >= 1);

    // Second incremental write touching only row 3 must mark row 3 dirty and leave untouched rows clean.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[4;1HRow3"))
        .expect("send incremental row 3 update");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));
    let inc = worker.bridge.snapshot.lock().clone();
    assert_eq!(inc.grid.row_text(3).as_deref(), Some("Row3"));
    assert!(inc.dirty_rows[3], "modified row 3 should be dirty");
    assert!(!inc.dirty_rows[0], "unmodified row 0 should remain clean");
    assert!(!inc.dirty_rows[2], "unmodified row 2 should remain clean");

    // Coalesced writes while UI hasn't consumed `dirty`: both row 2 and row 4 must remain dirty.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[3;1HRow2"))
        .expect("send row 2");
    assert!(
        Instant::now() < Instant::now() + Duration::from_secs(1)
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while !worker.bridge.dirty.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(worker.bridge.dirty.load(Ordering::Acquire));
    // Do NOT clear `dirty`; send a second chunk modifying row 4 and wait for it to land.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[5;1HRow4"))
        .expect("send row 4");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let s = worker.bridge.snapshot.lock().clone();
        if s.grid.row_text(4).as_deref() == Some("Row4") {
            assert!(
                s.dirty_rows[2],
                "coalesced snapshot must preserve unconsumed dirty row 2"
            );
            assert!(
                s.dirty_rows[4],
                "coalesced snapshot must include newly dirty row 4"
            );
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for coalesced Row4");
        std::thread::sleep(Duration::from_millis(2));
    }

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_emits_osc7_cwd_title_and_bell_events() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(
        VtWorkerConfig::default(),
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    // OSC 7 CWD with percent-encoding, OSC 2 title, and BEL.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b]7;file://prod-01/var/log/my%20app\x07\x1b]2;prod-01: /var/log\x07\x07",
        ))
        .expect("send osc sequences");

    let mut events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while events.len() < 3 && Instant::now() < deadline {
        if let Ok(ev) = worker.bridge.rx_vt_events.recv_timeout(Duration::from_millis(50)) {
            events.push(ev);
        }
    }

    assert!(
        events.contains(&VtEffectEvent::CwdChanged("/var/log/my app".to_owned())),
        "expected decoded OSC 7 CwdChanged, got {events:?}"
    );
    assert!(
        events.contains(&VtEffectEvent::TitleChanged(
            "prod-01: /var/log".to_owned()
        )),
        "expected OSC 2 TitleChanged, got {events:?}"
    );
    assert!(
        events.contains(&VtEffectEvent::Bell),
        "expected Bell event, got {events:?}"
    );

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_tracks_alternate_screen_and_osc133_or_fallback_command_line() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 60,
            rows: 8,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    // 1. Plain prompt without OSC 133 falls back to cursor logical line.
    tx_pty_out
        .try_send(Bytes::from_static(b"user@host:~$ ls -la"))
        .expect("send plain line");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(!snap.is_alt_screen);
    assert_eq!(
        snap.current_command_line.as_deref(),
        Some("user@host:~$ ls -la")
    );

    // 2a. Empty OSC 133 prompt (before typing) must NOT leak the prompt as current_command_line.
    tx_pty_out
        .try_send(Bytes::from_static(b"\r\n\x1b]133;A\x07prod# \x1b]133;B\x07"))
        .expect("send empty osc 133 prompt");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));
    let snap = worker.bridge.snapshot.lock().clone();
    assert_eq!(
        snap.current_command_line, None,
        "empty OSC 133 input zone must not return prompt text"
    );

    // 2b. OSC 133 prompt (A) + input (B) extracts only the command input zone.
    tx_pty_out
        .try_send(Bytes::from_static(b"rm -rf /tmp/demo"))
        .expect("send osc 133 command");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));
    let snap = worker.bridge.snapshot.lock().clone();
    assert_eq!(
        snap.current_command_line.as_deref(),
        Some("rm -rf /tmp/demo")
    );

    // 3. Enter Alternate Screen (vim / htop / tmux) and home cursor.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1049h\x1b[HVIM BUFFER"))
        .expect("enter alt screen");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(snap.is_alt_screen);
    assert_eq!(snap.grid.row_text(0).as_deref(), Some("VIM BUFFER"));

    // 4. Leave Alternate Screen.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1049l"))
        .expect("leave alt screen");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(!snap.is_alt_screen);

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_replies_to_da1_dsr_and_osc_color_queries_in_place() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, mut rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 80,
            rows: 24,
            default_fg: Rgb::new(0x11, 0x22, 0x33),
            default_bg: Rgb::new(0x44, 0x55, 0x66),
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    // DA1 (CSI c), DSR cursor position (CSI 6 n), OSC 10 foreground color query.
    tx_pty_out
        .try_send(Bytes::from_static(b"AB\x1b[c\x1b[6n\x1b]10;?\x07"))
        .expect("send queries");

    let replies = collect_pty_replies(&mut rx_pty_in, Duration::from_secs(2));
    let replies_str = String::from_utf8_lossy(&replies);

    assert!(
        replies_str.contains("\x1b[?62;"),
        "expected DA1 reply in {replies_str:?}"
    );
    assert!(
        replies_str.contains("\x1b[1;3R"),
        "expected DSR cursor position reply (row 1, col 3) in {replies_str:?}"
    );
    assert!(
        replies_str.contains("rgb:1111/2222/3333"),
        "expected OSC 10 fg color reply in {replies_str:?}"
    );

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_handles_resize_scrollback_and_hidden_pane_snapshot_suppression() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 30,
            rows: 4,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_clone.fetch_add(1, Ordering::Relaxed);
        },
    );

    // Emit 10 lines into a 4-row terminal so lines 0..6 enter scrollback.
    let mut payload = String::new();
    for i in 0..10 {
        payload.push_str(&format!("line-{i:02}\r\n"));
    }
    tx_pty_out
        .try_send(Bytes::from(payload))
        .expect("send lines");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));

    let snap = worker.bridge.snapshot.lock().clone();
    assert!(
        snap.scrollback_len >= 6,
        "expected scrollback_len >= 6, got {}",
        snap.scrollback_len
    );
    assert_eq!(snap.viewport_offset, 0);

    // Scroll up 4 rows into scrollback history.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SetScrollOffset(4))
        .expect("send scroll");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));
    let scrolled = worker.bridge.snapshot.lock().clone();
    assert_eq!(scrolled.viewport_offset, 4);
    assert_ne!(scrolled.grid.row_text(0), snap.grid.row_text(0));

    // Resize updates snapshot dimensions.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::Resize {
            cols: 50,
            rows: 10,
            pixel_w: 400,
            pixel_h: 160,
        })
        .expect("send resize");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));
    let resized = worker.bridge.snapshot.lock().clone();
    assert_eq!(resized.cols, 50);
    assert_eq!(resized.rows, 10);

    // Hide Pane: incoming bytes must NOT trigger snapshot publishing or UI wakes.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SetVisible(false))
        .expect("hide pane");
    std::thread::sleep(Duration::from_millis(30));
    worker.bridge.dirty.store(false, Ordering::Release);
    let wakes_before_hidden = wakes.load(Ordering::Relaxed);

    tx_pty_out
        .try_send(Bytes::from_static(b"HIDDEN_UPDATE\r\n"))
        .expect("send hidden bytes");
    std::thread::sleep(Duration::from_millis(60));
    assert!(
        !worker.bridge.dirty.load(Ordering::Acquire),
        "hidden pane must suppress snapshot dirty updates"
    );
    assert_eq!(
        wakes.load(Ordering::Relaxed),
        wakes_before_hidden,
        "hidden pane must suppress UI wakes"
    );

    // Show Pane again: must immediately resync full snapshot including hidden output.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SetVisible(true))
        .expect("show pane");
    assert!(wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)));
    let synced = worker.bridge.snapshot.lock().clone();
    assert!(
        synced.dirty_rows.iter().all(|&d| d),
        "resync after visibility restore should mark all rows dirty"
    );
    let all_text = synced.grid.plain_text();
    assert!(
        all_text.contains("HIDDEN_UPDATE"),
        "resynced snapshot should contain output written while hidden, got:\n{all_text}"
    );

    drop(tx_pty_out);
    worker.join();
}
