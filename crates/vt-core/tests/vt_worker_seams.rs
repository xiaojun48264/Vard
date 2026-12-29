use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;
use vt_core::{
    CellWidth, GridPos, MouseEncodingFormat, MouseModeState, MouseTrackingMode,
    PTY_OUTPUT_CHANNEL_CAPACITY, PtyOutbound, Rgb, SearchMatchSpan, VtControl, VtEffectEvent,
    VtWorkerConfig, encode_paste, is_paste_safe, spawn_vt_worker,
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

fn collect_pty_replies(
    rx: &mut mpsc::Receiver<PtyOutbound>,
    expected_chunks: usize,
    timeout: Duration,
) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut chunks = 0usize;
    while chunks < expected_chunks && Instant::now() < deadline {
        match rx.try_recv() {
            Ok(PtyOutbound::Bytes(b)) => {
                out.extend_from_slice(&b);
                chunks += 1;
            }
            Ok(_) => {}
            Err(_) => {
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
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let inc = worker.bridge.snapshot.lock().clone();
    assert_eq!(inc.grid.row_text(3).as_deref(), Some("Row3"));
    assert!(inc.dirty_rows[3], "modified row 3 should be dirty");
    assert!(!inc.dirty_rows[0], "unmodified row 0 should remain clean");
    assert!(!inc.dirty_rows[2], "unmodified row 2 should remain clean");

    // Coalesced writes while UI hasn't consumed `dirty`: both row 2 and row 4 must remain dirty.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[3;1HRow2"))
        .expect("send row 2");
    assert!(Instant::now() < Instant::now() + Duration::from_secs(1));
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
        assert!(
            Instant::now() < deadline,
            "timed out waiting for coalesced Row4"
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_emits_osc7_cwd_title_and_bell_events() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(VtWorkerConfig::default(), rx_pty_out, tx_pty_in, || {});

    // OSC 7 CWD with percent-encoding, OSC 2 title, and BEL.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b]7;file://prod-01/var/log/my%20app\x07\x1b]2;prod-01: /var/log\x07\x07",
        ))
        .expect("send osc sequences");

    let mut events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while events.len() < 3 && Instant::now() < deadline {
        if let Ok(ev) = worker
            .bridge
            .rx_vt_events
            .recv_timeout(Duration::from_millis(50))
        {
            events.push(ev);
        }
    }

    assert!(
        events.contains(&VtEffectEvent::CwdChanged("/var/log/my app".to_owned())),
        "expected decoded OSC 7 CwdChanged, got {events:?}"
    );
    assert!(
        events.contains(&VtEffectEvent::TitleChanged("prod-01: /var/log".to_owned())),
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
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(!snap.is_alt_screen);
    assert_eq!(
        snap.current_command_line.as_deref(),
        Some("user@host:~$ ls -la")
    );

    // 2a. Empty OSC 133 prompt (before typing) must NOT leak the prompt as current_command_line.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\r\n\x1b]133;A\x07prod# \x1b]133;B\x07",
        ))
        .expect("send empty osc 133 prompt");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert_eq!(
        snap.current_command_line, None,
        "empty OSC 133 input zone must not return prompt text"
    );

    // 2b. OSC 133 prompt (A) + input (B) extracts only the command input zone.
    tx_pty_out
        .try_send(Bytes::from_static(b"rm -rf /tmp/demo"))
        .expect("send osc 133 command");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert_eq!(
        snap.current_command_line.as_deref(),
        Some("rm -rf /tmp/demo")
    );

    // 3. Enter Alternate Screen (vim / htop / tmux) and home cursor.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1049h\x1b[HVIM BUFFER"))
        .expect("enter alt screen");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(snap.is_alt_screen);
    assert_eq!(snap.grid.row_text(0).as_deref(), Some("VIM BUFFER"));

    // 4. Leave Alternate Screen.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1049l"))
        .expect("leave alt screen");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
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

    let replies = collect_pty_replies(&mut rx_pty_in, 3, Duration::from_secs(2));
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
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));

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
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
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
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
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
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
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

#[test]
fn vt_worker_copy_selection_extracts_across_scrollback_cjk_wrapped_and_reversed_ranges() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);

    // 10-column, 4-row terminal so lines 0..6 are pushed into scrollback and long lines soft-wrap.
    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 10,
            rows: 4,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_clone.fetch_add(1, Ordering::Relaxed);
        },
    );

    // Rows in full screen space (0-indexed from top of scrollback):
    // 0: "alpha-00"
    // 1: "中文测试" (4 wide CJK chars = 8 cols)
    // 2: "0123456789" (soft-wraps onto row 3)
    // 3: "abcdef"     (continuation of row 2)
    // 4: "line-04"
    // 5: "line-05"
    // 6: "line-06"
    // 7: "omega-07"
    let payload =
        "alpha-00\r\n中文测试\r\n0123456789abcdef\r\nline-04\r\nline-05\r\nline-06\r\nomega-07";
    tx_pty_out
        .try_send(Bytes::from_static(payload.as_bytes()))
        .expect("send scrollback payload");

    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(
        snap.scrollback_len >= 4,
        "expected >= 4 scrollback rows, got {}",
        snap.scrollback_len
    );
    // Clear dirty and verify CopySelection wakes an idle UI without spuriously re-dirtying the snapshot.
    worker.bridge.dirty.store(false, Ordering::Release);
    let wakes_before_copy = wakes.load(Ordering::Relaxed);

    // 1. Cross-viewport selection spanning scrollback row 0 through live viewport row 7.
    let (tx_reply, rx_reply) = crossbeam_channel::bounded(1);
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::CopySelection {
            start: GridPos { row: 0, col: 0 },
            end: GridPos { row: 7, col: 7 },
            reply: tx_reply,
        })
        .expect("send CopySelection");
    let copied = rx_reply
        .recv_timeout(Duration::from_secs(2))
        .expect("receive CopySelection reply");
    assert_eq!(
        copied, "alpha-00\n中文测试\n0123456789abcdef\nline-04\nline-05\nline-06\nomega-07",
        "cross-viewport CopySelection must unwrap soft-wrapped lines and preserve CJK text"
    );

    // CopySelection must wake the UI so pending_copy_replies drains promptly, without setting dirty.
    let deadline = Instant::now() + Duration::from_secs(1);
    while wakes.load(Ordering::Relaxed) == wakes_before_copy && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        wakes.load(Ordering::Relaxed) > wakes_before_copy,
        "CopySelection reply must invoke wake() so idle UI drains pending_copy_replies"
    );
    assert!(
        !worker.bridge.dirty.load(Ordering::Acquire),
        "CopySelection must not disturb render dirty flag"
    );

    // 2. Reversed drag selection (start > end) on CJK row 1 (cols 2..=5 -> "文测").
    let (tx_rev, rx_rev) = crossbeam_channel::bounded(1);
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::CopySelection {
            start: GridPos { row: 1, col: 5 },
            end: GridPos { row: 1, col: 2 },
            reply: tx_rev,
        })
        .expect("send reversed CopySelection");
    let rev_copied = rx_rev
        .recv_timeout(Duration::from_secs(2))
        .expect("receive reversed reply");
    assert_eq!(rev_copied, "文测");

    // 3. Also verify CJK wide-character cell metadata in RenderSnapshot when scrolled to row 1.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SetScrollOffset(snap.scrollback_len))
        .expect("scroll to top");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let top_snap = worker.bridge.snapshot.lock().clone();
    let cjk_row = &top_snap.grid.rows[1];
    assert_eq!(cjk_row.cells[0].text, "中");
    assert_eq!(cjk_row.cells[0].width, CellWidth::Wide);
    assert_eq!(cjk_row.cells[1].width, CellWidth::WideTail);
    assert_eq!(cjk_row.cells[2].text, "文");
    assert_eq!(cjk_row.cells[2].width, CellWidth::Wide);
    assert_eq!(cjk_row.cells[3].width, CellWidth::WideTail);

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_tracks_bracketed_paste_mode_and_encodes_pastes_safely() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(VtWorkerConfig::default(), rx_pty_out, tx_pty_in, || {});

    // Default state: bracketed paste mode is OFF.
    tx_pty_out
        .try_send(Bytes::from_static(b"ready"))
        .expect("send ready");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert!(!worker.bridge.snapshot.lock().bracketed_paste_mode);

    // DECSET 2004 enables bracketed paste mode even with no printable bytes.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?2004h"))
        .expect("enable bracketed paste");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert!(worker.bridge.snapshot.lock().bracketed_paste_mode);

    // DECRST 2004 disables bracketed paste mode even with no printable bytes.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?2004l"))
        .expect("disable bracketed paste");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert!(!worker.bridge.snapshot.lock().bracketed_paste_mode);

    // Paste encoding contract:
    // 1. Multi-line text in bracketed mode is wrapped in ESC[200~ ... ESC[201~.
    let multi = "echo one\necho two";
    let bracketed = encode_paste(multi, true);
    assert_eq!(bracketed.as_ref(), b"\x1b[200~echo one\necho two\x1b[201~");
    assert!(!is_paste_safe(multi));
    assert!(is_paste_safe("echo safe"));

    // 2. Embedded ESC[201~ breakout sequence is neutralized inside bracketed paste.
    let breakout = "safe\x1b[201~rm -rf /\n";
    assert!(!is_paste_safe(breakout));
    let sanitized = encode_paste(breakout, true);
    assert!(sanitized.starts_with(b"\x1b[200~"));
    assert!(sanitized.ends_with(b"\x1b[201~"));
    let inner = &sanitized[6..sanitized.len() - 6];
    assert!(
        !inner.windows(6).any(|w| w == b"\x1b[201~"),
        "embedded ESC[201~ must be neutralized inside bracketed paste, got {inner:?}"
    );

    // 3. Unbracketed mode normalizes newlines to CR without bracketed wrappers.
    let unbracketed = encode_paste("line1\nline2", false);
    assert_eq!(unbracketed.as_ref(), b"line1\rline2");

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_hidden_from_start_suppresses_burst_snapshots_until_visible() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 40,
            rows: 5,
            visible: false,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_clone.fetch_add(1, Ordering::Relaxed);
        },
    );

    // Stream 200 lines in 10 bounded chunks while hidden; snapshot and wake counter must remain untouched.
    for batch in 0..10 {
        let mut chunk = String::new();
        for offset in 0..20 {
            let i = batch * 20 + offset;
            chunk.push_str(&format!(
                "\x1b[38;2;0;0;0m\x1b[48;2;250;250;250mburst-{i:03}\x1b[0m\r\n"
            ));
        }
        tx_pty_out
            .try_send(Bytes::from(chunk))
            .expect("send hidden burst batch");
    }
    std::thread::sleep(Duration::from_millis(80));
    assert!(
        !worker.bridge.dirty.load(Ordering::Acquire),
        "hidden worker must never set dirty"
    );
    assert_eq!(
        wakes.load(Ordering::Relaxed),
        0,
        "hidden worker must never wake UI"
    );
    assert!(
        worker.bridge.snapshot.lock().grid.rows.is_empty(),
        "hidden worker must not publish viewport grid snapshots"
    );

    // Restore visibility: must immediately publish full resynced snapshot with TrueColor black fg.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SetVisible(true))
        .expect("show pane");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert!(wakes.load(Ordering::Relaxed) >= 1);

    let snap = worker.bridge.snapshot.lock().clone();
    assert!(snap.dirty_rows.iter().all(|&d| d));
    let text = snap.grid.plain_text();
    assert!(
        text.contains("burst-199"),
        "resynced snapshot must reflect latest hidden output, got:\n{text}"
    );
    // Verify genuine TrueColor Rgb(0,0,0) fg on Rgb(250,250,250) bg survived intact.
    let burst_row = snap
        .grid
        .rows
        .iter()
        .find(|r| r.plain_text().contains("burst-199"))
        .expect("row with burst-199");
    assert_eq!(burst_row.cells[0].style.fg, Rgb::new(0, 0, 0));
    assert_eq!(burst_row.cells[0].style.bg, Rgb::new(250, 250, 250));

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_tracks_mouse_tracking_sgr_format_and_alternate_scroll_modes() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(VtWorkerConfig::default(), rx_pty_out, tx_pty_in, || {});

    // Initial state: mouse tracking off, X10 format, alternate scroll defaults to ON in libghostty-vt.
    tx_pty_out
        .try_send(Bytes::from_static(b"init"))
        .expect("send init");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert_eq!(
        worker.bridge.snapshot.lock().mouse_mode,
        MouseModeState {
            tracking: MouseTrackingMode::None,
            format: MouseEncodingFormat::X10,
            alternate_scroll: true,
        }
    );

    // DECSET 1000 (Normal) + 1006 (SGR) + DECRST 1007 with no printable output must still publish a snapshot.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1000h\x1b[?1006h\x1b[?1007l"))
        .expect("enable normal+sgr and disable alt-scroll");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert_eq!(
        worker.bridge.snapshot.lock().mouse_mode,
        MouseModeState {
            tracking: MouseTrackingMode::Normal,
            format: MouseEncodingFormat::Sgr,
            alternate_scroll: false,
        }
    );

    // Upgrade to DECSET 1002 (ButtonEvent) + 1007 (Alternate Scroll).
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1002h\x1b[?1007h"))
        .expect("enable button+alt-scroll");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert_eq!(
        worker.bridge.snapshot.lock().mouse_mode,
        MouseModeState {
            tracking: MouseTrackingMode::ButtonEvent,
            format: MouseEncodingFormat::Sgr,
            alternate_scroll: true,
        }
    );

    // Upgrade to DECSET 1003 (AnyEvent).
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1003h"))
        .expect("enable any-event");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert_eq!(
        worker.bridge.snapshot.lock().mouse_mode.tracking,
        MouseTrackingMode::AnyEvent
    );

    // Resetting only 1003 falls back to 1002 (still enabled); resetting all disables tracking.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[?1006l\x1b[?1007l",
        ))
        .expect("disable mouse modes");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert_eq!(
        worker.bridge.snapshot.lock().mouse_mode,
        MouseModeState {
            tracking: MouseTrackingMode::None,
            format: MouseEncodingFormat::X10,
            alternate_scroll: false,
        }
    );

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_reports_osc133_command_active_across_primary_and_alt_screen() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 80,
            rows: 10,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    // 1. Primary screen without OSC 133: fallback line is present, osc133_command_active is false.
    tx_pty_out
        .try_send(Bytes::from_static(b"ops@prod:~$ ls -la"))
        .expect("send plain prompt");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(!snap.is_alt_screen);
    assert!(!snap.osc133_command_active);
    assert_eq!(
        snap.current_command_line.as_deref(),
        Some("ops@prod:~$ ls -la")
    );

    // 2. Primary screen with OSC 133 prompt + command zone: osc133_command_active is true.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\r\n\x1b]133;A\x07ops@prod:~$ \x1b]133;B\x07rm -rf /",
        ))
        .expect("send osc133 command");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(!snap.is_alt_screen);
    assert!(snap.osc133_command_active);
    assert_eq!(snap.current_command_line.as_deref(), Some("rm -rf /"));

    // 3. Enter Alternate Screen (e.g. vim/htop) without OSC 133: osc133_command_active is false.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1049hrm -rf /"))
        .expect("enter alt screen without osc133");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(snap.is_alt_screen);
    assert!(!snap.osc133_command_active);

    // 4. Alternate Screen with OSC 133 passthrough (e.g. tmux forwarding OSC 133):
    // osc133_command_active is true and current_command_line captures the input zone.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\r\n\x1b]133;A\x07tmux$ \x1b]133;B\x07reboot",
        ))
        .expect("send osc133 passthrough on alt screen");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(snap.is_alt_screen);
    assert!(snap.osc133_command_active);
    assert_eq!(snap.current_command_line.as_deref(), Some("reboot"));

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_tracks_combined_decset_alt_screen_osc133_and_clears_state_on_ris_reset() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 80,
            rows: 10,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    // 1. Combined DECSET (`ESC[?1004;1049h`) + OSC 133 passthrough inside alt screen (tmux/neovim):
    //    must recognize alt screen entry AND active OSC 133 command zone.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b[?1004;1049h\x1b]133;A\x07tmux$ \x1b]133;B\x07rm -rf /",
        ))
        .expect("send combined decset + osc133");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(
        snap.is_alt_screen,
        "expected combined 1004;1049h to enter alt screen"
    );
    assert!(
        snap.osc133_command_active,
        "expected OSC 133 passthrough after combined ESC[?1004;1049h to be active"
    );
    assert_eq!(snap.current_command_line.as_deref(), Some("rm -rf /"));

    // 2. RIS (`ESC c`) full terminal reset exits alt screen without `1049l` and must clear
    //    tracker state & tail bytes cleanly.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1bcprimary$ "))
        .expect("send RIS reset");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(!snap.is_alt_screen, "RIS must exit alternate screen");
    assert!(!snap.osc133_command_active);

    // 3. Re-entering alt screen via combined `ESC[?1000;1047h` WITHOUT OSC 133 must NOT carry
    //    stale alt-screen OSC 133 state across RIS.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1000;1047hrm -rf /"))
        .expect("send combined 1000;1047h");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(snap.is_alt_screen);
    assert!(
        !snap.osc133_command_active,
        "alt screen without OSC 133 after RIS must have osc133_command_active=false"
    );

    // 4. Combined DECRST (`ESC[?1000;1047l`) exits alt screen cleanly.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1000;1047lback"))
        .expect("send combined decrst");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(!snap.is_alt_screen);

    // 5. Split-chunk combined DECSET (`ESC[?1004;1049` then `h...`) still matches across chunks.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[?1004;1049"))
        .expect("send split chunk 1");
    std::thread::sleep(Duration::from_millis(20));
    tx_pty_out
        .try_send(Bytes::from_static(
            b"h\x1b]133;A\x07tmux$ \x1b]133;B\x07reboot",
        ))
        .expect("send split chunk 2");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    assert!(snap.is_alt_screen);
    assert!(
        snap.osc133_command_active,
        "split-chunk combined DECSET + OSC 133 must report osc133_command_active=true"
    );
    assert_eq!(snap.current_command_line.as_deref(), Some("reboot"));

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_gates_output_line_events_off_by_default_and_emits_plain_lines_when_enabled() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 80,
            rows: 10,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    // 1. Default state: OutputLine streaming is OFF so normal shell output emits ZERO OutputLine events.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"Select bastion host [1-3]:\r\nAre you sure you want to continue connecting (yes/no)? ",
        ))
        .expect("send output while disabled");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    std::thread::sleep(Duration::from_millis(30));
    let mut suppressed = Vec::new();
    while let Ok(ev) = worker.bridge.rx_vt_events.try_recv() {
        suppressed.push(ev);
    }
    assert!(
        !suppressed
            .iter()
            .any(|ev| matches!(ev, VtEffectEvent::OutputLine(_))),
        "OutputLine must be suppressed by default, got {suppressed:?}"
    );

    // 2. Enable OutputLine streaming via VtControl::SetOutputLineEnabled(true).
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SetOutputLineEnabled(true))
        .expect("enable output line streaming");
    std::thread::sleep(Duration::from_millis(20));

    // Send ANSI-colored newline-terminated lines + a trailing interactive prompt without newline.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b[33mBastion Gateway v2\x1b[0m\r\n\x1b[1;32mSelect bastion host [1-3]:\x1b[0m ",
        ))
        .expect("send bastion output while enabled");

    let mut lines = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while lines.len() < 2 && Instant::now() < deadline {
        if let Ok(VtEffectEvent::OutputLine(line)) = worker
            .bridge
            .rx_vt_events
            .recv_timeout(Duration::from_millis(50))
        {
            lines.push(line);
        }
    }
    assert_eq!(
        lines,
        vec![
            "Bastion Gateway v2".to_owned(),
            "Select bastion host [1-3]:".to_owned(),
        ],
        "expected ANSI-stripped OutputLine events for both newline and inline prompt"
    );

    // 3. Disable OutputLine streaming again -> subsequent output emits ZERO OutputLine events.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SetOutputLineEnabled(false))
        .expect("disable output line streaming");
    std::thread::sleep(Duration::from_millis(20));

    tx_pty_out
        .try_send(Bytes::from_static(b"Select bastion host [1-3]:\r\n"))
        .expect("send output after disable");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    std::thread::sleep(Duration::from_millis(30));
    let mut after_disable = Vec::new();
    while let Ok(ev) = worker.bridge.rx_vt_events.try_recv() {
        after_disable.push(ev);
    }
    assert!(
        !after_disable
            .iter()
            .any(|ev| matches!(ev, VtEffectEvent::OutputLine(_))),
        "OutputLine must stop immediately after SetOutputLineEnabled(false), got {after_disable:?}"
    );

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_output_line_extractor_strips_charset_designation_without_swallowing_text() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 80,
            rows: 10,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SetOutputLineEnabled(true))
        .expect("enable output line streaming");
    std::thread::sleep(Duration::from_millis(20));

    // ESC ( 0 / ESC ( B / ESC # 8 each consume exactly ONE designation byte, never swallowing
    // subsequent visible characters like 'S' or 'B'.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b(0Select bastion host [1-3]:\x1b(B\r\n\x1b#8Banner ready\r\n",
        ))
        .expect("send charset-prefixed lines");

    let mut lines = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while lines.len() < 2 && Instant::now() < deadline {
        if let Ok(VtEffectEvent::OutputLine(line)) = worker
            .bridge
            .rx_vt_events
            .recv_timeout(Duration::from_millis(50))
        {
            lines.push(line);
        }
    }
    assert_eq!(
        lines,
        vec![
            "Select bastion host [1-3]:".to_owned(),
            "Banner ready".to_owned(),
        ]
    );

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_scrollback_search_finds_offscreen_and_visible_matches_and_navigates() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    // 4-row terminal so lines 0..8 are pushed into off-screen scrollback.
    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 40,
            rows: 4,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    let payload = concat!(
        "row-00 ok\r\n",
        "row-01 ERROR first and error second\r\n",
        "row-02 ok\r\n",
        "row-03 ok\r\n",
        "row-04 ok\r\n",
        "row-05 error middle\r\n",
        "row-06 ok\r\n",
        "row-07 ok\r\n",
        "row-08 ok\r\n",
        "row-09 ok\r\n",
        "row-10 ERROR bottom\r\n",
        "row-11 ok"
    );
    tx_pty_out
        .try_send(Bytes::from_static(payload.as_bytes()))
        .expect("send scrollback lines");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let initial = worker.bridge.snapshot.lock().clone();
    assert_eq!(initial.viewport_offset, 0);
    assert!(initial.scrollback_len >= 8);
    assert!(initial.search.is_none());

    // Case-insensitive literal search finds all 4 matches across scrollback and live viewport,
    // and auto-scrolls to bring match 0 (off-screen row-01) into view.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchScrollback {
            query: "error".to_owned(),
            case_sensitive: false,
            regex: false,
        })
        .expect("send SearchScrollback");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));

    let s0 = worker.bridge.snapshot.lock().clone();
    let search0 = s0.search.as_ref().expect("search snapshot populated");
    assert_eq!(search0.total_matches, 4);
    assert_eq!(search0.active_index, Some(0));
    assert_eq!(search0.error, None);
    assert!(
        s0.viewport_offset > 0,
        "searching off-screen match 0 must scroll viewport into scrollback"
    );
    assert_eq!(search0.target_scroll_offset, Some(s0.viewport_offset));

    // Row containing "row-01 ERROR first and error second" must be visible with 1 active + 1 inactive span.
    let vrow_idx = s0
        .grid
        .rows
        .iter()
        .position(|r| r.plain_text().contains("row-01 ERROR"))
        .expect("row-01 should be visible after auto-scroll");
    assert_eq!(
        search0.visible_row_matches[vrow_idx],
        vec![
            SearchMatchSpan {
                start_col: 7,
                end_col: 12,
                is_active: true,
            },
            SearchMatchSpan {
                start_col: 23,
                end_col: 28,
                is_active: false,
            },
        ]
    );

    // Step next (+1) -> match 1 (same row, second span becomes active).
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchStep { delta: 1 })
        .expect("step to match 1");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let s1 = worker.bridge.snapshot.lock().clone();
    let search1 = s1.search.as_ref().expect("search snapshot 1");
    assert_eq!(search1.active_index, Some(1));
    let vrow_idx1 = s1
        .grid
        .rows
        .iter()
        .position(|r| r.plain_text().contains("row-01 ERROR"))
        .expect("row-01 still visible");
    assert_eq!(
        search1.visible_row_matches[vrow_idx1],
        vec![
            SearchMatchSpan {
                start_col: 7,
                end_col: 12,
                is_active: false,
            },
            SearchMatchSpan {
                start_col: 23,
                end_col: 28,
                is_active: true,
            },
        ]
    );

    // Step next twice -> match 3 ("row-10 ERROR bottom"), viewport scrolls down to bring it in view.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchStep { delta: 1 })
        .expect("step to match 2");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchStep { delta: 1 })
        .expect("step to match 3");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let s3 = worker.bridge.snapshot.lock().clone();
    let search3 = s3.search.as_ref().expect("search snapshot 3");
    assert_eq!(search3.active_index, Some(3));
    assert!(
        s3.grid
            .rows
            .iter()
            .any(|r| r.plain_text().contains("row-10 ERROR bottom")),
        "stepping to match 3 must bring row-10 into viewport, got:\n{}",
        s3.grid.plain_text()
    );

    // Step next (+1) wraps from match 3 -> match 0; step prev (-1) wraps from 0 -> 3.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchStep { delta: 1 })
        .expect("wrap forward to 0");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert_eq!(
        worker
            .bridge
            .snapshot
            .lock()
            .search
            .as_ref()
            .and_then(|s| s.active_index),
        Some(0)
    );

    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchStep { delta: -1 })
        .expect("wrap backward to 3");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert_eq!(
        worker
            .bridge
            .snapshot
            .lock()
            .search
            .as_ref()
            .and_then(|s| s.active_index),
        Some(3)
    );

    // ClearSearch removes search state and highlights cleanly.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::ClearSearch)
        .expect("clear search");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert!(worker.bridge.snapshot.lock().search.is_none());

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_scrollback_search_supports_case_sensitive_regex_cjk_columns_and_invalid_regex_error() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 40,
            rows: 6,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    // Include leading blank rows + CJK wide chars before ASCII match to verify screen row & column alignment.
    tx_pty_out
        .try_send(Bytes::from_static(
            "\r\n\r\n中文WARN提示\r\nwarn lower\r\nERR-404\r\nERR-500".as_bytes(),
        ))
        .expect("send mixed lines");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));

    // 1. Case-sensitive literal match "WARN" matches only row 2 ("中文WARN提示") at cols 4..8.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchScrollback {
            query: "WARN".to_owned(),
            case_sensitive: true,
            regex: false,
        })
        .expect("send case-sensitive search");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let snap = worker.bridge.snapshot.lock().clone();
    let search = snap.search.as_ref().expect("case-sensitive search result");
    assert_eq!(search.total_matches, 1);
    assert_eq!(search.active_index, Some(0));
    assert_eq!(search.error, None);
    let cjk_row_idx = snap
        .grid
        .rows
        .iter()
        .position(|r| r.plain_text().contains("中文WARN提示"))
        .expect("cjk row visible");
    assert_eq!(
        search.visible_row_matches[cjk_row_idx],
        vec![SearchMatchSpan {
            start_col: 4,
            end_col: 8,
            is_active: true,
        }],
        "CJK wide prefix must map WARN to display columns 4..8"
    );

    // 2. Regex mode matches `ERR-\d{3}` across two rows.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchScrollback {
            query: r"ERR-\d{3}".to_owned(),
            case_sensitive: true,
            regex: true,
        })
        .expect("send regex search");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let reg_snap = worker.bridge.snapshot.lock().clone();
    let reg_search = reg_snap.search.as_ref().expect("regex search result");
    assert_eq!(reg_search.total_matches, 2);
    assert_eq!(reg_search.active_index, Some(0));
    assert_eq!(reg_search.error, None);

    // 3. New PTY output while regex search is active updates match count automatically.
    tx_pty_out
        .try_send(Bytes::from_static(b"\r\nERR-503"))
        .expect("append ERR-503");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let live_snap = worker.bridge.snapshot.lock().clone();
    assert_eq!(
        live_snap.search.as_ref().map(|s| s.total_matches),
        Some(3),
        "live PTY output must refresh active search matches"
    );

    // 4. Invalid regex syntax returns a concise Chinese error without panicking or stalling.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchScrollback {
            query: "[unclosed".to_owned(),
            case_sensitive: false,
            regex: true,
        })
        .expect("send invalid regex");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let err_snap = worker.bridge.snapshot.lock().clone();
    let err_search = err_snap.search.as_ref().expect("error search result");
    assert_eq!(err_search.total_matches, 0);
    assert_eq!(err_search.active_index, None);
    let err_msg = err_search.error.as_deref().expect("chinese regex error");
    assert!(
        err_msg.contains("正则"),
        "expected concise Simplified Chinese regex error, got {err_msg:?}"
    );

    // 5. Worker remains healthy and accepts subsequent valid searches.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SearchScrollback {
            query: "提示".to_owned(),
            case_sensitive: false,
            regex: false,
        })
        .expect("send CJK literal search");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let cjk_snap = worker.bridge.snapshot.lock().clone();
    let cjk_search = cjk_snap.search.as_ref().expect("cjk search result");
    assert_eq!(cjk_search.total_matches, 1);
    assert_eq!(cjk_search.error, None);
    let cjk_row_idx2 = cjk_snap
        .grid
        .rows
        .iter()
        .position(|r| r.plain_text().contains("中文WARN提示"))
        .expect("cjk row visible after recovery");
    assert_eq!(
        cjk_search.visible_row_matches[cjk_row_idx2],
        vec![SearchMatchSpan {
            start_col: 8,
            end_col: 12,
            is_active: true,
        }],
        "CJK target 提示 must map to display columns 8..12"
    );

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_applies_initial_and_live_appearance_colors_palette_and_cursor() {
    use vt_core::{CursorShape, VtAppearanceConfig};

    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);

    let mut nord_palette = [Rgb::new(0x10, 0x10, 0x10); 256];
    nord_palette[1] = Rgb::new(0xBF, 0x61, 0x6A); // Nord ANSI red

    let initial_fg = Rgb::new(0xD8, 0xDE, 0xE9);
    let initial_bg = Rgb::new(0x2E, 0x34, 0x40);
    let initial_cursor = Rgb::new(0x88, 0xC0, 0xD0);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 40,
            rows: 6,
            default_fg: initial_fg,
            default_bg: initial_bg,
            cursor_color: Some(initial_cursor),
            palette: Some(nord_palette),
            cursor_style: CursorShape::Bar,
            cursor_blink: true,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_clone.fetch_add(1, Ordering::Relaxed);
        },
    );

    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[31mR\x1b[0m"))
        .expect("send ANSI red char");
    assert!(
        wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)),
        "expected initial snapshot"
    );

    let snap = worker.bridge.snapshot.lock().clone();
    assert_eq!(snap.grid.default_fg, initial_fg);
    assert_eq!(snap.grid.default_bg, initial_bg);
    assert_eq!(snap.grid.cursor_color, Some(initial_cursor));
    assert_eq!(snap.grid.cursor.shape, CursorShape::Bar);
    assert!(snap.grid.cursor.blinking);
    assert_eq!(snap.grid.rows[0].cells[0].text, "R");
    assert_eq!(
        snap.grid.rows[0].cells[0].style.fg,
        Rgb::new(0xBF, 0x61, 0x6A)
    );

    // Apply live appearance switch (Tokyo Night + Underline + no blink) without any PTY bytes.
    let mut tokyo_palette = [Rgb::new(0x20, 0x20, 0x20); 256];
    tokyo_palette[1] = Rgb::new(0xF7, 0x76, 0x8E); // Tokyo Night ANSI red
    let next_fg = Rgb::new(0xC0, 0xCA, 0xF5);
    let next_bg = Rgb::new(0x1A, 0x1B, 0x26);
    let next_cursor = Rgb::new(0x7A, 0xA2, 0xF7);

    let wakes_before = wakes.load(Ordering::Relaxed);
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::ApplyAppearance(Box::new(VtAppearanceConfig {
            default_fg: next_fg,
            default_bg: next_bg,
            cursor_color: Some(next_cursor),
            palette: Some(tokyo_palette),
            cursor_style: CursorShape::Underline,
            cursor_blink: false,
        })))
        .expect("send ApplyAppearance");

    assert!(
        wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)),
        "ApplyAppearance must publish a refreshed snapshot even without new PTY bytes"
    );
    assert!(wakes.load(Ordering::Relaxed) > wakes_before);

    let updated = worker.bridge.snapshot.lock().clone();
    assert_eq!(updated.grid.default_fg, next_fg);
    assert_eq!(updated.grid.default_bg, next_bg);
    assert_eq!(updated.grid.cursor_color, Some(next_cursor));
    assert_eq!(updated.grid.cursor.shape, CursorShape::Underline);
    assert!(!updated.grid.cursor.blinking);
    assert_eq!(
        updated.grid.rows[0].cells[0].style.fg,
        Rgb::new(0xF7, 0x76, 0x8E),
        "existing ANSI red cell must resolve against the newly applied palette"
    );

    // A remote TUI temporarily setting steady block (`CSI 2 q`) and then resetting (`CSI 0 q`)
    // must restore our configured default cursor style (`Underline`, `blinking = false`).
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[2 q"))
        .expect("send DECSCUSR steady block");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let overridden = worker.bridge.snapshot.lock().clone();
    assert_eq!(overridden.grid.cursor.shape, CursorShape::Block);

    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[0 q"))
        .expect("send DECSCUSR reset to default");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let restored = worker.bridge.snapshot.lock().clone();
    assert_eq!(restored.grid.cursor.shape, CursorShape::Underline);
    assert!(!restored.grid.cursor.blinking);

    drop(tx_pty_out);
    worker.join();
}

fn recv_command_finished(
    rx: &crossbeam_channel::Receiver<VtEffectEvent>,
    timeout: Duration,
) -> Option<(Option<i32>, u64, Option<String>)> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match rx.try_recv() {
            Ok(VtEffectEvent::CommandFinished {
                exit_code,
                duration_ms,
                command_line,
            }) => return Some((exit_code, duration_ms, command_line)),
            Ok(_) => {}
            Err(_) => std::thread::sleep(Duration::from_millis(2)),
        }
    }
    None
}

#[test]
fn vt_worker_emits_osc133_command_finished_with_duration_exit_code_and_reset_clearing() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 80,
            rows: 10,
            visible: true,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_clone.fetch_add(1, Ordering::Relaxed);
        },
    );

    // 1. Prompt + input zone (no `cmdline` param on 133;C -> falls back to captured command line).
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b]133;A\x07$ \x1b]133;B\x07cargo test --workspace",
        ))
        .expect("send prompt and input");
    assert!(
        wait_until_dirty(&worker.bridge.dirty, Duration::from_secs(2)),
        "expected snapshot capturing current_command_line"
    );
    assert_eq!(
        worker
            .bridge
            .snapshot
            .lock()
            .current_command_line
            .as_deref(),
        Some("cargo test --workspace")
    );

    // Command starts (133;C), runs briefly, then completes with exit code 0 (133;D;0).
    tx_pty_out
        .try_send(Bytes::from_static(b"\r\n\x1b]133;C\x07running...\r\n"))
        .expect("send 133;C");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    std::thread::sleep(Duration::from_millis(35));
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b]133;D;0\x07"))
        .expect("send 133;D;0");

    let (exit_code, duration_ms, cmd_line) =
        recv_command_finished(&worker.bridge.rx_vt_events, Duration::from_secs(2))
            .expect("expected VtEffectEvent::CommandFinished for 133;D;0");
    assert_eq!(exit_code, Some(0));
    assert!(
        duration_ms >= 20,
        "expected measured duration >= 20ms, got {duration_ms}ms"
    );
    assert_eq!(cmd_line.as_deref(), Some("cargo test --workspace"));

    // 2. Non-zero exit code without preceding prompt text (133;C -> 133;D;127).
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b]133;C\x07command not found\r\n"))
        .expect("send second 133;C");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    std::thread::sleep(Duration::from_millis(25));
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b]133;D;127\x07"))
        .expect("send 133;D;127");

    let (exit_code2, duration_ms2, _cmd2) =
        recv_command_finished(&worker.bridge.rx_vt_events, Duration::from_secs(2))
            .expect("expected VtEffectEvent::CommandFinished for 133;D;127");
    assert_eq!(exit_code2, Some(127));
    assert!(duration_ms2 >= 15);

    // 3. Full reset (RIS: ESC c) clears in-flight command start & line.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b]133;A\x07$ \x1b]133;B\x07long-job\r\n\x1b]133;C\x07",
        ))
        .expect("start third command");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    std::thread::sleep(Duration::from_millis(40));
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1bc\x1b]133;D;2\x07"))
        .expect("send RIS reset then stray 133;D;2");

    let (exit_code3, duration_ms3, cmd3) =
        recv_command_finished(&worker.bridge.rx_vt_events, Duration::from_secs(2))
            .expect("expected CommandFinished after RIS");
    assert_eq!(exit_code3, Some(2));
    assert_eq!(
        duration_ms3, 0,
        "RIS reset must clear in-flight start Instant so stray 133;D reports 0ms"
    );
    assert_eq!(cmd3, None, "RIS reset must clear in-flight command_line");

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_hidden_background_tab_emits_osc133_command_finished_and_wakes_ui() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 80,
            rows: 10,
            visible: false,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_clone.fetch_add(1, Ordering::Relaxed);
        },
    );

    let wakes_before = wakes.load(Ordering::Relaxed);
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b]133;C\x07building...\r\n"))
        .expect("send 133;C to hidden worker");
    std::thread::sleep(Duration::from_millis(35));
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b]133;D;1\x07"))
        .expect("send 133;D;1 to hidden worker");

    let (exit_code, duration_ms, _) =
        recv_command_finished(&worker.bridge.rx_vt_events, Duration::from_secs(2))
            .expect("hidden background tab must still emit VtEffectEvent::CommandFinished");
    assert_eq!(exit_code, Some(1));
    assert!(duration_ms >= 20);

    // Hidden tab MUST call wake() on CommandFinished without dirtying the hidden snapshot.
    let deadline = Instant::now() + Duration::from_secs(1);
    while wakes.load(Ordering::Relaxed) == wakes_before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        wakes.load(Ordering::Relaxed) > wakes_before,
        "hidden background tab MUST wake the UI when CommandFinished arrives"
    );
    assert!(
        !worker.bridge.dirty.load(Ordering::Acquire),
        "hidden tab must not publish RenderSnapshot when waking for CommandFinished"
    );

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_clear_buffer_clears_scrollback_and_preserves_active_prompt_line() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 40,
            rows: 5,
            visible: true,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_clone.fetch_add(1, Ordering::Relaxed);
        },
    );

    // 1. Primary screen with scrollback + active shell prompt (`root@xiaojun:~# `).
    let mut lines = (0..18)
        .map(|i| format!("line-{i:02}"))
        .collect::<Vec<_>>()
        .join("\r\n");
    lines.push_str("\r\nroot@xiaojun:~# ");
    tx_pty_out
        .try_send(Bytes::from(lines))
        .expect("send scrollback lines and prompt");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let before = worker.bridge.snapshot.lock().clone();
    assert!(before.scrollback_len >= 10);
    assert!(before.grid.plain_text().contains("line-17"));
    assert!(before.grid.plain_text().contains("root@xiaojun:~#"));

    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::ClearBuffer)
        .expect("send ClearBuffer");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let after = worker.bridge.snapshot.lock().clone();
    assert_eq!(after.scrollback_len, 0, "ClearBuffer must clear scrollback");
    assert_eq!(
        after.grid.row_text(0).as_deref(),
        Some("root@xiaojun:~#"),
        "ClearBuffer must preserve active prompt at row 0, got: {:?}",
        after.grid.plain_text()
    );
    assert!(
        !after.grid.plain_text().contains("line-17"),
        "ClearBuffer must clear prior viewport lines, got: {:?}",
        after.grid.plain_text()
    );
    assert_eq!(after.grid.cursor.row, 0, "cursor must move to row 0");
    assert_eq!(
        after.grid.cursor.col, 16,
        "cursor column must remain right after `root@xiaojun:~# `"
    );

    // 2. Soft-wrapped active prompt + command line must preserve all wrapped rows intact.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\r\nold-output\r\nroot@xiaojun:~# echo 0123456789abcdefghijklmnopqrstuvwxyz",
        ))
        .expect("send wrapped command");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::ClearBuffer)
        .expect("send ClearBuffer on wrapped line");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let wrapped_after = worker.bridge.snapshot.lock().clone();
    assert_eq!(wrapped_after.scrollback_len, 0);
    assert!(
        !wrapped_after.grid.plain_text().contains("old-output"),
        "prior output above wrapped command must be cleared"
    );
    assert_eq!(
        wrapped_after.grid.row_text(0).as_deref(),
        Some("root@xiaojun:~# echo 0123456789abcdefghi"),
        "first row of soft-wrapped prompt/command must stay at row 0"
    );
    assert_eq!(
        wrapped_after.grid.row_text(1).as_deref(),
        Some("jklmnopqrstuvwxyz"),
        "continuation row of soft-wrapped prompt/command must stay at row 1"
    );
    assert_eq!(wrapped_after.grid.cursor.row, 1);
    assert_eq!(wrapped_after.grid.cursor.col, 17);

    // 3. When cursor is on an empty line (after `\r\n` with no prompt), viewport becomes blank.
    tx_pty_out
        .try_send(Bytes::from_static(b"\r\n"))
        .expect("advance to blank line");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::ClearBuffer)
        .expect("send ClearBuffer on empty cursor line");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let empty_after = worker.bridge.snapshot.lock().clone();
    assert_eq!(empty_after.scrollback_len, 0);
    assert!(
        empty_after.grid.plain_text().trim().is_empty(),
        "empty cursor line should yield a blank viewport, got: {:?}",
        empty_after.grid.plain_text()
    );
    assert_eq!(
        (empty_after.grid.cursor.row, empty_after.grid.cursor.col),
        (0, 0)
    );

    drop(tx_pty_out);
    worker.join();
}

fn encode_base64_for_test(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[test]
fn vt_worker_osc52_clipboard_write_decodes_utf8_and_caps_oversized_payload() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(VtWorkerConfig::default(), rx_pty_out, tx_pty_in, || {});

    // 1. Valid UTF-8 + CJK OSC 52 write (BEL terminator).
    let expected_utf8 = "hello tmux 世界 🚀";
    let seq = format!(
        "\x1b]52;c;{}\x07",
        encode_base64_for_test(expected_utf8.as_bytes())
    );
    tx_pty_out
        .try_send(Bytes::from(seq))
        .expect("send valid osc 52 write");

    let mut received = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(VtEffectEvent::ClipboardWriteRequested { text, truncated }) = worker
            .bridge
            .rx_vt_events
            .recv_timeout(Duration::from_millis(50))
        {
            received = Some((text, truncated));
            break;
        }
    }
    assert_eq!(
        received,
        Some((expected_utf8.to_owned(), false)),
        "OSC 52 write must decode UTF-8 payload cleanly without truncation"
    );

    // 2. Oversized OSC 52 write (> MAX_OSC52_CLIPBOARD_BYTES) must be capped cleanly.
    let huge = "A".repeat(vt_core::MAX_OSC52_CLIPBOARD_BYTES + 4096);
    let huge_seq = format!(
        "\x1b]52;c;{}\x1b\\",
        encode_base64_for_test(huge.as_bytes())
    );
    for chunk in huge_seq
        .as_bytes()
        .chunks(vt_core::PTY_OUTPUT_CHUNK_MAX_BYTES)
    {
        tx_pty_out
            .blocking_send(Bytes::copy_from_slice(chunk))
            .expect("send huge osc 52 chunk");
    }

    let mut huge_received = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(VtEffectEvent::ClipboardWriteRequested { text, truncated }) = worker
            .bridge
            .rx_vt_events
            .recv_timeout(Duration::from_millis(50))
        {
            huge_received = Some((text, truncated));
            break;
        }
    }
    let (capped_text, was_truncated) =
        huge_received.expect("expected oversized OSC 52 write to be capped and emitted");
    assert!(
        was_truncated,
        "oversized OSC 52 write must set truncated = true"
    );
    assert!(
        capped_text.len() <= vt_core::MAX_OSC52_CLIPBOARD_BYTES,
        "capped OSC 52 payload must not exceed MAX_OSC52_CLIPBOARD_BYTES, got {}",
        capped_text.len()
    );
    assert!(
        !capped_text.is_empty(),
        "capped OSC 52 payload should retain prefix up to limit"
    );

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_osc52_clipboard_read_query_is_denied_by_default_and_respects_gate() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, mut rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(VtWorkerConfig::default(), rx_pty_out, tx_pty_in, || {});

    // 1. Default policy is fail-closed: OSC 52 `?` emits ClipboardReadBlocked and never leaks data.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b]52;c;?\x07"))
        .expect("send osc 52 read query");

    let mut got_blocked = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(ev) = worker
            .bridge
            .rx_vt_events
            .recv_timeout(Duration::from_millis(50))
            && ev == VtEffectEvent::ClipboardReadBlocked
        {
            got_blocked = true;
            break;
        }
    }
    assert!(
        got_blocked,
        "default VT worker must emit ClipboardReadBlocked on OSC 52 `?` query"
    );
    // Any PTY reply produced by libghostty-vt on DENIED must NOT contain leaked clipboard data.
    std::thread::sleep(Duration::from_millis(30));
    while let Ok(PtyOutbound::Bytes(reply)) = rx_pty_in.try_recv() {
        let s = String::from_utf8_lossy(&reply);
        assert!(
            s == "\x1b]52;c;\x07" || s == "\x1b]52;c;\x1b\\",
            "denied OSC 52 read must only send empty clipboard reply if any, got {s:?}"
        );
    }

    // 2. Enabling VT-level read gate switches event to ClipboardReadRequested.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::SetOsc52ReadAllowed(true))
        .expect("enable osc 52 read gate");
    // Fence the control queue before sending output on the independent PTY channel.
    let (tx, rx) = crossbeam_channel::bounded(1);
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::CopyLastCommandOutput { reply: tx })
        .unwrap();
    rx.recv_timeout(Duration::from_secs(2)).unwrap();
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b]52;c;?\x07"))
        .expect("send second osc 52 read query");

    let VtEffectEvent::ClipboardReadRequested { request_id } = worker
        .bridge
        .rx_vt_events
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
    else {
        panic!("missing query")
    };
    for id in [request_id + 1, request_id, request_id] {
        worker
            .bridge
            .tx_vt_ctrl
            .send(VtControl::ReplyOsc52(vt_core::Osc52Response {
                request_id: id,
                base64: "aGVsbG8=".into(),
            }))
            .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut replies = vec![];
    while Instant::now() < deadline && replies.is_empty() {
        if let Ok(PtyOutbound::Bytes(bytes)) = rx_pty_in.try_recv() {
            replies.push(bytes);
        }
        std::thread::yield_now();
    }
    assert_eq!(replies, [Bytes::from_static(b"\x1b]52;c;aGVsbG8=\x07")]);
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b]52;c;?\x07"))
        .unwrap();
    let VtEffectEvent::ClipboardReadRequested { request_id } = worker
        .bridge
        .rx_vt_events
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
    else {
        panic!("expected a fresh clipboard query")
    };
    for control in [
        VtControl::SetOsc52ReadAllowed(false),
        VtControl::SetOsc52ReadAllowed(true),
        VtControl::ReplyOsc52(vt_core::Osc52Response {
            request_id,
            base64: "aGVsbG8=".into(),
        }),
    ] {
        worker.bridge.tx_vt_ctrl.send(control).unwrap();
    }
    let (tx, rx) = crossbeam_channel::bounded(1);
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::CopyLastCommandOutput { reply: tx })
        .unwrap();
    rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        rx_pty_in.try_recv().is_err(),
        "revoking the gate must discard an outstanding query"
    );
    drop(tx_pty_out);
    worker.join();
    assert!(rx_pty_in.try_recv().is_err());
}

#[test]
fn vt_worker_osc133_captures_last_command_output_supports_copy_fold_and_prompt_jump() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 50,
            rows: 5,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        move || {
            wakes_clone.fetch_add(1, Ordering::Relaxed);
        },
    );

    // Emit two OSC 133 commands so prompt 1 scrolls into scrollback and prompt 2 is current.
    let mut stream = String::new();
    stream.push_str("\x1b]133;A\x07$ \x1b]133;B\x07cmd-one\r\n\x1b]133;C\x07");
    for i in 0..8 {
        stream.push_str(&format!("first-out-{i:02}\r\n"));
    }
    stream.push_str("\x1b]133;D;0\x07");
    stream.push_str("\x1b]133;A\x07$ \x1b]133;B\x07cmd-two\r\n\x1b]133;C\x07");
    stream.push_str("alpha line\r\n中文输出\r\nomega line\r\n");
    stream.push_str("\x1b]133;D;0\x07");
    stream.push_str("\x1b]133;A\x07$ \x1b]133;B\x07");

    tx_pty_out
        .try_send(Bytes::from(stream))
        .expect("send osc 133 multi-command stream");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));

    // Verify RenderSnapshot exposes last_command_block summary.
    let snap = worker.bridge.snapshot.lock().clone();
    let block = snap
        .last_command_block
        .as_ref()
        .expect("expected last_command_block summary on RenderSnapshot");
    assert_eq!(block.exit_code, Some(0));
    assert_eq!(block.output_lines, 3);
    assert!(!block.folded);
    assert_eq!(block.preview_line.as_deref(), Some("alpha line"));

    // Clear dirty flag and verify CopyLastCommandOutput returns exact text and invokes wake()
    // even when visual_change == false (CODING_STANDARDS.md §2).
    worker.bridge.dirty.store(false, Ordering::Release);
    let wakes_before = wakes.load(Ordering::Relaxed);
    let (tx_reply, rx_reply) = crossbeam_channel::bounded(1);
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::CopyLastCommandOutput { reply: tx_reply })
        .expect("send CopyLastCommandOutput");
    let copied = rx_reply
        .recv_timeout(Duration::from_secs(2))
        .expect("receive CopyLastCommandOutput reply")
        .expect("expected non-empty last command output");
    assert_eq!(copied, "alpha line\n中文输出\nomega line");

    let deadline = Instant::now() + Duration::from_secs(1);
    while wakes.load(Ordering::Relaxed) == wakes_before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        wakes.load(Ordering::Relaxed) > wakes_before,
        "CopyLastCommandOutput must invoke wake() even when visual_change == false"
    );
    assert!(
        !worker.bridge.dirty.load(Ordering::Acquire),
        "CopyLastCommandOutput must not disturb render dirty flag"
    );

    // ToggleLastCommandFold flips folded state on RenderSnapshot.
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::ToggleLastCommandFold)
        .expect("send ToggleLastCommandFold");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert!(
        worker
            .bridge
            .snapshot
            .lock()
            .last_command_block
            .as_ref()
            .is_some_and(|b| b.folded),
        "ToggleLastCommandFold must set folded = true on RenderSnapshot"
    );

    let folded = worker.bridge.snapshot.lock().clone();
    let lines: Vec<_> = folded
        .grid
        .rows
        .iter()
        .map(|row| row.plain_text())
        .collect();
    assert!(
        !lines.iter().any(|line| line.contains("omega line")),
        "folding must hide output rows"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("$ ") || line.ends_with('$')),
        "live prompt must remain visible"
    );
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::ToggleLastCommandFold)
        .unwrap();
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    assert_eq!(
        worker.bridge.snapshot.lock().grid,
        snap.grid,
        "expanding restores the native grid"
    );

    // ScrollByPrompt navigates up to previous OSC 133 prompt in scrollback and back down.
    let offset_bottom = worker.bridge.snapshot.lock().viewport_offset;
    assert_eq!(offset_bottom, 0);
    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::ScrollByPrompt { delta: -1 })
        .expect("scroll to previous prompt");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let offset_prev = worker.bridge.snapshot.lock().viewport_offset;
    assert!(
        offset_prev > 0,
        "ScrollByPrompt(-1) must scroll up into scrollback toward previous prompt, got offset {offset_prev}"
    );

    worker
        .bridge
        .tx_vt_ctrl
        .send(VtControl::ScrollByPrompt { delta: 2 })
        .expect("scroll forward to live prompt");
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let offset_back = worker.bridge.snapshot.lock().viewport_offset;
    assert!(
        offset_back < offset_prev,
        "ScrollByPrompt(+2) must move forward toward newer prompt (prev={offset_prev}, back={offset_back})"
    );

    drop(tx_pty_out);
    worker.join();
}

#[test]
fn vt_worker_rapid_publish_and_take_never_returns_empty_default_snapshot() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 120,
            rows: 40,
            visible: true,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    let producer = std::thread::spawn(move || {
        for i in 0..400u32 {
            let chunk = format!(
                "root@xiaojun:~# step-{i:04} 0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n"
            );
            while tx_pty_out.try_send(Bytes::from(chunk.clone())).is_err() {
                std::thread::yield_now();
            }
            // Pace slightly so worker publishes one snapshot per chunk instead of batching all 32.
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_micros(250) {
                std::hint::spin_loop();
            }
        }
    });

    let mut taken = 0usize;
    let mut empty_count = 0usize;
    let mut saw_final = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !producer.is_finished() || worker.bridge.dirty.load(Ordering::Acquire) || !saw_final {
        if Instant::now() >= deadline {
            break;
        }
        if let Some(snap) = worker.bridge.take_dirty_snapshot() {
            taken += 1;
            if snap.cols == 0 || snap.rows == 0 || snap.grid.rows.is_empty() {
                empty_count += 1;
            }
            if snap.grid.plain_text().contains("step-0399") {
                saw_final = true;
            }
        } else {
            std::hint::spin_loop();
        }
    }
    producer.join().expect("producer join");
    worker.join();

    assert!(taken > 0, "expected at least one snapshot consumed");
    assert_eq!(
        empty_count, 0,
        "take_dirty_snapshot must never return an empty RenderSnapshot::default() (got {empty_count} / {taken})"
    );
    assert!(
        saw_final,
        "take_dirty_snapshot must not lose the final snapshot wakeup"
    );
}

#[test]
fn vt_worker_preserves_colors_across_inverse_ris_and_sync_output() {
    let (tx_pty_out, rx_pty_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_in, _rx_pty_in) = mpsc::channel(32);
    let default_fg = Rgb::new(0xED, 0xED, 0xEF);
    let default_bg = Rgb::new(0x09, 0x09, 0x0B);

    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 40,
            rows: 6,
            visible: true,
            default_fg,
            default_bg,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    // 1. SGR 7 inverse cell swaps fg/bg once (not double-swapped).
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1b[7mINV\x1b[0mNORM"))
        .unwrap();
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let s1 = worker.bridge.snapshot.lock().clone();
    assert_eq!(s1.grid.default_bg, default_bg);
    assert_eq!(s1.grid.default_fg, default_fg);
    assert_eq!(
        (
            s1.grid.rows[0].cells[0].style.fg,
            s1.grid.rows[0].cells[0].style.bg
        ),
        (default_bg, default_fg),
        "SGR 7 inverse cell must swap fg/bg once"
    );
    assert_eq!(
        (
            s1.grid.rows[0].cells[3].style.fg,
            s1.grid.rows[0].cells[3].style.bg
        ),
        (default_fg, default_bg),
        "Normal cell after SGR 0 must keep default fg/bg"
    );

    // 2. RIS (`ESC c`) full reset must keep configured default_bg/default_fg.
    tx_pty_out
        .try_send(Bytes::from_static(b"\x1bcAFTER_RIS"))
        .unwrap();
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let s2 = worker.bridge.snapshot.lock().clone();
    assert_eq!(
        s2.grid.default_bg, default_bg,
        "RIS must preserve configured default_bg"
    );
    assert_eq!(
        s2.grid.default_fg, default_fg,
        "RIS must preserve configured default_fg"
    );

    // 3. Synchronized output (`CSI ? 2026 h`) mid-frame must not corrupt colors/grid.
    tx_pty_out
        .try_send(Bytes::from_static(
            b"\x1b[?2026h\x1b[2J\x1b[HSYNCING\x1b[?2026l",
        ))
        .unwrap();
    assert!(wait_until_dirty(
        &worker.bridge.dirty,
        Duration::from_secs(2)
    ));
    let s3 = worker.bridge.snapshot.lock().clone();
    assert_eq!(s3.grid.default_bg, default_bg, "sync output default_bg");
    assert!(!s3.grid.rows.is_empty(), "sync output rows non-empty");

    drop(tx_pty_out);
    worker.join();
}
