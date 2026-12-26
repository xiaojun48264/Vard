use std::time::{Duration, Instant};

use bytes::Bytes;
use ssh_core::{LocalShellConfig, LocalShellPty};
use vt_core::{PtyOutbound, VtWorkerConfig, spawn_vt_worker};

#[test]
fn local_shell_pty_spawns_echoes_resizes_and_shuts_down_cleanly_over_bounded_vt_worker() {
    #[cfg(windows)]
    let cfg = LocalShellConfig {
        shell_program: Some("cmd.exe".to_owned()),
        args: vec!["/Q".to_owned()],
        cols: 80,
        rows: 24,
        cwd: None,
    };
    #[cfg(unix)]
    let cfg = LocalShellConfig {
        shell_program: Some("/bin/sh".to_owned()),
        args: Vec::new(),
        cols: 80,
        rows: 24,
        cwd: None,
    };

    let (pty, rx_out, tx_in) = LocalShellPty::spawn(cfg).expect("spawn local shell PTY");
    let worker = spawn_vt_worker(VtWorkerConfig::default(), rx_out, tx_in, || {});

    // Exercise Resize + command execution through the exact bounded 64 x 16 KiB channel.
    worker
        .bridge
        .tx_pty_input
        .try_send(PtyOutbound::Resize {
            cols: 100,
            rows: 30,
            pixel_w: 0,
            pixel_h: 0,
        })
        .expect("send resize");
    worker
        .bridge
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(
            b"echo VARD_LOCAL_PTY_OK\r\n",
        )))
        .expect("send echo command");

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut found = false;
    while Instant::now() < deadline {
        if worker
            .bridge
            .dirty
            .swap(false, std::sync::atomic::Ordering::Acquire)
        {
            let snap = worker.bridge.snapshot.lock().clone();
            let text = snap.grid.plain_text();
            if text.contains("VARD_LOCAL_PTY_OK") {
                found = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    assert!(
        found,
        "local shell PTY must stream echoed output through vt-core RenderSnapshot"
    );

    // Clean shutdown must terminate child and join threads promptly without deadlock.
    let stop_start = Instant::now();
    pty.join();
    worker.join();
    assert!(
        stop_start.elapsed() < Duration::from_secs(5),
        "local PTY shutdown must complete cleanly without hanging"
    );
}
