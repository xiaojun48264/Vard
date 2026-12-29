use std::time::{Duration, Instant};

use bytes::Bytes;
use ssh_core::{
    ContainerExecConfig, ContainerExecKind, ContainerExecPty, SerialConsole,
    build_container_command,
};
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

#[test]
fn container_command_builder_preserves_interactive_args_and_selection_metadata() {
    let mut config = ContainerExecConfig::kubernetes("api-0", vec!["/bin/sh".to_owned()]);
    config.namespace = Some("prod".to_owned());
    config.container = Some("web".to_owned());
    let (program, args) = build_container_command(&config).expect("valid kubectl config");
    assert_eq!(program, "kubectl");
    assert_eq!(
        args,
        [
            "exec",
            "-it",
            "--namespace",
            "prod",
            "api-0",
            "--container",
            "web",
            "--",
            "/bin/sh"
        ]
    );
    assert_eq!(config.kind, ContainerExecKind::Kubernetes);
}

#[test]
fn serial_stream_seam_keeps_bounded_output_and_uses_background_writer() {
    use std::io::Cursor;
    use std::time::Duration;
    use vt_core::PTY_OUTPUT_CHANNEL_CAPACITY;

    let mut input_bytes = Vec::new();
    for _ in 0..(PTY_OUTPUT_CHANNEL_CAPACITY + 1) {
        input_bytes.extend_from_slice(&vec![b's'; 16 * 1024]);
    }
    let input = Cursor::new(input_bytes);
    let output = Cursor::new(Vec::<u8>::new());
    let (console, mut rx, tx) =
        SerialConsole::spawn_io(input, output, "测试串口".to_owned()).expect("spawn serial seam");
    assert_eq!(console.label(), "测试串口");
    let bytes = rx.blocking_recv().expect("serial output");
    assert_eq!(bytes.len(), 16 * 1024);
    for _ in 0..(PTY_OUTPUT_CHANNEL_CAPACITY - 1) {
        rx.blocking_recv().expect("bounded serial output");
    }
    assert!(rx.capacity() <= PTY_OUTPUT_CHANNEL_CAPACITY);
    drop(tx);
    drop(rx);
    console.join();
    std::thread::sleep(Duration::from_millis(1));
}

#[test]
fn serial_reader_applies_bounded_backpressure_without_blocking_or_dropping() {
    use std::io::Cursor;
    use vt_core::PTY_OUTPUT_CHANNEL_CAPACITY;

    let chunk_bytes = 16 * 1024;
    let total_chunks = PTY_OUTPUT_CHANNEL_CAPACITY * 2;
    let input_bytes = vec![b'z'; chunk_bytes * total_chunks];
    let output = Cursor::new(Vec::<u8>::new());
    let (console, mut rx, tx) = SerialConsole::spawn_io(
        Cursor::new(input_bytes.clone()),
        output,
        "背压串口".to_owned(),
    )
    .expect("spawn serial seam");
    // Let the OS reader thread fill the bounded 64 x 16 KiB queue and hit backpressure.
    let deadline = Instant::now() + Duration::from_secs(2);
    while rx.capacity() != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(rx.capacity(), 0, "bounded output queue must fill");
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(
        rx.capacity(),
        0,
        "reader must pause at the bounded queue instead of growing unbounded"
    );

    // Drain every chunk; the paused reader resumes and delivers all bytes without loss.
    let mut chunks = 0usize;
    let mut total_bytes = 0usize;
    let drain_deadline = Instant::now() + Duration::from_secs(5);
    while chunks < total_chunks && Instant::now() < drain_deadline {
        match rx.try_recv() {
            Ok(chunk) => {
                assert!(chunk.len() <= chunk_bytes);
                total_bytes += chunk.len();
                chunks += 1;
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
        }
    }
    assert_eq!(chunks, total_chunks);
    assert_eq!(total_bytes, input_bytes.len());
    drop(tx);
    drop(rx);
    console.join();
}

#[test]
fn container_adapter_child_process_seam_reaches_vt_worker_and_tears_down() {
    #[cfg(windows)]
    let (program, args) = ("cmd.exe".to_owned(), vec!["/Q".to_owned()]);
    #[cfg(unix)]
    let (program, args) = ("/bin/sh".to_owned(), Vec::new());
    let (container, rx, tx) =
        ContainerExecPty::spawn_process(program, args, 80, 24).expect("spawn child seam");
    let worker = spawn_vt_worker(VtWorkerConfig::default(), rx, tx, || {});
    worker
        .bridge
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(
            #[cfg(windows)]
            b"echo VARD_CONTAINER_SEAM_OK\r\n",
            #[cfg(unix)]
            b"printf VARD_CONTAINER_SEAM_OK\n",
        )))
        .expect("send child command");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut found = false;
    while Instant::now() < deadline {
        if worker
            .bridge
            .dirty
            .swap(false, std::sync::atomic::Ordering::Acquire)
            && worker
                .bridge
                .snapshot
                .lock()
                .grid
                .plain_text()
                .contains("VARD_CONTAINER_SEAM_OK")
        {
            found = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(found, "container child output must reach the VT Worker");
    container.join();
    worker.join();
}

#[test]
fn container_command_builder_rejects_flag_injection_targets_and_params() {
    let bad_target = ContainerExecConfig::docker("--privileged", vec!["/bin/sh".to_owned()]);
    assert!(ssh_core::build_container_command(&bad_target).is_err());

    let mut bad_ns = ContainerExecConfig::kubernetes("api-0", vec!["/bin/sh".to_owned()]);
    bad_ns.namespace = Some("-A".to_owned());
    assert!(ssh_core::build_container_command(&bad_ns).is_err());

    let mut bad_container = ContainerExecConfig::kubernetes("api-0", vec!["/bin/sh".to_owned()]);
    bad_container.container = Some("--all-containers".to_owned());
    assert!(ssh_core::build_container_command(&bad_container).is_err());
}
