use std::time::{Duration, Instant};

use app_kernel::HostId;
use bytes::Bytes;
use ssh_core::{LocalLoopbackPty, TransportKey};
use vt_core::{PtyOutbound, VtWorkerConfig, spawn_vt_worker};

#[test]
fn loopback_pty_echoes_outbound_bytes_over_bounded_channel_into_vt_worker() {
    let key = TransportKey {
        host_id: HostId(1),
        user: "demo".to_owned(),
        host: "localhost".to_owned(),
        port: 22,
        jump_chain: Vec::new(),
    };
    assert_eq!(key.port, 22);

    let (loopback, rx_pty_out, tx_pty_in) = LocalLoopbackPty::spawn("local-demo");
    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 60,
            rows: 10,
            ..VtWorkerConfig::default()
        },
        rx_pty_out,
        tx_pty_in,
        || {},
    );

    // Send user input non-blockingly and confirm it renders back into the VT snapshot.
    worker
        .bridge
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"echo ok\r")))
        .expect("non-blocking try_send");

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_echo = false;
    while Instant::now() < deadline {
        let snap = worker.bridge.snapshot.lock().clone();
        if snap.grid.plain_text().contains("echo ok") {
            saw_echo = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_echo,
        "expected loopback PTY to echo typed input into VT snapshot"
    );

    worker.join();
    loopback.join();
}
