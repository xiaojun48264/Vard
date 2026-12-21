use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::HostId;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{
    SshAuthMethod, SshConnectConfig, SshEvent, TransportSessionState, spawn_ssh_session,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use vt_core::{
    PTY_OUTPUT_CHANNEL_CAPACITY, PTY_OUTPUT_CHUNK_MAX_BYTES, VtWorkerConfig, spawn_vt_worker,
};

static BP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = BP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-bp-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Clone)]
enum FloodPayload {
    RawChunks {
        chunk_size: usize,
        total_chunks: usize,
    },
    YesLines {
        line_count: usize,
        sentinel: &'static str,
    },
}

#[derive(Clone)]
struct FloodServer {
    payload: FloodPayload,
    bytes_written: Arc<AtomicUsize>,
    channel_slot: Arc<Mutex<Option<Channel<Msg>>>>,
}

impl russh::server::Server for FloodServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        Self {
            payload: self.payload.clone(),
            bytes_written: Arc::clone(&self.bytes_written),
            channel_slot: Arc::new(Mutex::new(None)),
        }
    }
}

impl russh::server::Handler for FloodServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        *self.channel_slot.lock().await = Some(channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel_id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel_id)?;
        let Some(channel) = self.channel_slot.lock().await.take() else {
            return Ok(());
        };
        let payload = self.payload.clone();
        let bytes_written = Arc::clone(&self.bytes_written);

        tokio::spawn(async move {
            let mut writer = channel.make_writer();
            match payload {
                FloodPayload::RawChunks {
                    chunk_size,
                    total_chunks,
                } => {
                    let chunk = vec![b'X'; chunk_size];
                    for _ in 0..total_chunks {
                        if writer.write_all(&chunk).await.is_err() {
                            return;
                        }
                        bytes_written.fetch_add(chunk.len(), Ordering::Relaxed);
                    }
                }
                FloodPayload::YesLines {
                    line_count,
                    sentinel,
                } => {
                    // Batch lines into 8 KiB frames for realistic `yes | head -n 500000` throughput.
                    let mut buf = Vec::with_capacity(8192);
                    for _ in 0..line_count {
                        buf.extend_from_slice(b"y\r\n");
                        if buf.len() >= 8192 {
                            if writer.write_all(&buf).await.is_err() {
                                return;
                            }
                            bytes_written.fetch_add(buf.len(), Ordering::Relaxed);
                            buf.clear();
                        }
                    }
                    buf.extend_from_slice(sentinel.as_bytes());
                    buf.extend_from_slice(b"\r\n");
                    if writer.write_all(&buf).await.is_ok() {
                        bytes_written.fetch_add(buf.len(), Ordering::Relaxed);
                    }
                }
            }
            let _ = writer.flush().await;
            let _ = writer.shutdown().await;
            let _ = channel.eof().await;
            let _ = channel.close().await;
        });

        Ok(())
    }
}

async fn start_flood_server(
    host_key: PrivateKey,
    payload: FloodPayload,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let bytes_written = Arc::new(AtomicUsize::new(0));
    let mut server = FloodServer {
        payload,
        bytes_written: Arc::clone(&bytes_written),
        channel_slot: Arc::new(Mutex::new(None)),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    (addr, bytes_written, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounded_channel_stalls_server_via_ssh2_window_adjust_and_drains_losslessly() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let total_chunks = 256; // 256 * 16 KiB = 4 MiB total flood
    let chunk_size = PTY_OUTPUT_CHUNK_MAX_BYTES;
    let total_expected_bytes = total_chunks * chunk_size;

    let (addr, server_written, server_task) = start_flood_server(
        host_key.clone(),
        FloodPayload::RawChunks {
            chunk_size,
            total_chunks,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("window-adjust-bp");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(31),
        addr.ip().to_string(),
        addr.port(),
        "bp",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    // Tight 128 KiB SSH2 window + 8-slot russh channel buffer so stall happens quickly and cleanly.
    cfg.window_size = 128 * 1024;
    cfg.channel_buffer_size = 8;

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});

    // Wait for Connected while NOT draining `rx_pty_output` yet!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut connected = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(SshEvent::StateChanged {
            state: TransportSessionState::Connected,
            ..
        })) = tokio::time::timeout(Duration::from_millis(200), session.rx_events.recv()).await
        {
            connected = true;
            break;
        }
    }
    assert!(connected, "expected Connected state");

    // Let the server burst until backpressure stalls its writes.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let written_at_t1 = server_written.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let written_at_t2 = server_written.load(Ordering::Relaxed);

    assert!(
        written_at_t1 > 0,
        "server should have written initial window/buffer data"
    );
    assert!(
        written_at_t2 < total_expected_bytes,
        "server MUST be stalled by SSH2 WINDOW_ADJUST backpressure before completing 4 MiB \
         (written_t1={written_at_t1}, written_t2={written_at_t2}, total={total_expected_bytes})"
    );
    assert_eq!(
        written_at_t1, written_at_t2,
        "once bounded 64x16KiB channel + SSH2 window fill, server must stay stalled while consumer is paused"
    );
    let max_expected_inflight =
        PTY_OUTPUT_CHANNEL_CAPACITY * PTY_OUTPUT_CHUNK_MAX_BYTES + 1024 * 1024;
    assert!(
        written_at_t2 <= max_expected_inflight,
        "in-flight bytes must stay strictly bounded (got {written_at_t2}, limit {max_expected_inflight})"
    );

    // Now resume consuming from `rx_pty_output`: every chunk must be <= 16 KiB and all 4 MiB must arrive.
    let mut total_received = 0usize;
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while total_received < total_expected_bytes && tokio::time::Instant::now() < drain_deadline {
        match tokio::time::timeout(Duration::from_secs(2), session.rx_pty_output.recv()).await {
            Ok(Some(chunk)) => {
                assert!(
                    chunk.len() <= PTY_OUTPUT_CHUNK_MAX_BYTES,
                    "chunk exceeded 16 KiB contract: {}",
                    chunk.len()
                );
                total_received += chunk.len();
            }
            Ok(None) => break,
            Err(_) => panic!(
                "timed out draining backpressured stream at {total_received}/{total_expected_bytes}"
            ),
        }
    }

    assert_eq!(
        total_received, total_expected_bytes,
        "resuming consumer must release WINDOW_ADJUST backpressure and deliver all 4 MiB losslessly"
    );

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn yes_500k_lines_burst_streams_end_to_end_into_vt_worker_without_deadlock() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, _server_written, server_task) = start_flood_server(
        host_key.clone(),
        FloodPayload::YesLines {
            line_count: 500_000,
            sentinel: "VARD_YES_500K_COMPLETE",
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("yes-500k");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(32),
        addr.ip().to_string(),
        addr.port(),
        "bp",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    let worker = spawn_vt_worker(
        VtWorkerConfig {
            cols: 80,
            rows: 24,
            ..VtWorkerConfig::default()
        },
        session.rx_pty_output,
        session.tx_pty_input,
        || {},
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_sentinel = false;
    while Instant::now() < deadline {
        if worker
            .bridge
            .snapshot
            .lock()
            .grid
            .plain_text()
            .contains("VARD_YES_500K_COMPLETE")
        {
            saw_sentinel = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
        saw_sentinel,
        "expected VT Worker to process full 500,000-line `yes` SSH burst and render final sentinel"
    );

    worker.join();
    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}
