use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{Environment, HostId, PaneId, PtySendResult, TabId};
use bytes::Bytes;
use parking_lot::Mutex;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{AuthChallengeKind, AuthResponse, SshAuthMethod, SshConnectConfig};
use tokio::net::TcpListener;
use vard_desktop::SshLaunchConfig;
use vard_desktop::session_bridge::DesktopSessionBridge;
use vt_core::PtyOutbound;

#[derive(Default)]
struct DesktopPoolMetrics {
    new_client_count: AtomicUsize,
    auth_count: AtomicUsize,
    channel_open_count: AtomicUsize,
}

#[derive(Clone)]
struct DesktopPoolServer {
    allowed_user: String,
    allowed_password: String,
    metrics: Arc<DesktopPoolMetrics>,
    tags: Arc<tokio::sync::Mutex<HashMap<ChannelId, usize>>>,
}

impl russh::server::Server for DesktopPoolServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.metrics.new_client_count.fetch_add(1, Ordering::SeqCst);
        self.clone()
    }
}

impl russh::server::Handler for DesktopPoolServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.metrics.auth_count.fetch_add(1, Ordering::SeqCst);
        if user == self.allowed_user && password == self.allowed_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let tag = self
            .metrics
            .channel_open_count
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        self.tags.lock().await.insert(channel.id(), tag);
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
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let tag = self.tags.lock().await.get(&channel).copied().unwrap_or(0);
        session.data(channel, format!("DESKTOP-PANE-CH{tag}\r\n").into_bytes())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let tag = self.tags.lock().await.get(&channel).copied().unwrap_or(0);
        let mut resp = format!("ECHO{tag}:").into_bytes();
        resp.extend_from_slice(data);
        session.data(channel, resp)?;
        Ok(())
    }
}

#[test]
fn two_desktop_panes_for_same_host_share_one_pooled_transport_session_and_survive_sibling_close() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(DesktopPoolMetrics::default());

    let (addr, server_task) = server_rt.block_on(async {
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key.clone()],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let mut srv = DesktopPoolServer {
            allowed_user: "ops".to_owned(),
            allowed_password: "secret".to_owned(),
            metrics: Arc::clone(&metrics),
            tags: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        };
        let task = tokio::spawn(async move {
            let _ = srv.run_on_socket(config, &listener).await;
        });
        (addr, task)
    });

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let kh_path = tmp_dir.path().join("known_hosts");

    let mut connect = SshConnectConfig::new(
        HostId(77),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    connect.known_hosts_path = Some(kh_path);
    let transport_key = connect.transport_key();

    let launch = SshLaunchConfig {
        host_label: format!("ops@{}:{}", addr.ip(), addr.port()),
        environment: Environment::Prod,
        connect,
    };

    // UI thread opens two Panes concurrently targeting the SAME Host (strictly non-blocking).
    let mut bridge = DesktopSessionBridge::new(Arc::new(Mutex::new(None)));
    let s1 = bridge.open_pooled_pane(PaneId(1), TabId(1), launch.clone());
    let s2 = bridge.open_pooled_pane(PaneId(2), TabId(1), launch);
    assert_eq!(s1.host_id, HostId(77));
    assert_eq!(s2.host_id, HostId(77));
    assert_eq!(bridge.pane_count(), 2);

    // Poll UI Ingest: accept the single TOFU prompt and collect VT snapshots from both Panes.
    let mut tofu_seen = 0usize;
    let mut pane1_text = String::new();
    let mut pane2_text = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        for ch in bridge.drain_auth_challenges() {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                tofu_seen += 1;
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
        let _ = bridge.drain_ssh_events();

        if let Some(snap) = bridge.take_dirty_snapshot(PaneId(1)) {
            pane1_text = snap.grid.plain_text();
        }
        if let Some(snap) = bridge.take_dirty_snapshot(PaneId(2)) {
            pane2_text = snap.grid.plain_text();
        }
        if pane1_text.contains("DESKTOP-PANE-CH") && pane2_text.contains("DESKTOP-PANE-CH") {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    assert!(
        pane1_text.contains("DESKTOP-PANE-CH") && pane2_text.contains("DESKTOP-PANE-CH"),
        "expected both Panes to receive welcome banner: p1={pane1_text:?}, p2={pane2_text:?}"
    );
    assert_eq!(
        tofu_seen, 1,
        "expected strictly one TOFU prompt for shared Host"
    );
    assert_eq!(bridge.active_transport_count(), 1);
    assert!(bridge.session_id_for(&transport_key).is_some());
    assert_eq!(metrics.new_client_count.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.channel_open_count.load(Ordering::SeqCst), 2);

    // Send distinct inputs via non-blocking `try_send_pty` and assert independent VT rendering.
    assert_eq!(
        bridge.try_send_pty(
            PaneId(1),
            PtyOutbound::Bytes(Bytes::from_static(b"pane-one\r\n"))
        ),
        PtySendResult::Sent
    );
    assert_eq!(
        bridge.try_send_pty(
            PaneId(2),
            PtyOutbound::Bytes(Bytes::from_static(b"pane-two\r\n"))
        ),
        PtySendResult::Sent
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(snap) = bridge.take_dirty_snapshot(PaneId(1)) {
            pane1_text = snap.grid.plain_text();
        }
        if let Some(snap) = bridge.take_dirty_snapshot(PaneId(2)) {
            pane2_text = snap.grid.plain_text();
        }
        if pane1_text.contains("pane-one") && pane2_text.contains("pane-two") {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(pane1_text.contains("pane-one") && !pane1_text.contains("pane-two"));
    assert!(pane2_text.contains("pane-two") && !pane2_text.contains("pane-one"));

    // Closing Pane 1 must leave Pane 2 and the shared Transport Session running cleanly!
    bridge.close_pane(PaneId(1));
    assert_eq!(bridge.pane_count(), 1);
    assert_eq!(bridge.active_transport_count(), 1);

    assert_eq!(
        bridge.try_send_pty(
            PaneId(2),
            PtyOutbound::Bytes(Bytes::from_static(b"survivor\r\n"))
        ),
        PtySendResult::Sent
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(snap) = bridge.take_dirty_snapshot(PaneId(2)) {
            pane2_text = snap.grid.plain_text();
            if pane2_text.contains("survivor") {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        pane2_text.contains("survivor"),
        "sibling Pane must continue working after Pane 1 closes: {pane2_text:?}"
    );

    drop(bridge);
    server_task.abort();
    server_rt.shutdown_background();
}
