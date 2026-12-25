use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use app_kernel::{HostId, TunnelEvent, TunnelId, TunnelSpec, TunnelStatus};
use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{
    AuthChallengeKind, AuthResponse, SessionPool, SshAuthMethod, SshConnectConfig, TunnelManager,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use vt_core::PtyOutbound;

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-tunnel-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Default)]
struct TunnelServerMetrics {
    auth_count: AtomicUsize,
    direct_tcpip_count: AtomicUsize,
    tcpip_forward_count: AtomicUsize,
    cancel_tcpip_forward_count: AtomicUsize,
    forwarded_tcpip_opened_count: AtomicUsize,
}

type RemoteListenerMap = HashMap<(String, u16), tokio::task::JoinHandle<()>>;

#[derive(Clone)]
struct TunnelTestServer {
    metrics: Arc<TunnelServerMetrics>,
    session_channels: Arc<Mutex<HashSet<ChannelId>>>,
    remote_listeners: Arc<Mutex<RemoteListenerMap>>,
    tcpip_forward_delay: Duration,
}

impl russh::server::Server for TunnelTestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for TunnelTestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.metrics.auth_count.fetch_add(1, Ordering::SeqCst);
        if user == "ops" && password == "pw" {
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
        self.session_channels.lock().await.insert(channel.id());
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
        session.data(channel, b"PTY-READY\r\n".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.session_channels.lock().await.contains(&channel) {
            return Ok(());
        }
        let mut out = b"PTY:".to_vec();
        out.extend_from_slice(data);
        session.data(channel, out)?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let target_port = u16::try_from(port_to_connect).unwrap_or(0);
        let Ok(mut outbound) = TcpStream::connect((host_to_connect, target_port)).await else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        self.metrics
            .direct_tcpip_count
            .fetch_add(1, Ordering::SeqCst);
        reply.accept().await;

        let mut ch_stream = channel.into_stream();
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut outbound).await;
        });
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let bind_port = u16::try_from(*port).unwrap_or(0);
        let bind_addr = if address.is_empty() {
            "127.0.0.1"
        } else {
            address
        };
        let Ok(listener) = TcpListener::bind((bind_addr, bind_port)).await else {
            return Ok(false);
        };
        if !self.tcpip_forward_delay.is_zero() {
            tokio::time::sleep(self.tcpip_forward_delay).await;
        }
        let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(bind_port);
        if *port == 0 {
            *port = u32::from(actual_port);
        }
        self.metrics
            .tcpip_forward_count
            .fetch_add(1, Ordering::SeqCst);

        let handle = session.handle();
        let connected_addr = address.to_owned();
        let metrics = Arc::clone(&self.metrics);
        let accept_task = tokio::spawn(async move {
            while let Ok((mut inbound, peer)) = listener.accept().await {
                let handle = handle.clone();
                let connected_addr = connected_addr.clone();
                let metrics = Arc::clone(&metrics);
                tokio::spawn(async move {
                    if let Ok(ch) = handle
                        .channel_open_forwarded_tcpip(
                            connected_addr,
                            u32::from(actual_port),
                            peer.ip().to_string(),
                            u32::from(peer.port()),
                        )
                        .await
                    {
                        metrics
                            .forwarded_tcpip_opened_count
                            .fetch_add(1, Ordering::SeqCst);
                        let mut ch_stream = ch.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut ch_stream).await;
                    }
                });
            }
        });

        self.remote_listeners
            .lock()
            .await
            .insert((address.to_owned(), actual_port), accept_task);
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let port_u16 = u16::try_from(port).unwrap_or(0);
        let removed = self
            .remote_listeners
            .lock()
            .await
            .remove(&(address.to_owned(), port_u16));
        if let Some(task) = removed {
            task.abort();
            let _ = task.await;
            self.metrics
                .cancel_tcpip_forward_count
                .fetch_add(1, Ordering::SeqCst);
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

async fn start_tunnel_ssh_server() -> (
    SocketAddr,
    Arc<TunnelServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    start_tunnel_ssh_server_with_delay(Duration::ZERO).await
}

async fn start_tunnel_ssh_server_with_delay(
    tcpip_forward_delay: Duration,
) -> (
    SocketAddr,
    Arc<TunnelServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(TunnelServerMetrics::default());
    let mut server = TunnelTestServer {
        metrics: Arc::clone(&metrics),
        session_channels: Arc::new(Mutex::new(HashSet::new())),
        remote_listeners: Arc::new(Mutex::new(HashMap::new())),
        tcpip_forward_delay,
    };
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ssh");
    let addr = listener.local_addr().expect("ssh addr");
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    (addr, metrics, task)
}

async fn start_tcp_echo_server(prefix: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if !prefix.is_empty() && stream.write_all(prefix).await.is_err() {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn connect_pooled_session(
    addr: SocketAddr,
    host_id: HostId,
    kh_name: &str,
) -> (
    SessionPool,
    SshConnectConfig,
    ssh_core::PooledTransportHandle,
    tokio::task::JoinHandle<()>,
) {
    let kh_path = temp_known_hosts_path(kh_name);
    let mut cfg = SshConnectConfig::new(
        host_id,
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path);

    let (pool, mut feed) = SessionPool::new(|| {});
    let tofu_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });
    let transport = pool.acquire_session(&cfg).await.expect("acquire session");
    (pool, cfg, transport, tofu_task)
}

async fn recv_pty_until(
    rx: &mut tokio::sync::mpsc::Receiver<Bytes>,
    needle: &str,
    timeout: Duration,
) -> String {
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await {
            buf.extend_from_slice(&chunk);
            let s = String::from_utf8_lossy(&buf);
            if s.contains(needle) {
                return s.into_owned();
            }
        }
    }
    panic!(
        "timed out waiting for {needle:?}, got {:?}",
        String::from_utf8_lossy(&buf)
    );
}

async fn wait_for_traffic(
    mgr: &TunnelManager,
    tunnel_id: TunnelId,
    expected_tx: u64,
    expected_rx: u64,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Some(snap) = mgr.traffic_snapshot(tunnel_id)
            && snap.bytes_tx >= expected_tx
            && snap.bytes_rx >= expected_rx
            && snap.active_connections == 0
        {
            assert_eq!(snap.bytes_tx, expected_tx);
            assert_eq!(snap.bytes_rx, expected_rx);
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "timed out waiting for traffic ({expected_tx}, {expected_rx}), last={:?}",
        mgr.traffic_snapshot(tunnel_id)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_tunnel_reuses_transport_counts_bytes_and_releases_port_on_stop() {
    let (ssh_addr, metrics, server_task) = start_tunnel_ssh_server().await;
    let (echo_addr, echo_task) = start_tcp_echo_server(b"ECHO:").await;
    let (pool, cfg, transport, tofu_task) =
        connect_pooled_session(ssh_addr, HostId(1), "local-l").await;

    // Open a sibling PTY on the exact same pooled Transport Session.
    let mut pty = pool.open_pty(&cfg).await.expect("open sibling pty");
    let _ = recv_pty_until(&mut pty.rx_pty_output, "PTY-READY", Duration::from_secs(2)).await;

    let (mgr, mut rx_events) = TunnelManager::new(|| {});
    let spec = TunnelSpec::local(
        TunnelId(101),
        HostId(1),
        "Local Echo",
        "127.0.0.1",
        0,
        echo_addr.ip().to_string(),
        echo_addr.port(),
        false,
    );

    let bound_port = mgr
        .start_tunnel(spec, transport.clone())
        .await
        .expect("start -L tunnel");
    assert_ne!(bound_port, 0);

    // Connect through the local forwarded port and exchange real bytes.
    let mut client = TcpStream::connect(("127.0.0.1", bound_port))
        .await
        .expect("connect local forward");
    let payload = b"hello-local-tunnel-12345";
    client.write_all(payload).await.expect("write payload");
    let mut resp = vec![0u8; 5 + payload.len()];
    client.read_exact(&mut resp).await.expect("read echo");
    assert_eq!(&resp, b"ECHO:hello-local-tunnel-12345");
    drop(client);

    // Single Transport Session auth total (reused by PTY + -L Tunnel).
    assert_eq!(metrics.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.direct_tcpip_count.load(Ordering::SeqCst), 1);

    wait_for_traffic(&mgr, TunnelId(101), payload.len() as u64, resp.len() as u64).await;

    // Stop tunnel and verify local port is IMMEDIATELY released.
    assert!(mgr.stop_tunnel(TunnelId(101)).await);
    assert_eq!(mgr.status(TunnelId(101)), TunnelStatus::Stopped);
    let rebound = TcpListener::bind(("127.0.0.1", bound_port)).await;
    assert!(
        rebound.is_ok(),
        "local port {bound_port} must be released immediately after stop"
    );

    // Drain events and confirm StatusChanged::Active + TrafficUpdated + StatusChanged::Stopped.
    let mut saw_active = false;
    let mut saw_traffic = false;
    let mut saw_stopped = false;
    while let Ok(ev) = rx_events.try_recv() {
        match ev {
            TunnelEvent::StatusChanged {
                tunnel_id: TunnelId(101),
                status: TunnelStatus::Active,
                effective_bind_port: Some(p),
                ..
            } if p == bound_port => saw_active = true,
            TunnelEvent::StatusChanged {
                tunnel_id: TunnelId(101),
                status: TunnelStatus::Stopped,
                ..
            } => saw_stopped = true,
            TunnelEvent::TrafficUpdated {
                tunnel_id: TunnelId(101),
                traffic,
                ..
            } if traffic.bytes_tx == payload.len() as u64
                && traffic.bytes_rx == resp.len() as u64 =>
            {
                saw_traffic = true;
            }
            _ => {}
        }
    }
    assert!(saw_active, "expected Active event");
    assert!(saw_traffic, "expected TrafficUpdated with exact counters");
    assert!(saw_stopped, "expected Stopped event");

    tofu_task.abort();
    echo_task.abort();
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_tunnel_forwards_via_server_tcpip_forward_and_cancels_on_stop() {
    let (ssh_addr, metrics, server_task) = start_tunnel_ssh_server().await;
    let (local_echo_addr, echo_task) = start_tcp_echo_server(b"REV:").await;
    let (_pool, _cfg, transport, tofu_task) =
        connect_pooled_session(ssh_addr, HostId(2), "remote-r").await;

    let (mgr, _rx_events) = TunnelManager::new(|| {});
    let spec = TunnelSpec::remote(
        TunnelId(202),
        HostId(2),
        "Remote Webhook",
        "127.0.0.1",
        0,
        local_echo_addr.ip().to_string(),
        local_echo_addr.port(),
        false,
    );

    let remote_port = mgr
        .start_tunnel(spec, transport.clone())
        .await
        .expect("start -R tunnel");
    assert_ne!(remote_port, 0);
    assert_eq!(metrics.tcpip_forward_count.load(Ordering::SeqCst), 1);

    // Connect to the server's remote-forwarded port -> server opens forwarded-tcpip -> client dials local_echo_addr.
    let mut remote_peer = TcpStream::connect(("127.0.0.1", remote_port))
        .await
        .expect("connect remote forwarded port");
    let payload = b"webhook-payload-99";
    remote_peer.write_all(payload).await.expect("write");
    let mut resp = vec![0u8; 4 + payload.len()];
    remote_peer.read_exact(&mut resp).await.expect("read");
    assert_eq!(&resp, b"REV:webhook-payload-99");
    drop(remote_peer);

    assert_eq!(metrics.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        metrics.forwarded_tcpip_opened_count.load(Ordering::SeqCst),
        1
    );

    // For -R: remote -> local is bytes_rx (received from SSH), local -> remote is bytes_tx (sent into SSH).
    wait_for_traffic(&mgr, TunnelId(202), resp.len() as u64, payload.len() as u64).await;

    assert!(mgr.stop_tunnel(TunnelId(202)).await);
    assert_eq!(metrics.cancel_tcpip_forward_count.load(Ordering::SeqCst), 1);

    // Server must have released the remote port upon cancel_tcpip_forward.
    let rebound = TcpListener::bind(("127.0.0.1", remote_port)).await;
    assert!(
        rebound.is_ok(),
        "remote port {remote_port} must be released after cancel_tcpip_forward"
    );

    tofu_task.abort();
    echo_task.abort();
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_socks5_tunnel_proxies_ipv4_and_domain_and_releases_port_on_stop() {
    let (ssh_addr, metrics, server_task) = start_tunnel_ssh_server().await;
    let (echo_addr, echo_task) = start_tcp_echo_server(b"SOCKS:").await;
    let (_pool, _cfg, transport, tofu_task) =
        connect_pooled_session(ssh_addr, HostId(3), "dynamic-d").await;

    let (mgr, _rx_events) = TunnelManager::new(|| {});
    let spec = TunnelSpec::dynamic(
        TunnelId(303),
        HostId(3),
        "SOCKS5 Proxy",
        "127.0.0.1",
        0,
        false,
    );

    let socks_port = mgr
        .start_tunnel(spec, transport.clone())
        .await
        .expect("start -D tunnel");
    assert_ne!(socks_port, 0);

    // 1) IPv4 CONNECT (ATYP = 0x01)
    let mut s1 = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .expect("connect socks5 ipv4");
    s1.write_all(&[0x05, 0x01, 0x00]).await.expect("greeting");
    let mut method_reply = [0u8; 2];
    s1.read_exact(&mut method_reply)
        .await
        .expect("method reply");
    assert_eq!(method_reply, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    s1.write_all(&req).await.expect("connect req");
    let mut conn_reply = [0u8; 10];
    s1.read_exact(&mut conn_reply).await.expect("connect reply");
    assert_eq!(&conn_reply[..2], &[0x05, 0x00]);

    let p1 = b"socks-ipv4";
    s1.write_all(p1).await.expect("write p1");
    let mut r1 = vec![0u8; 6 + p1.len()];
    s1.read_exact(&mut r1).await.expect("read r1");
    assert_eq!(&r1, b"SOCKS:socks-ipv4");
    drop(s1);

    // 2) Domain CONNECT (ATYP = 0x03, "localhost")
    let mut s2 = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .expect("connect socks5 domain");
    s2.write_all(&[0x05, 0x01, 0x00]).await.expect("greeting 2");
    s2.read_exact(&mut method_reply).await.expect("method 2");
    assert_eq!(method_reply, [0x05, 0x00]);

    let domain = b"localhost";
    let mut req2 = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req2.extend_from_slice(domain);
    req2.extend_from_slice(&echo_addr.port().to_be_bytes());
    s2.write_all(&req2).await.expect("connect req 2");
    s2.read_exact(&mut conn_reply)
        .await
        .expect("connect reply 2");
    assert_eq!(&conn_reply[..2], &[0x05, 0x00]);

    let p2 = b"socks-domain";
    s2.write_all(p2).await.expect("write p2");
    let mut r2 = vec![0u8; 6 + p2.len()];
    s2.read_exact(&mut r2).await.expect("read r2");
    assert_eq!(&r2, b"SOCKS:socks-domain");
    drop(s2);

    assert_eq!(metrics.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.direct_tcpip_count.load(Ordering::SeqCst), 2);

    wait_for_traffic(
        &mgr,
        TunnelId(303),
        (p1.len() + p2.len()) as u64,
        (r1.len() + r2.len()) as u64,
    )
    .await;

    assert!(mgr.stop_tunnel(TunnelId(303)).await);
    let rebound = TcpListener::bind(("127.0.0.1", socks_port)).await;
    assert!(
        rebound.is_ok(),
        "SOCKS5 port {socks_port} must be released immediately after stop"
    );

    tofu_task.abort();
    echo_task.abort();
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_in_use_reports_error_without_disrupting_sibling_pty_channel() {
    let (ssh_addr, metrics, server_task) = start_tunnel_ssh_server().await;
    let (pool, cfg, transport, tofu_task) =
        connect_pooled_session(ssh_addr, HostId(4), "port-conflict").await;

    let mut pty = pool.open_pty(&cfg).await.expect("open sibling pty");
    let _ = recv_pty_until(&mut pty.rx_pty_output, "PTY-READY", Duration::from_secs(2)).await;

    // Occupy a local TCP port to force bind failure.
    let occupied = TcpListener::bind("127.0.0.1:0").await.expect("occupy port");
    let busy_port = occupied.local_addr().expect("busy addr").port();

    let (mgr, mut rx_events) = TunnelManager::new(|| {});
    let conflict_spec = TunnelSpec::local(
        TunnelId(404),
        HostId(4),
        "Conflicting Local",
        "127.0.0.1",
        busy_port,
        "127.0.0.1",
        8080,
        false,
    );

    let err = mgr
        .start_tunnel(conflict_spec, transport.clone())
        .await
        .expect_err("must fail on busy port");
    assert!(
        err.to_string().to_lowercase().contains("bind")
            || err.to_string().to_lowercase().contains("address")
            || err.to_string().to_lowercase().contains("use")
            || err.to_string().to_lowercase().contains("access"),
        "unexpected error: {err}"
    );
    assert!(matches!(mgr.status(TunnelId(404)), TunnelStatus::Error(_)));

    // Verify TunnelEvent::StatusChanged(Error) was emitted for UI Ingest.
    let mut saw_error_event = false;
    while let Ok(ev) = rx_events.try_recv() {
        if matches!(
            ev,
            TunnelEvent::StatusChanged {
                tunnel_id: TunnelId(404),
                status: TunnelStatus::Error(_),
                ..
            }
        ) {
            saw_error_event = true;
        }
    }
    assert!(saw_error_event, "must emit StatusChanged::Error event");

    // Sibling PTY Channel on the SAME Transport Session must remain completely unaffected!
    pty.tx_pty_input
        .send(PtyOutbound::Bytes(Bytes::from_static(b"still-alive")))
        .await
        .expect("send to sibling pty");
    let reply = recv_pty_until(
        &mut pty.rx_pty_output,
        "PTY:still-alive",
        Duration::from_secs(2),
    )
    .await;
    assert!(reply.contains("PTY:still-alive"));
    assert!(!transport.is_closed());
    assert_eq!(metrics.auth_count.load(Ordering::SeqCst), 1);

    drop(occupied);
    tofu_task.abort();
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebind_transport_rebuilds_enabled_tunnels_for_host() {
    let (ssh_addr1, _m1, server_task1) = start_tunnel_ssh_server().await;
    let (ssh_addr2, _m2, server_task2) = start_tunnel_ssh_server().await;
    let (echo_addr, echo_task) = start_tcp_echo_server(b"REBOUND:").await;

    let (_pool1, _cfg1, transport1, tofu1) =
        connect_pooled_session(ssh_addr1, HostId(5), "rebind-1").await;
    let (_pool2, _cfg2, transport2, tofu2) =
        connect_pooled_session(ssh_addr2, HostId(5), "rebind-2").await;

    let (mgr, _rx) = TunnelManager::new(|| {});
    let spec = TunnelSpec::local(
        TunnelId(505),
        HostId(5),
        "Reconnectable Local",
        "127.0.0.1",
        0,
        echo_addr.ip().to_string(),
        echo_addr.port(),
        true,
    );

    let _port1 = mgr
        .start_tunnel(spec, transport1)
        .await
        .expect("start on transport1");
    assert_eq!(mgr.enabled_tunnels_for_host(HostId(5)).len(), 1);

    let results = mgr.rebind_transport(HostId(5), transport2).await;
    assert_eq!(results.len(), 1);
    let (tid, port_res) = &results[0];
    assert_eq!(*tid, TunnelId(505));
    let port2 = *port_res.as_ref().expect("rebind should succeed");

    let mut client = TcpStream::connect(("127.0.0.1", port2))
        .await
        .expect("connect rebuilt tunnel");
    client.write_all(b"after-reconnect").await.expect("write");
    let mut resp = vec![0u8; 8 + b"after-reconnect".len()];
    client.read_exact(&mut resp).await.expect("read");
    assert_eq!(&resp, b"REBOUND:after-reconnect");

    mgr.stop_tunnel(TunnelId(505)).await;
    tofu1.abort();
    tofu2.abort();
    echo_task.abort();
    server_task1.abort();
    server_task2.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aborting_remote_tunnel_during_start_cancels_remote_forward_and_releases_port() {
    let (ssh_addr, metrics, server_task) =
        start_tunnel_ssh_server_with_delay(Duration::from_millis(250)).await;
    let (local_echo_addr, echo_task) = start_tcp_echo_server(b"ABORT:").await;
    let (_pool, _cfg, transport, tofu_task) =
        connect_pooled_session(ssh_addr, HostId(6), "remote-abort").await;

    // Pick a free ephemeral port on loopback to use as an explicit `-R` bind port.
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.expect("probe");
    let explicit_port = probe.local_addr().expect("probe addr").port();
    drop(probe);

    let (mgr, _rx) = TunnelManager::new(|| {});
    let spec = TunnelSpec::remote(
        TunnelId(606),
        HostId(6),
        "Abortable Remote",
        "127.0.0.1",
        explicit_port,
        local_echo_addr.ip().to_string(),
        local_echo_addr.port(),
        false,
    );

    let mgr_bg = mgr.clone();
    let transport_bg = transport.clone();
    let start_task = tokio::spawn(async move { mgr_bg.start_tunnel(spec, transport_bg).await });

    // Give the client time to register the route and transmit `tcpip-forward` while the server
    // is still inside its 250ms delay, then abort `start_tunnel` mid-flight.
    tokio::time::sleep(Duration::from_millis(60)).await;
    start_task.abort();
    let _ = start_task.await;

    // Wait for server's tcpip_forward delay + detached cancel_tcpip_forward cleanup to settle.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if metrics.cancel_tcpip_forward_count.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        metrics.cancel_tcpip_forward_count.load(Ordering::SeqCst) >= 1,
        "aborting -R start_tunnel mid-flight must cancel remote tcpip-forward"
    );

    // The server port must be released and re-bindable!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut rebound = false;
    while tokio::time::Instant::now() < deadline {
        if TcpListener::bind(("127.0.0.1", explicit_port))
            .await
            .is_ok()
        {
            rebound = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        rebound,
        "remote port {explicit_port} must be released after mid-start -R abort"
    );

    tofu_task.abort();
    echo_task.abort();
    server_task.abort();
}
