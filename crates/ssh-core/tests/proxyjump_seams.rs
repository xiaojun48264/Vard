use std::borrow::Cow;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use app_kernel::HostId;
use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Response, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::known_hosts::{KnownHostStatus, check_known_host, pubkey_fingerprint};
use ssh_core::{
    AuthChallengeKind, AuthResponse, JumpHopConfig, SessionPool, SshAuthMethod, SshConnectConfig,
    SshError,
};
use tokio::net::{TcpListener, TcpStream};
use vt_core::PtyOutbound;

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("vard-proxyjump-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Default)]
struct HopServerMetrics {
    new_client_count: AtomicUsize,
    auth_count: AtomicUsize,
    direct_tcpip_count: AtomicUsize,
}

#[derive(Clone)]
struct HopSshServer {
    tag: String,
    allowed_user: String,
    allowed_password: Option<String>,
    ki_expected: Option<(String, String)>,
    allow_direct_tcpip: bool,
    metrics: Arc<HopServerMetrics>,
    session_channels: Arc<tokio::sync::Mutex<std::collections::HashSet<ChannelId>>>,
}

impl russh::server::Server for HopSshServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.metrics.new_client_count.fetch_add(1, Ordering::SeqCst);
        self.clone()
    }
}

impl russh::server::Handler for HopSshServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.metrics.auth_count.fetch_add(1, Ordering::SeqCst);
        if user == self.allowed_user && self.allowed_password.as_deref() == Some(password) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some((ref prompt, ref expected)) = self.ki_expected else {
            return Ok(Auth::reject());
        };
        if user != self.allowed_user {
            return Ok(Auth::reject());
        }
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Owned(format!("{} MFA", self.tag)),
                instructions: Cow::Borrowed("Enter hop token"),
                prompts: Cow::Owned(vec![(Cow::Owned(prompt.clone()), false)]),
            }),
            Some(mut responses) => {
                self.metrics.auth_count.fetch_add(1, Ordering::SeqCst);
                let first = responses
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).into_owned());
                if first.as_deref() == Some(expected.as_str()) {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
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
        if !self.allow_direct_tcpip {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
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
        session.data(channel, format!("WELCOME:{}\r\n", self.tag).into_bytes())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.session_channels.lock().await.contains(&channel) {
            // `direct-tcpip` traffic is forwarded exclusively via `channel.into_stream()`.
            return Ok(());
        }
        let mut resp = format!("{}:", self.tag).into_bytes();
        resp.extend_from_slice(data);
        session.data(channel, resp)?;
        Ok(())
    }
}

async fn start_hop_server(
    host_key: PrivateKey,
    tag: &str,
    user: &str,
    password: Option<&str>,
    ki_expected: Option<(&str, &str)>,
    allow_direct_tcpip: bool,
) -> (
    SocketAddr,
    Arc<HopServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    let metrics = Arc::new(HopServerMetrics::default());
    let server = HopSshServer {
        tag: tag.to_owned(),
        allowed_user: user.to_owned(),
        allowed_password: password.map(str::to_owned),
        ki_expected: ki_expected.map(|(p, e)| (p.to_owned(), e.to_owned())),
        allow_direct_tcpip,
        metrics: Arc::clone(&metrics),
        session_channels: Arc::new(tokio::sync::Mutex::new(std::collections::HashSet::new())),
    };
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let mut srv = server;
    let task = tokio::spawn(async move {
        let _ = srv.run_on_socket(config, &listener).await;
    });
    (addr, metrics, task)
}

async fn recv_until(
    rx: &mut tokio::sync::mpsc::Receiver<Bytes>,
    needle: &str,
    timeout: Duration,
) -> String {
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            buf.extend_from_slice(&chunk);
            let text = String::from_utf8_lossy(&buf);
            if text.contains(needle) {
                return text.into_owned();
            }
        }
    }
    panic!(
        "timed out waiting for {needle:?}, received: {:?}",
        String::from_utf8_lossy(&buf)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_hop_proxyjump_verifies_known_hosts_on_both_hops_executes_pty_and_reuses_pooled_sessions()
 {
    let bastion_key =
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("bastion key");
    let dest1_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("dest1 key");
    let dest2_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("dest2 key");

    let bastion_fp = pubkey_fingerprint(bastion_key.public_key());
    let dest1_fp = pubkey_fingerprint(dest1_key.public_key());
    let dest2_fp = pubkey_fingerprint(dest2_key.public_key());

    let (bastion_addr, bastion_metrics, bastion_task) = start_hop_server(
        bastion_key.clone(),
        "BASTION",
        "jump",
        Some("jump-pw"),
        None,
        true,
    )
    .await;
    let (dest1_addr, dest1_metrics, dest1_task) = start_hop_server(
        dest1_key.clone(),
        "DEST1",
        "ops",
        Some("dest1-pw"),
        None,
        false,
    )
    .await;
    let (dest2_addr, dest2_metrics, dest2_task) = start_hop_server(
        dest2_key.clone(),
        "DEST2",
        "ops",
        Some("dest2-pw"),
        None,
        false,
    )
    .await;

    let kh_path = temp_known_hosts_path("two-hop");
    let (pool, mut feed) = SessionPool::new(|| {});

    let seen_tofu = Arc::new(tokio::sync::Mutex::new(Vec::<(HostId, String)>::new()));
    let seen_tofu_bg = Arc::clone(&seen_tofu);
    let challenge_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if let AuthChallengeKind::HostKeyTofu { fingerprint } = ch.kind {
                seen_tofu_bg.lock().await.push((ch.host_id, fingerprint));
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let bastion_hop = JumpHopConfig::new(
        HostId(100),
        bastion_addr.ip().to_string(),
        bastion_addr.port(),
        "jump",
        SshAuthMethod::Password("jump-pw".to_owned()),
    );

    let mut dest1_cfg = SshConnectConfig::new(
        HostId(200),
        dest1_addr.ip().to_string(),
        dest1_addr.port(),
        "ops",
        SshAuthMethod::Password("dest1-pw".to_owned()),
    );
    dest1_cfg.jump_chain = vec![bastion_hop.clone()];
    dest1_cfg.known_hosts_path = Some(kh_path.clone());

    // 1. Open PTY to Dest1 via Bastion.
    let mut ch1 = pool.open_pty(&dest1_cfg).await.expect("dest1 via bastion");
    let _ = recv_until(
        &mut ch1.rx_pty_output,
        "WELCOME:DEST1",
        Duration::from_secs(3),
    )
    .await;
    ch1.tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"uname -a")))
        .expect("send cmd");
    let out1 = recv_until(
        &mut ch1.rx_pty_output,
        "DEST1:uname -a",
        Duration::from_secs(3),
    )
    .await;
    assert!(out1.contains("DEST1:uname -a"));

    // Verify BOTH hops triggered TOFU in order (Bastion -> Dest1) and persisted to known_hosts.
    {
        let log = seen_tofu.lock().await;
        assert_eq!(
            *log,
            vec![
                (HostId(100), bastion_fp.clone()),
                (HostId(200), dest1_fp.clone()),
            ]
        );
    }
    assert_eq!(
        check_known_host(
            &bastion_addr.ip().to_string(),
            bastion_addr.port(),
            bastion_key.public_key(),
            &kh_path
        )
        .expect("check bastion kh"),
        KnownHostStatus::Match
    );
    assert_eq!(
        check_known_host(
            &dest1_addr.ip().to_string(),
            dest1_addr.port(),
            dest1_key.public_key(),
            &kh_path
        )
        .expect("check dest1 kh"),
        KnownHostStatus::Match
    );

    // 2. Opening a 2nd PTY to Dest1 via the same Jump Chain reuses Dest1's pooled Transport Session.
    let mut ch1_b = pool.open_pty(&dest1_cfg).await.expect("dest1 second pty");
    assert_eq!(ch1.session_id, ch1_b.session_id);
    assert_eq!(bastion_metrics.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(bastion_metrics.direct_tcpip_count.load(Ordering::SeqCst), 1);
    assert_eq!(dest1_metrics.auth_count.load(Ordering::SeqCst), 1);
    let _ = recv_until(
        &mut ch1_b.rx_pty_output,
        "WELCOME:DEST1",
        Duration::from_secs(3),
    )
    .await;

    // 3. Opening a PTY to Dest2 via the SAME Bastion reuses Bastion's pooled Transport Session!
    let mut dest2_cfg = SshConnectConfig::new(
        HostId(201),
        dest2_addr.ip().to_string(),
        dest2_addr.port(),
        "ops",
        SshAuthMethod::Password("dest2-pw".to_owned()),
    );
    dest2_cfg.jump_chain = vec![bastion_hop];
    dest2_cfg.known_hosts_path = Some(kh_path.clone());

    let mut ch2 = pool.open_pty(&dest2_cfg).await.expect("dest2 via bastion");
    let _ = recv_until(
        &mut ch2.rx_pty_output,
        "WELCOME:DEST2",
        Duration::from_secs(3),
    )
    .await;
    ch2.tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"hostname")))
        .expect("send dest2");
    let out2 = recv_until(
        &mut ch2.rx_pty_output,
        "DEST2:hostname",
        Duration::from_secs(3),
    )
    .await;
    assert!(out2.contains("DEST2:hostname"));
    assert_eq!(bastion_metrics.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(bastion_metrics.direct_tcpip_count.load(Ordering::SeqCst), 2);
    assert_eq!(dest2_metrics.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        seen_tofu.lock().await.last(),
        Some(&(HostId(201), dest2_fp))
    );

    // 4. Changing jump_chain to direct `[]` for Dest1 MUST create a new Transport Session.
    let mut dest1_direct_cfg = dest1_cfg.clone();
    dest1_direct_cfg.jump_chain.clear();
    let direct_session = pool
        .acquire_session(&dest1_direct_cfg)
        .await
        .expect("dest1 direct");
    assert_ne!(direct_session.session_id(), ch1.session_id);
    assert_eq!(dest1_metrics.auth_count.load(Ordering::SeqCst), 2);

    drop(ch1);
    drop(ch1_b);
    drop(ch2);
    pool.disconnect_all().await;
    challenge_task.abort();
    bastion_task.abort();
    dest1_task.abort();
    dest2_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_hop_proxyjump_chain_nested_direct_tcpip_and_challenges_on_every_hop() {
    let hop1_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("hop1 key");
    let hop2_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("hop2 key");
    let dest_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("dest key");

    let (hop1_addr, hop1_m, hop1_task) =
        start_hop_server(hop1_key.clone(), "HOP1", "u1", Some("pw1"), None, true).await;
    let (hop2_addr, hop2_m, hop2_task) = start_hop_server(
        hop2_key.clone(),
        "HOP2",
        "u2",
        None,
        Some(("Bastion-2 code:", "778899")),
        true,
    )
    .await;
    let (dest_addr, dest_m, dest_task) =
        start_hop_server(dest_key.clone(), "PROD-DB", "dba", Some("pw3"), None, false).await;

    let kh_path = temp_known_hosts_path("three-hop");
    let (pool, mut feed) = SessionPool::new(|| {});

    let challenge_log = Arc::new(tokio::sync::Mutex::new(Vec::<(HostId, String)>::new()));
    let challenge_log_bg = Arc::clone(&challenge_log);
    let challenge_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            match ch.kind {
                AuthChallengeKind::HostKeyTofu { .. } => {
                    challenge_log_bg
                        .lock()
                        .await
                        .push((ch.host_id, "tofu".to_owned()));
                    let _ = ch.reply.send(AuthResponse::Accept);
                }
                AuthChallengeKind::KeyboardInteractive { prompt } => {
                    challenge_log_bg
                        .lock()
                        .await
                        .push((ch.host_id, format!("ki:{prompt}")));
                    let _ = ch.reply.send(AuthResponse::Secret("778899".to_owned()));
                }
                other => panic!("unexpected challenge: {other:?}"),
            }
        }
    });

    let hop1 = JumpHopConfig::new(
        HostId(301),
        hop1_addr.ip().to_string(),
        hop1_addr.port(),
        "u1",
        SshAuthMethod::Password("pw1".to_owned()),
    );
    let hop2 = JumpHopConfig::new(
        HostId(302),
        hop2_addr.ip().to_string(),
        hop2_addr.port(),
        "u2",
        SshAuthMethod::KeyboardInteractive,
    );

    let mut dest_cfg = SshConnectConfig::new(
        HostId(303),
        dest_addr.ip().to_string(),
        dest_addr.port(),
        "dba",
        SshAuthMethod::Password("pw3".to_owned()),
    );
    dest_cfg.jump_chain = vec![hop1, hop2];
    dest_cfg.known_hosts_path = Some(kh_path.clone());

    let mut ch = pool.open_pty(&dest_cfg).await.expect("3-hop open_pty");
    let _ = recv_until(
        &mut ch.rx_pty_output,
        "WELCOME:PROD-DB",
        Duration::from_secs(5),
    )
    .await;
    ch.tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"SELECT 1;")))
        .expect("send sql");
    let out = recv_until(
        &mut ch.rx_pty_output,
        "PROD-DB:SELECT 1;",
        Duration::from_secs(5),
    )
    .await;
    assert!(out.contains("PROD-DB:SELECT 1;"));

    assert_eq!(hop1_m.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(hop1_m.direct_tcpip_count.load(Ordering::SeqCst), 1);
    assert_eq!(hop2_m.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(hop2_m.direct_tcpip_count.load(Ordering::SeqCst), 1);
    assert_eq!(dest_m.auth_count.load(Ordering::SeqCst), 1);

    let log = challenge_log.lock().await;
    assert_eq!(
        log.len(),
        4,
        "expected 3 TOFU + 1 hop2 KI challenge: {log:?}"
    );
    assert_eq!(log[0], (HostId(301), "tofu".to_owned()));
    assert_eq!(log[1], (HostId(302), "tofu".to_owned()));
    assert_eq!(log[2].0, HostId(302));
    assert!(log[2].1.starts_with("ki:"));
    assert_eq!(log[3], (HostId(303), "tofu".to_owned()));

    drop(ch);
    pool.disconnect_all().await;
    challenge_task.abort();
    hop1_task.abort();
    hop2_task.abort();
    dest_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxyjump_bastion_host_key_mismatch_hard_blocks_and_cycle_is_rejected() {
    let bastion_real_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("real");
    let bastion_stale_key =
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("stale");
    let dest_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("dest");

    let (bastion_addr, _bm, bastion_task) = start_hop_server(
        bastion_real_key.clone(),
        "BASTION",
        "jump",
        Some("pw"),
        None,
        true,
    )
    .await;
    let (dest_addr, dest_metrics, dest_task) =
        start_hop_server(dest_key.clone(), "DEST", "ops", Some("pw"), None, false).await;

    let kh_path = temp_known_hosts_path("bastion-mismatch");
    ssh_core::known_hosts::append_known_host(
        &bastion_addr.ip().to_string(),
        bastion_addr.port(),
        bastion_stale_key.public_key(),
        &kh_path,
    )
    .expect("seed stale bastion key");

    let (pool, mut feed) = SessionPool::new(|| {});

    // 1. Cycle detection: hop has same HostId as destination.
    let mut cyclic_cfg = SshConnectConfig::new(
        HostId(400),
        dest_addr.ip().to_string(),
        dest_addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cyclic_cfg.jump_chain = vec![JumpHopConfig::new(
        HostId(400),
        bastion_addr.ip().to_string(),
        bastion_addr.port(),
        "jump",
        SshAuthMethod::Password("pw".to_owned()),
    )];
    let err = pool
        .acquire_session(&cyclic_cfg)
        .await
        .expect_err("cycle must be rejected");
    assert!(matches!(err, SshError::InvalidJumpChain(_)));

    // 2. Bastion HostKeyMismatch + plain Accept MUST hard-block before reaching Destination!
    let mut mismatch_cfg = SshConnectConfig::new(
        HostId(402),
        dest_addr.ip().to_string(),
        dest_addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    mismatch_cfg.jump_chain = vec![JumpHopConfig::new(
        HostId(401),
        bastion_addr.ip().to_string(),
        bastion_addr.port(),
        "jump",
        SshAuthMethod::Password("pw".to_owned()),
    )];
    mismatch_cfg.known_hosts_path = Some(kh_path.clone());

    let challenge_task = tokio::spawn(async move {
        let ch = tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
            .await
            .expect("mismatch challenge timeout")
            .expect("mismatch challenge missing");
        assert_eq!(ch.host_id, HostId(401));
        assert!(matches!(ch.kind, AuthChallengeKind::HostKeyMismatch { .. }));
        // Plain Accept must NOT override a mismatch!
        let _ = ch.reply.send(AuthResponse::Accept);
    });

    let err = pool
        .acquire_session(&mismatch_cfg)
        .await
        .expect_err("bastion host key mismatch must hard-block");
    assert!(
        matches!(err, SshError::HostKeyMismatch { .. }),
        "expected HostKeyMismatch, got: {err:?}"
    );
    assert_eq!(
        dest_metrics.new_client_count.load(Ordering::SeqCst),
        0,
        "destination must never be contacted when bastion host key verification fails"
    );

    challenge_task.await.expect("challenge task");
    bastion_task.abort();
    dest_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn editing_bastion_endpoint_does_not_reuse_stale_tunneled_session() {
    let b1_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("b1 key");
    let b2_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("b2 key");
    let dest_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("dest key");

    let (b1_addr, b1_metrics, b1_task) =
        start_hop_server(b1_key.clone(), "B1", "jump", Some("pw"), None, true).await;
    let (b2_addr, b2_metrics, b2_task) =
        start_hop_server(b2_key.clone(), "B2", "jump", Some("pw"), None, true).await;
    let (dest_addr, _dest_metrics, dest_task) =
        start_hop_server(dest_key.clone(), "DEST", "ops", Some("pw"), None, false).await;

    let kh_path = temp_known_hosts_path("bastion-endpoint-change");
    for (addr, key) in [
        (b1_addr, &b1_key),
        (b2_addr, &b2_key),
        (dest_addr, &dest_key),
    ] {
        ssh_core::known_hosts::append_known_host(
            &addr.ip().to_string(),
            addr.port(),
            key.public_key(),
            &kh_path,
        )
        .expect("seed known_hosts");
    }

    let (pool, _feed) = SessionPool::new(|| {});

    let mut cfg_v1 = SshConnectConfig::new(
        HostId(500),
        dest_addr.ip().to_string(),
        dest_addr.port(),
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg_v1.known_hosts_path = Some(kh_path.clone());
    cfg_v1.jump_chain = vec![JumpHopConfig::new(
        HostId(501),
        b1_addr.ip().to_string(),
        b1_addr.port(),
        "jump",
        SshAuthMethod::Password("pw".to_owned()),
    )];

    let s1 = pool.acquire_session(&cfg_v1).await.expect("connect via B1");
    assert_eq!(b1_metrics.direct_tcpip_count.load(Ordering::SeqCst), 1);

    // Same destination HostId(500) and same bastion HostId(501), but bastion's port changed to B2!
    let mut cfg_v2 = cfg_v1.clone();
    cfg_v2.jump_chain[0].port = b2_addr.port();

    let s2 = pool.acquire_session(&cfg_v2).await.expect("connect via B2");
    assert_ne!(
        s1.session_id(),
        s2.session_id(),
        "editing a Vault bastion's effective endpoint must NOT reuse the stale tunneled session"
    );
    assert_eq!(
        b2_metrics.direct_tcpip_count.load(Ordering::SeqCst),
        1,
        "new session must tunnel through updated bastion B2"
    );

    pool.disconnect_all().await;
    b1_task.abort();
    b2_task.abort();
    dest_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}
