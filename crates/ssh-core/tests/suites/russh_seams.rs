use std::borrow::Cow;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use app_kernel::HostId;
use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Msg, Response, Server as _, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, Pty, Sig};
use ssh_core::known_hosts::{KnownHostStatus, check_known_host, pubkey_fingerprint};
use ssh_core::{
    AgentConnector, AuthChallengeKind, AuthResponse, SshAuthMethod, SshConnectConfig, SshEvent,
    TransportSessionState, map_pty_signal, spawn_ssh_session,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use vt_core::{PtyOutbound, PtySignal, VtWorkerConfig, spawn_vt_worker};

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-russh-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Default)]
struct ServerObservations {
    pty_requests: Vec<(String, u32, u32, u32, u32)>,
    window_changes: Vec<(u32, u32, u32, u32)>,
    signals: Vec<String>,
}

#[derive(Clone)]
struct TestSshServer {
    allowed_user: String,
    allowed_password: Option<String>,
    allowed_pubkey: Option<PublicKey>,
    ki_expected: Option<(String, String)>,
    obs: Arc<Mutex<ServerObservations>>,
}

impl russh::server::Server for TestSshServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for TestSshServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.allowed_user && self.allowed_password.as_deref() == Some(password) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.allowed_user
            && self
                .allowed_pubkey
                .as_ref()
                .is_some_and(|expected| expected.key_data() == key.public_key.key_data())
        {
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
        let Some((ref prompt, ref expected_answer)) = self.ki_expected else {
            return Ok(Auth::reject());
        };
        if user != self.allowed_user {
            return Ok(Auth::reject());
        }
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("Bastion Check"),
                instructions: Cow::Borrowed("Enter one-time code"),
                prompts: Cow::Owned(vec![(Cow::Owned(prompt.clone()), false)]),
            }),
            Some(mut responses) => {
                let first = responses
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).into_owned());
                if first.as_deref() == Some(expected_answer.as_str()) {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.obs.lock().await.pty_requests.push((
            term.to_owned(),
            col_width,
            row_height,
            pix_width,
            pix_height,
        ));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"WELCOME-SSH\r\n".to_vec())?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.obs
            .lock()
            .await
            .window_changes
            .push((col_width, row_height, pix_width, pix_height));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn signal(
        &mut self,
        _channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.obs.lock().await.signals.push(format!("{signal:?}"));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut echoed = b"ECHO:".to_vec();
        echoed.extend_from_slice(data);
        session.data(channel, echoed)?;
        Ok(())
    }
}

async fn start_test_server(
    host_key: PrivateKey,
    server: TestSshServer,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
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
    (addr, task)
}

#[test]
fn pty_signal_maps_all_variants_to_russh_sig() {
    assert!(matches!(map_pty_signal(PtySignal::Int), Sig::INT));
    assert!(matches!(map_pty_signal(PtySignal::Term), Sig::TERM));
    assert!(matches!(map_pty_signal(PtySignal::Kill), Sig::KILL));
    assert!(matches!(map_pty_signal(PtySignal::Hup), Sig::HUP));
    assert!(matches!(map_pty_signal(PtySignal::Quit), Sig::QUIT));
    assert!(matches!(
        map_pty_signal(PtySignal::Winch),
        Sig::Custom(ref name) if name == "WINCH"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_auth_tofu_pty_io_resize_and_signal_roundtrip() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let expected_fp = pubkey_fingerprint(host_key.public_key());
    let obs = Arc::new(Mutex::new(ServerObservations::default()));
    let (addr, server_task) = start_test_server(
        host_key.clone(),
        TestSshServer {
            allowed_user: "alice".to_owned(),
            allowed_password: Some("s3cr3t".to_owned()),
            allowed_pubkey: None,
            ki_expected: None,
            obs: Arc::clone(&obs),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("password-roundtrip");
    let mut cfg = SshConnectConfig::new(
        HostId(7),
        addr.ip().to_string(),
        addr.port(),
        "alice",
        SshAuthMethod::Password("s3cr3t".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    cfg.initial_cols = 80;
    cfg.initial_rows = 24;

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});

    // 1. Expect TOFU HostKey challenge and accept it.
    let challenge = tokio::time::timeout(Duration::from_secs(5), session.rx_auth_challenges.recv())
        .await
        .expect("timed out waiting for TOFU challenge")
        .expect("challenge channel closed");
    assert_eq!(challenge.host_id, HostId(7));
    assert_eq!(
        challenge.kind,
        AuthChallengeKind::HostKeyTofu {
            fingerprint: expected_fp
        }
    );
    challenge
        .reply
        .send(AuthResponse::Accept)
        .expect("reply TOFU");

    // 2. Wait for Connected state event.
    let mut connected = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(500), session.rx_events.recv()).await
            && matches!(
                ev,
                SshEvent::StateChanged {
                    host_id: HostId(7),
                    state: TransportSessionState::Connected
                }
            )
        {
            connected = true;
            break;
        }
    }
    assert!(connected, "expected TransportSessionState::Connected event");

    // 3. Verify known_hosts persisted the host key.
    assert_eq!(
        check_known_host(
            &addr.ip().to_string(),
            addr.port(),
            host_key.public_key(),
            &kh_path
        )
        .expect("check persisted known_hosts"),
        KnownHostStatus::Match
    );

    // 4. Wire rx_pty_output/tx_pty_input into a real vt-core VT Worker and send bytes + resize + signal.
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

    worker
        .bridge
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"ping-ssh\r\n")))
        .expect("try_send bytes");
    worker
        .bridge
        .tx_pty_input
        .try_send(PtyOutbound::Resize {
            cols: 120,
            rows: 40,
            pixel_w: 960,
            pixel_h: 640,
        })
        .expect("try_send resize");
    worker
        .bridge
        .tx_pty_input
        .try_send(PtyOutbound::Signal(PtySignal::Int))
        .expect("try_send signal");

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_echo = false;
    while Instant::now() < deadline {
        let text = worker.bridge.snapshot.lock().grid.plain_text();
        if text.contains("WELCOME-SSH") && text.contains("ECHO:ping-ssh") {
            saw_echo = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        saw_echo,
        "expected VT snapshot to contain SSH welcome and echoed input"
    );

    // Verify server observed PTY request, window change, and INT signal.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let o = obs.lock().await;
        if !o.window_changes.is_empty() && !o.signals.is_empty() {
            assert_eq!(o.pty_requests[0].0, "xterm-256color");
            assert_eq!(o.pty_requests[0].1, 80);
            assert_eq!(o.pty_requests[0].2, 24);
            assert_eq!(o.window_changes[0], (120, 40, 960, 640));
            assert_eq!(o.signals[0], "INT");
            break;
        }
        drop(o);
        assert!(
            Instant::now() < deadline,
            "timed out waiting for server resize/signal"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    worker.join();
    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn known_host_reconnects_silently_mismatch_hard_blocks_and_explicit_override_replaces_key() {
    let host_key_v1 = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key v1");
    let host_key_v2 = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key v2");
    let fp_v1 = pubkey_fingerprint(host_key_v1.public_key());
    let fp_v2 = pubkey_fingerprint(host_key_v2.public_key());

    // Bind a reusable loopback port so v1 and v2 share the exact `[host]:port` identity.
    let kh_path = temp_known_hosts_path("mismatch-flow");
    let obs = Arc::new(Mutex::new(ServerObservations::default()));
    let (addr, server_task_v1) = start_test_server(
        host_key_v1.clone(),
        TestSshServer {
            allowed_user: "alice".to_owned(),
            allowed_password: Some("pw".to_owned()),
            allowed_pubkey: None,
            ki_expected: None,
            obs: Arc::clone(&obs),
        },
    )
    .await;

    // Seed known_hosts with v1 key (simulating prior TOFU).
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key_v1.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    // 1. Connecting to v1 succeeds WITHOUT any AuthChallenge.
    let mut cfg = SshConnectConfig::new(
        HostId(11),
        addr.ip().to_string(),
        addr.port(),
        "alice",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    let mut s1 = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg.clone(), || {});
    let mut connected = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(500), s1.rx_events.recv()).await
            && matches!(
                ev,
                SshEvent::StateChanged {
                    state: TransportSessionState::Connected,
                    ..
                }
            )
        {
            connected = true;
            break;
        }
    }
    assert!(connected, "known host should connect without TOFU prompt");
    assert!(
        s1.rx_auth_challenges.try_recv().is_err(),
        "known host must not emit an AuthChallenge"
    );
    s1.handle.abort();
    server_task_v1.abort();

    // 2. Start a second server with rotated host_key_v2 on a new port seeded with v1.
    let (addr_v2, server_task_v2) = start_test_server(
        host_key_v2.clone(),
        TestSshServer {
            allowed_user: "alice".to_owned(),
            allowed_password: Some("pw".to_owned()),
            allowed_pubkey: None,
            ki_expected: None,
            obs: Arc::clone(&obs),
        },
    )
    .await;
    ssh_core::known_hosts::append_known_host(
        &addr_v2.ip().to_string(),
        addr_v2.port(),
        host_key_v1.public_key(),
        &kh_path,
    )
    .expect("seed v1 for addr_v2");

    let mut cfg_v2 = SshConnectConfig::new(
        HostId(12),
        addr_v2.ip().to_string(),
        addr_v2.port(),
        "alice",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg_v2.known_hosts_path = Some(kh_path.clone());

    // 2a. Mismatch + plain `AuthResponse::Accept` MUST STILL HARD-BLOCK!
    let mut s_plain_accept =
        spawn_ssh_session(&tokio::runtime::Handle::current(), cfg_v2.clone(), || {});
    let challenge = tokio::time::timeout(
        Duration::from_secs(5),
        s_plain_accept.rx_auth_challenges.recv(),
    )
    .await
    .expect("mismatch challenge timeout")
    .expect("mismatch challenge missing");
    assert_eq!(
        challenge.kind,
        AuthChallengeKind::HostKeyMismatch {
            expected: fp_v1.clone(),
            actual: fp_v2.clone(),
        }
    );
    challenge
        .reply
        .send(AuthResponse::Accept)
        .expect("send plain Accept");

    let mut saw_error = false;
    let mut saw_disconnected = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), s_plain_accept.rx_events.recv())
            .await
        {
            Ok(Some(SshEvent::Error { message, .. })) => {
                assert!(
                    message.contains("mismatch"),
                    "expected mismatch error, got: {message}"
                );
                saw_error = true;
            }
            Ok(Some(SshEvent::StateChanged {
                state: TransportSessionState::Disconnected,
                ..
            })) => {
                saw_disconnected = true;
                break;
            }
            Ok(Some(SshEvent::StateChanged {
                state: TransportSessionState::Connected,
                ..
            })) => {
                panic!("HostKeyMismatch must NOT connect on plain AuthResponse::Accept");
            }
            _ => {}
        }
    }
    assert!(
        saw_error && saw_disconnected,
        "expected hard-block error + disconnect"
    );
    // known_hosts must remain unchanged (still v1).
    assert_eq!(
        check_known_host(
            &addr_v2.ip().to_string(),
            addr_v2.port(),
            host_key_v1.public_key(),
            &kh_path
        )
        .expect("check unchanged"),
        KnownHostStatus::Match
    );

    // 2b. Mismatch + explicit `AuthResponse::ConfirmHostKeyOverride` replaces key and connects.
    let mut s_override = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg_v2, || {});
    let challenge =
        tokio::time::timeout(Duration::from_secs(5), s_override.rx_auth_challenges.recv())
            .await
            .expect("override challenge timeout")
            .expect("override challenge missing");
    assert!(matches!(
        challenge.kind,
        AuthChallengeKind::HostKeyMismatch { .. }
    ));
    challenge
        .reply
        .send(AuthResponse::ConfirmHostKeyOverride)
        .expect("send override");

    let mut connected_after_override = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(SshEvent::StateChanged {
            state: TransportSessionState::Connected,
            ..
        })) = tokio::time::timeout(Duration::from_millis(500), s_override.rx_events.recv()).await
        {
            connected_after_override = true;
            break;
        }
    }
    assert!(
        connected_after_override,
        "explicit ConfirmHostKeyOverride should replace host key and connect"
    );
    assert_eq!(
        check_known_host(
            &addr_v2.ip().to_string(),
            addr_v2.port(),
            host_key_v2.public_key(),
            &kh_path
        )
        .expect("check overwritten key"),
        KnownHostStatus::Match
    );

    s_override.handle.abort();
    server_task_v2.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_auth_challenge_oneshot_aborts_handshake_cleanly_without_leak() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let obs = Arc::new(Mutex::new(ServerObservations::default()));
    let (addr, server_task) = start_test_server(
        host_key,
        TestSshServer {
            allowed_user: "alice".to_owned(),
            allowed_password: Some("pw".to_owned()),
            allowed_pubkey: None,
            ki_expected: None,
            obs,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("dropped-oneshot");
    let mut cfg = SshConnectConfig::new(
        HostId(13),
        addr.ip().to_string(),
        addr.port(),
        "alice",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    let challenge = tokio::time::timeout(Duration::from_secs(5), session.rx_auth_challenges.recv())
        .await
        .expect("TOFU timeout")
        .expect("TOFU missing");
    // Drop the entire challenge (dropping its oneshot::Sender) without sending a reply.
    drop(challenge);

    let mut saw_cancel_error = false;
    let mut saw_disconnected = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), session.rx_events.recv()).await {
            Ok(Some(SshEvent::Error { message, .. })) => {
                assert!(
                    message.contains("cancelled"),
                    "expected handshake cancelled error, got: {message}"
                );
                saw_cancel_error = true;
            }
            Ok(Some(SshEvent::StateChanged {
                state: TransportSessionState::Disconnected,
                ..
            })) => {
                saw_disconnected = true;
                break;
            }
            Ok(None) => break,
            _ => {}
        }
    }
    assert!(
        saw_cancel_error && saw_disconnected,
        "dropping oneshot must cancel handshake and transition to Disconnected"
    );

    // Wait briefly and confirm the background Tokio task exited cleanly on its own.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !session.handle.is_finished() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        session.handle.is_finished(),
        "session task must terminate cleanly without leaking after dropped oneshot"
    );
    assert!(
        !kh_path.exists(),
        "aborted TOFU handshake must not create or write known_hosts"
    );

    server_task.abort();
}

async fn wait_connected(rx_events: &mut tokio::sync::mpsc::Receiver<SshEvent>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), rx_events.recv()).await {
            Ok(Some(SshEvent::StateChanged {
                state: TransportSessionState::Connected,
                ..
            })) => return,
            Ok(Some(SshEvent::Error { message, .. })) => {
                panic!("unexpected SSH session error before Connected: {message}");
            }
            _ => {}
        }
    }
    panic!("timed out waiting for TransportSessionState::Connected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_key_ed25519_encrypted_triggers_passphrase_challenge_and_authenticates() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("client key");
    let encrypted = client_key
        .encrypt(&mut rand::rng(), "my-passphrase")
        .expect("encrypt key");
    let pem = encrypted
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .expect("pem")
        .to_string();

    let (addr, server_task) = start_test_server(
        host_key.clone(),
        TestSshServer {
            allowed_user: "bob".to_owned(),
            allowed_password: None,
            allowed_pubkey: Some(client_key.public_key().clone()),
            ki_expected: None,
            obs: Arc::new(Mutex::new(ServerObservations::default())),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("ed25519-passphrase");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(21),
        addr.ip().to_string(),
        addr.port(),
        "bob",
        SshAuthMethod::PrivateKeyPem {
            pem,
            passphrase: None,
            key_label: "id_ed25519_prod".to_owned(),
            certificate_openssh: None,
        },
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});

    let challenge = tokio::time::timeout(Duration::from_secs(5), session.rx_auth_challenges.recv())
        .await
        .expect("passphrase challenge timeout")
        .expect("passphrase challenge missing");
    assert_eq!(
        challenge.kind,
        AuthChallengeKind::Passphrase {
            key_label: "id_ed25519_prod".to_owned(),
        }
    );
    challenge
        .reply
        .send(AuthResponse::Secret("my-passphrase".to_owned()))
        .expect("send passphrase");

    wait_connected(&mut session.rx_events).await;

    // Verify PTY I/O works after encrypted private-key auth.
    session
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"key-ok")))
        .expect("send bytes");
    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(200), session.rx_pty_output.recv()).await
        {
            received.extend_from_slice(&chunk);
            if String::from_utf8_lossy(&received).contains("ECHO:key-ok") {
                break;
            }
        }
    }
    assert!(
        String::from_utf8_lossy(&received).contains("ECHO:key-ok"),
        "expected echoed PTY bytes after encrypted Ed25519 auth"
    );

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_key_rsa_negotiates_sha2_and_authenticates() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let rsa_key =
        PrivateKey::random(&mut rand::rng(), Algorithm::Rsa { hash: None }).expect("rsa key");
    let pem = rsa_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .expect("rsa pem")
        .to_string();

    let (addr, server_task) = start_test_server(
        host_key.clone(),
        TestSshServer {
            allowed_user: "carol".to_owned(),
            allowed_password: None,
            allowed_pubkey: Some(rsa_key.public_key().clone()),
            ki_expected: None,
            obs: Arc::new(Mutex::new(ServerObservations::default())),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("rsa-key");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(22),
        addr.ip().to_string(),
        addr.port(),
        "carol",
        SshAuthMethod::PrivateKeyPem {
            pem,
            passphrase: None,
            key_label: "id_rsa".to_owned(),
            certificate_openssh: None,
        },
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    wait_connected(&mut session.rx_events).await;

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyboard_interactive_auth_bridges_prompts_via_auth_challenge() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, server_task) = start_test_server(
        host_key.clone(),
        TestSshServer {
            allowed_user: "dave".to_owned(),
            allowed_password: None,
            allowed_pubkey: None,
            ki_expected: Some(("OTP Code: ".to_owned(), "424242".to_owned())),
            obs: Arc::new(Mutex::new(ServerObservations::default())),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("keyboard-interactive");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(23),
        addr.ip().to_string(),
        addr.port(),
        "dave",
        SshAuthMethod::KeyboardInteractive,
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});

    let challenge = tokio::time::timeout(Duration::from_secs(5), session.rx_auth_challenges.recv())
        .await
        .expect("KI challenge timeout")
        .expect("KI challenge missing");
    match challenge.kind {
        AuthChallengeKind::KeyboardInteractive { ref prompt } => {
            assert!(
                prompt.contains("OTP Code:"),
                "expected OTP prompt, got: {prompt}"
            );
        }
        other => panic!("expected KeyboardInteractive challenge, got {other:?}"),
    }
    challenge
        .reply
        .send(AuthResponse::Secret("424242".to_owned()))
        .expect("send KI secret");

    wait_connected(&mut session.rx_events).await;

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_agent_auth_authenticates_against_in_process_agent_server() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let agent_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("agent key");

    // Start an in-process russh SSH agent server over loopback TCP.
    let agent_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind agent");
    let agent_addr = agent_listener.local_addr().expect("agent local_addr");
    let agent_stream = futures::stream::unfold(agent_listener, |listener| async move {
        let res = listener.accept().await.map(|(stream, _)| stream);
        Some((res, listener))
    });
    let agent_task = tokio::spawn(async move {
        let _ = russh::keys::agent::server::serve(Box::pin(agent_stream), ()).await;
    });

    // Load identity into our in-process SSH agent.
    {
        let stream = tokio::net::TcpStream::connect(agent_addr)
            .await
            .expect("connect agent to seed key");
        let mut client = russh::keys::agent::client::AgentClient::connect(stream);
        client
            .add_identity(&agent_key, &[])
            .await
            .expect("add identity to agent");
    }

    let (addr, server_task) = start_test_server(
        host_key.clone(),
        TestSshServer {
            allowed_user: "erin".to_owned(),
            allowed_password: None,
            allowed_pubkey: Some(agent_key.public_key().clone()),
            ki_expected: None,
            obs: Arc::new(Mutex::new(ServerObservations::default())),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("ssh-agent");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(24),
        addr.ip().to_string(),
        addr.port(),
        "erin",
        SshAuthMethod::Agent(AgentConnector::Tcp(agent_addr)),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    wait_connected(&mut session.rx_events).await;

    session.handle.abort();
    server_task.abort();
    agent_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_connected_session_handle_aborts_writer_task_and_closes_pty_input() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, server_task) = start_test_server(
        host_key.clone(),
        TestSshServer {
            allowed_user: "frank".to_owned(),
            allowed_password: Some("pw".to_owned()),
            allowed_pubkey: None,
            ki_expected: None,
            obs: Arc::new(Mutex::new(ServerObservations::default())),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("abort-writer");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(25),
        addr.ip().to_string(),
        addr.port(),
        "frank",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    wait_connected(&mut session.rx_events).await;
    assert!(!session.tx_pty_input.is_closed());

    // Dropping the handle while connected MUST abort the spawned writer_task immediately so
    // `rx_pty_input` is dropped and `tx_pty_input` closes with zero leaked tasks.
    drop(session.handle);
    tokio::time::timeout(Duration::from_secs(2), session.tx_pty_input.closed())
        .await
        .expect("writer_task must abort on SshSessionHandle drop and close tx_pty_input");

    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_host_key_is_rejected_without_challenge() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, server_task) = start_test_server(
        host_key.clone(),
        TestSshServer {
            allowed_user: "grace".to_owned(),
            allowed_password: Some("pw".to_owned()),
            allowed_pubkey: None,
            ki_expected: None,
            obs: Arc::new(Mutex::new(ServerObservations::default())),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("revoked-handshake");
    fs::create_dir_all(kh_path.parent().unwrap()).expect("mkdir");
    let host_ip = addr.ip().to_string();
    let host_pat = ssh_core::known_hosts::format_host_pattern(&host_ip, addr.port());
    fs::write(
        &kh_path,
        format!(
            "@revoked {host_pat} {}\n",
            host_key.public_key().to_openssh().expect("openssh")
        ),
    )
    .expect("write revoked known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(26),
        addr.ip().to_string(),
        addr.port(),
        "grace",
        SshAuthMethod::Password("pw".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});

    let mut saw_revoked_err = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), session.rx_events.recv()).await {
            Ok(Some(SshEvent::Error { message, .. })) => {
                if message.contains("revoked") {
                    saw_revoked_err = true;
                }
            }
            Ok(Some(SshEvent::StateChanged {
                state: TransportSessionState::Disconnected,
                ..
            })) => break,
            Ok(Some(SshEvent::StateChanged {
                state: TransportSessionState::Connected,
                ..
            })) => panic!("revoked host key must never connect"),
            _ => {}
        }
    }
    assert!(saw_revoked_err, "expected revoked host key error event");
    assert!(
        session.rx_auth_challenges.try_recv().is_err(),
        "revoked host key must not issue an AuthChallenge"
    );

    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[test]
fn ssh_secret_types_redact_credentials_in_debug_output() {
    let pw_secret = "super-secret-password-999";
    let pem_secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nTOPSECRETKEYMATERIAL";
    let pass_secret = "ultra-secret-passphrase-777";
    let resp_secret = "totp-secret-123456";

    let auth_pw = SshAuthMethod::Password(pw_secret.to_owned());
    let dbg_pw = format!("{auth_pw:?}");
    assert!(
        !dbg_pw.contains(pw_secret),
        "Password leaked in Debug: {dbg_pw}"
    );

    let auth_pem = SshAuthMethod::PrivateKeyPem {
        pem: pem_secret.to_owned(),
        passphrase: Some(pass_secret.to_owned()),
        key_label: "id_ed25519".to_owned(),
        certificate_openssh: None,
    };
    let dbg_pem = format!("{auth_pem:?}");
    assert!(
        !dbg_pem.contains(pem_secret),
        "PEM leaked in Debug: {dbg_pem}"
    );
    assert!(
        !dbg_pem.contains(pass_secret),
        "PEM passphrase leaked in Debug: {dbg_pem}"
    );
    assert!(dbg_pem.contains("id_ed25519"));

    let auth_file = SshAuthMethod::PrivateKeyFile {
        path: PathBuf::from("/keys/id_ed25519"),
        passphrase: Some(pass_secret.to_owned()),
        certificate_path: None,
    };
    let dbg_file = format!("{auth_file:?}");
    assert!(
        !dbg_file.contains(pass_secret),
        "file passphrase leaked in Debug: {dbg_file}"
    );

    let cfg = SshConnectConfig::new(HostId(1), "example.com", 22, "ops", auth_pw);
    let dbg_cfg = format!("{cfg:?}");
    assert!(
        !dbg_cfg.contains(pw_secret),
        "SshConnectConfig leaked password in Debug: {dbg_cfg}"
    );

    let resp = AuthResponse::Secret(resp_secret.to_owned());
    let dbg_resp = format!("{resp:?}");
    assert!(
        !dbg_resp.contains(resp_secret),
        "AuthResponse::Secret leaked in Debug: {dbg_resp}"
    );
}
