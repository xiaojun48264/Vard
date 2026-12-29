use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use app_kernel::HostId;
use bytes::Bytes;
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{
    AgentConnector, AuthChallengeKind, AuthResponse, SessionPool, SshAuthMethod, SshConnectConfig,
    SshEvent, TransportSessionState, known_hosts::pubkey_fingerprint, spawn_ssh_session,
};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, oneshot};
use vt_core::PtyOutbound;

static FA_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = FA_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vard-forward-agent-{}-{id}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Default)]
struct ForwardAgentServerObs {
    agent_request_received: AtomicBool,
    received_inputs: Mutex<Vec<String>>,
}

type QueryAndSignResult = Result<(Vec<PublicKey>, bool), String>;
type QueryAndSignReply = Arc<Mutex<Option<oneshot::Sender<QueryAndSignResult>>>>;

struct SignSequenceResult {
    pubkeys: Vec<PublicKey>,
    sign_results: Vec<Result<Vec<u8>, String>>,
    identities_after: bool,
}

type SignSequenceReply = Arc<Mutex<Option<oneshot::Sender<Result<SignSequenceResult, String>>>>>;

enum ServerAgentAction {
    /// On shell_request, open an agent channel back to the client, list identities, sign a payload,
    /// and report `(identities, signed_ok)` over `tx`.
    QueryAndSign {
        payload: Vec<u8>,
        tx: QueryAndSignReply,
    },
    /// Open an agent channel, list identities, then run each payload through `sign_request`
    /// sequentially (collecting per-payload success/failure), then list identities again to prove
    /// the forwarded agent channel stayed healthy.
    SignSequence {
        payloads: Vec<Vec<u8>>,
        tx: SignSequenceReply,
    },
    /// Attempt an unsolicited `channel_open_agent()` on shell_request and report whether the client
    /// rejected it (`Ok(false)` = rejected, `Ok(true)` = accepted).
    AttemptUnsolicitedOpen {
        tx: Arc<Mutex<Option<oneshot::Sender<bool>>>>,
    },
    /// Open an agent channel and keep it open until `drop_signal` fires (to verify clean teardown).
    HoldAgentChannelOpen {
        opened_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        closed_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    },
    /// Do nothing with agent channels (used for auto_tmux_session initial command seam test).
    None,
}

#[derive(Clone)]
struct ForwardAgentTestServer {
    allowed_user: String,
    allowed_password: String,
    obs: Arc<ForwardAgentServerObs>,
    action: Arc<ServerAgentAction>,
    shell_ready: Arc<Notify>,
    pty_channel: Option<ChannelId>,
}

impl russh::server::Server for ForwardAgentTestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for ForwardAgentTestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.allowed_user && password == self.allowed_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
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
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_channel = Some(channel);
        session.channel_success(channel)?;
        Ok(())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.obs
            .agent_request_received
            .store(true, Ordering::SeqCst);
        session.channel_success(channel)?;
        Ok(true)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"FA-SHELL-READY\r\n".to_vec())?;
        self.shell_ready.notify_waiters();

        let handle = session.handle();
        let action = Arc::clone(&self.action);
        tokio::spawn(async move {
            match action.as_ref() {
                ServerAgentAction::QueryAndSign { payload, tx } => {
                    let result = async {
                        let agent_ch = handle
                            .channel_open_agent()
                            .await
                            .map_err(|e| format!("channel_open_agent failed: {e}"))?;
                        let mut client = AgentClient::connect(agent_ch.into_stream());
                        let identities = client
                            .request_identities()
                            .await
                            .map_err(|e| format!("request_identities failed: {e}"))?;
                        let mut pubkeys = Vec::new();
                        let mut signed_ok = false;
                        for id in identities {
                            let pk = match &id {
                                AgentIdentity::PublicKey { key, .. } => key.clone(),
                                AgentIdentity::Certificate { certificate, .. } => {
                                    PublicKey::new(certificate.public_key().clone(), "")
                                }
                            };
                            if !signed_ok {
                                let signed = client
                                    .sign_request(&id, None, payload.clone())
                                    .await
                                    .map_err(|e| format!("sign_request failed: {e}"))?;
                                signed_ok =
                                    signed.len() > payload.len() && signed.starts_with(payload);
                            }
                            pubkeys.push(pk);
                        }
                        Ok((pubkeys, signed_ok))
                    }
                    .await;
                    if let Some(sender) = tx.lock().await.take() {
                        let _ = sender.send(result);
                    }
                }
                ServerAgentAction::SignSequence { payloads, tx } => {
                    let result: Result<SignSequenceResult, String> = async {
                        let agent_ch = handle
                            .channel_open_agent()
                            .await
                            .map_err(|e| format!("channel_open_agent failed: {e}"))?;
                        let mut client = AgentClient::connect(agent_ch.into_stream());
                        let identities = client
                            .request_identities()
                            .await
                            .map_err(|e| format!("request_identities failed: {e}"))?;
                        let mut pubkeys = Vec::new();
                        let first_identity = identities.first().cloned();
                        for id in &identities {
                            let pk = match id {
                                AgentIdentity::PublicKey { key, .. } => key.clone(),
                                AgentIdentity::Certificate { certificate, .. } => {
                                    PublicKey::new(certificate.public_key().clone(), "")
                                }
                            };
                            pubkeys.push(pk);
                        }
                        let mut sign_results = Vec::new();
                        for payload in payloads {
                            match &first_identity {
                                Some(id) => {
                                    match client.sign_request(id, None, payload.clone()).await {
                                        Ok(signed) => {
                                            if signed.len() > payload.len()
                                                && signed.starts_with(payload)
                                            {
                                                sign_results.push(Ok(signed));
                                            } else {
                                                sign_results
                                                    .push(Err("malformed signature".to_owned()));
                                            }
                                        }
                                        Err(err) => sign_results.push(Err(err.to_string())),
                                    }
                                }
                                None => sign_results.push(Err("no identities".to_owned())),
                            }
                        }
                        let identities_after = client.request_identities().await.is_ok();
                        Ok(SignSequenceResult {
                            pubkeys,
                            sign_results,
                            identities_after,
                        })
                    }
                    .await;
                    if let Some(sender) = tx.lock().await.take() {
                        let _ = sender.send(result);
                    }
                }
                ServerAgentAction::AttemptUnsolicitedOpen { tx } => {
                    let accepted = handle.channel_open_agent().await.is_ok();
                    if let Some(sender) = tx.lock().await.take() {
                        let _ = sender.send(accepted);
                    }
                }
                ServerAgentAction::HoldAgentChannelOpen {
                    opened_tx,
                    closed_tx,
                } => {
                    if let Ok(mut agent_ch) = handle.channel_open_agent().await {
                        if let Some(tx) = opened_tx.lock().await.take() {
                            let _ = tx.send(());
                        }
                        while agent_ch.wait().await.is_some() {}
                        if let Some(tx) = closed_tx.lock().await.take() {
                            let _ = tx.send(());
                        }
                    }
                }
                ServerAgentAction::None => {}
            }
        });
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.pty_channel == Some(channel) {
            let text = String::from_utf8_lossy(data).into_owned();
            self.obs.received_inputs.lock().await.push(text);
            session.data(channel, data.to_vec())?;
        }
        Ok(())
    }
}

async fn start_server(
    host_key: PrivateKey,
    server: ForwardAgentTestServer,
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

async fn start_in_process_agent(key: &PrivateKey) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind agent");
    let addr = listener.local_addr().expect("agent local_addr");
    let stream = futures::stream::unfold(listener, |l| async move {
        let res = l.accept().await.map(|(s, _)| s);
        Some((res, l))
    });
    let task = tokio::spawn(async move {
        let _ = russh::keys::agent::server::serve(Box::pin(stream), ()).await;
    });

    let conn = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect agent");
    let mut client = AgentClient::connect(conn);
    client
        .add_identity(key, &[])
        .await
        .expect("seed identity in local agent");
    (addr, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_agent_enabled_requests_agent_and_proxies_sign_request_over_session_pool() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let agent_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("agent key");
    let (agent_addr, agent_task) = start_in_process_agent(&agent_key).await;

    let obs = Arc::new(ForwardAgentServerObs::default());
    let (res_tx, res_rx) = oneshot::channel();
    let (addr, server_task) = start_server(
        host_key.clone(),
        ForwardAgentTestServer {
            allowed_user: "ops".to_owned(),
            allowed_password: "secret".to_owned(),
            obs: Arc::clone(&obs),
            action: Arc::new(ServerAgentAction::QueryAndSign {
                payload: b"vard-agent-forward-challenge".to_vec(),
                tx: Arc::new(Mutex::new(Some(res_tx))),
            }),
            shell_ready: Arc::new(Notify::new()),
            pty_channel: None,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("enabled-pool");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(3801),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    cfg.forward_agent = true;
    cfg.forward_agent_connector = AgentConnector::Tcp(agent_addr);

    let (pool, mut feed) = SessionPool::new(|| {});
    let responder = tokio::spawn(async move {
        let mut sign_prompts = 0usize;
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            match ch.kind {
                AuthChallengeKind::HostKeyTofu { .. } => {
                    let _ = ch.reply.send(AuthResponse::Accept);
                }
                AuthChallengeKind::AgentSignRequest {
                    key_fingerprint, ..
                } => {
                    assert!(
                        key_fingerprint.starts_with("SHA256:"),
                        "forwarded-agent sign prompt must include key fingerprint"
                    );
                    sign_prompts += 1;
                    let _ = ch.reply.send(AuthResponse::Accept);
                }
                other => panic!("unexpected challenge kind: {other:?}"),
            }
        }
        sign_prompts
    });
    let mut pty = pool
        .open_pty(&cfg)
        .await
        .expect("open pooled PTY with forward_agent");

    let (pubkeys, signed_ok) = tokio::time::timeout(Duration::from_secs(5), res_rx)
        .await
        .expect("agent forward response timeout")
        .expect("agent forward channel dropped")
        .expect("agent forwarding query+sign should succeed");

    assert!(
        obs.agent_request_received.load(Ordering::SeqCst),
        "server must receive auth-agent-req@openssh.com when forward_agent = true"
    );
    assert!(
        pubkeys.iter().any(|pk| pk == agent_key.public_key()),
        "forwarded agent must expose local agent identity"
    );
    assert!(
        signed_ok,
        "forwarded agent signature must verify with the local agent public key"
    );

    pty.handle.abort();
    pool.disconnect_all().await;
    drop(pool);
    let prompts = tokio::time::timeout(Duration::from_secs(2), responder)
        .await
        .expect("challenge responder timeout")
        .expect("challenge responder panicked");
    assert_eq!(
        prompts, 1,
        "interactive ForwardAgent signing must prompt exactly once for one sign request"
    );
    server_task.abort();
    agent_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_agent_sign_request_pauses_for_approval_then_honors_once_and_session_approval() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let agent_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("agent key");
    let expected_fingerprint = pubkey_fingerprint(agent_key.public_key());
    let (agent_addr, agent_task) = start_in_process_agent(&agent_key).await;

    let obs = Arc::new(ForwardAgentServerObs::default());
    let (res_tx, mut res_rx) = oneshot::channel();
    let (addr, server_task) = start_server(
        host_key.clone(),
        ForwardAgentTestServer {
            allowed_user: "ops".to_owned(),
            allowed_password: "secret".to_owned(),
            obs: Arc::clone(&obs),
            action: Arc::new(ServerAgentAction::SignSequence {
                payloads: vec![
                    b"first-payload".to_vec(),
                    b"second-payload".to_vec(),
                    b"third-payload".to_vec(),
                ],
                tx: Arc::new(Mutex::new(Some(res_tx))),
            }),
            shell_ready: Arc::new(Notify::new()),
            pty_channel: None,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("sign-pause");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(3811),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    cfg.forward_agent = true;
    cfg.forward_agent_connector = AgentConnector::Tcp(agent_addr);

    let (pool, mut feed) = SessionPool::new(|| {});
    let mut pty = pool
        .open_pty(&cfg)
        .await
        .expect("open pooled PTY with forward_agent");

    // 1. First sign request must pause until the user explicitly approves it once.
    let first = tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
        .await
        .expect("first sign challenge timeout")
        .expect("challenge queue closed");
    let AuthChallengeKind::AgentSignRequest {
        key_fingerprint,
        key_comment,
    } = first.kind
    else {
        panic!("expected AgentSignRequest, got {:?}", first.kind);
    };
    assert_eq!(key_fingerprint, expected_fingerprint);
    assert!(key_comment.is_none() || key_comment.as_deref() == Some(""));
    assert!(
        tokio::time::timeout(Duration::from_millis(120), &mut res_rx)
            .await
            .is_err(),
        "remote sign request must remain paused until the user replies"
    );
    first
        .reply
        .send(AuthResponse::Accept)
        .expect("send approve-once reply");

    // 2. Second sign request must prompt again; choose approve-for-session.
    let second = tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
        .await
        .expect("second sign challenge timeout")
        .expect("challenge queue closed");
    assert!(matches!(
        second.kind,
        AuthChallengeKind::AgentSignRequest { .. }
    ));
    second
        .reply
        .send(AuthResponse::ApproveSession)
        .expect("send approve-session reply");

    // 3. Third sign request is auto-approved by the session-scoped grant (no prompt).
    let result = tokio::time::timeout(Duration::from_secs(5), res_rx)
        .await
        .expect("sign sequence timeout")
        .expect("sign sequence channel dropped")
        .expect("sign sequence failed");
    assert!(
        feed.rx_auth_challenges.try_recv().is_err(),
        "session approval must skip prompting for subsequent sign requests"
    );
    assert_eq!(result.sign_results.len(), 3);
    for (idx, res) in result.sign_results.iter().enumerate() {
        assert!(res.is_ok(), "sign request #{idx} should succeed: {res:?}");
    }
    assert!(result.identities_after, "agent channel must stay usable");
    assert!(result.pubkeys.contains(agent_key.public_key()));

    pty.handle.abort();
    pool.disconnect_all().await;
    server_task.abort();
    agent_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_agent_sign_request_rejection_returns_failure_without_teardown() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let agent_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("agent key");
    let (agent_addr, agent_task) = start_in_process_agent(&agent_key).await;

    let obs = Arc::new(ForwardAgentServerObs::default());
    let (res_tx, res_rx) = oneshot::channel();
    let (addr, server_task) = start_server(
        host_key.clone(),
        ForwardAgentTestServer {
            allowed_user: "ops".to_owned(),
            allowed_password: "secret".to_owned(),
            obs: Arc::clone(&obs),
            action: Arc::new(ServerAgentAction::SignSequence {
                payloads: vec![b"rejected-payload".to_vec(), b"approved-payload".to_vec()],
                tx: Arc::new(Mutex::new(Some(res_tx))),
            }),
            shell_ready: Arc::new(Notify::new()),
            pty_channel: None,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("sign-reject");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(3812),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    cfg.forward_agent = true;
    cfg.forward_agent_connector = AgentConnector::Tcp(agent_addr);

    let (pool, mut feed) = SessionPool::new(|| {});
    let mut pty = pool
        .open_pty(&cfg)
        .await
        .expect("open pooled PTY with forward_agent");

    // Reject the first sign request; the proxy must answer SSH_AGENT_FAILURE only.
    let first = tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
        .await
        .expect("reject challenge timeout")
        .expect("challenge queue closed");
    assert!(matches!(
        first.kind,
        AuthChallengeKind::AgentSignRequest { .. }
    ));
    first
        .reply
        .send(AuthResponse::Reject)
        .expect("send reject reply");

    // A later sign request on the same agent channel still prompts and can be approved.
    let second = tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
        .await
        .expect("second challenge timeout")
        .expect("challenge queue closed");
    assert!(matches!(
        second.kind,
        AuthChallengeKind::AgentSignRequest { .. }
    ));
    second
        .reply
        .send(AuthResponse::Accept)
        .expect("send approve reply");

    let result = tokio::time::timeout(Duration::from_secs(5), res_rx)
        .await
        .expect("sign sequence timeout")
        .expect("sign sequence channel dropped")
        .expect("sign sequence failed");
    assert!(
        result.sign_results[0].is_err(),
        "rejected sign request must return an agent failure to the remote"
    );
    assert!(
        result.sign_results[1].is_ok(),
        "subsequent approved sign request must still succeed after rejection"
    );
    assert!(
        result.identities_after,
        "forwarded agent channel must remain usable after rejection"
    );

    // The Transport Session and its PTY Channel must remain fully alive after rejection.
    assert_eq!(pool.active_session_count(), 1);
    let alive = pty
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"still-alive\r")));
    assert!(alive.is_ok(), "PTY input channel must remain open");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_echo = false;
    while tokio::time::Instant::now() < deadline {
        if obs
            .received_inputs
            .lock()
            .await
            .iter()
            .any(|s| s.contains("still-alive"))
        {
            saw_echo = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        saw_echo,
        "Transport Session must stay alive after sign rejection"
    );

    pty.handle.abort();
    pool.disconnect_all().await;
    server_task.abort();
    agent_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_agent_sign_request_timeout_rejects_without_teardown() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let agent_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("agent key");
    let (agent_addr, agent_task) = start_in_process_agent(&agent_key).await;

    let obs = Arc::new(ForwardAgentServerObs::default());
    let (res_tx, res_rx) = oneshot::channel();
    let (addr, server_task) = start_server(
        host_key.clone(),
        ForwardAgentTestServer {
            allowed_user: "ops".to_owned(),
            allowed_password: "secret".to_owned(),
            obs: Arc::clone(&obs),
            action: Arc::new(ServerAgentAction::SignSequence {
                payloads: vec![b"unanswered-payload".to_vec()],
                tx: Arc::new(Mutex::new(Some(res_tx))),
            }),
            shell_ready: Arc::new(Notify::new()),
            pty_channel: None,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("sign-timeout");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(3813),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    cfg.forward_agent = true;
    cfg.forward_agent_connector = AgentConnector::Tcp(agent_addr);
    cfg.forward_agent_confirm_timeout = Duration::from_millis(150);

    let (pool, mut feed) = SessionPool::new(|| {});
    let mut pty = pool
        .open_pty(&cfg)
        .await
        .expect("open pooled PTY with forward_agent");

    let challenge = tokio::time::timeout(Duration::from_secs(5), feed.rx_auth_challenges.recv())
        .await
        .expect("timeout challenge")
        .expect("challenge queue closed");
    assert!(matches!(
        challenge.kind,
        AuthChallengeKind::AgentSignRequest { .. }
    ));
    // Intentionally never answer the prompt: the bounded timeout must fail closed.
    let result = tokio::time::timeout(Duration::from_secs(5), res_rx)
        .await
        .expect("sign sequence timeout")
        .expect("sign sequence channel dropped")
        .expect("sign sequence failed");
    assert!(
        result.sign_results[0].is_err(),
        "unanswered sign confirmation must time out into agent failure"
    );
    assert!(
        result.identities_after,
        "forwarded agent channel must stay usable after confirmation timeout"
    );
    assert_eq!(pool.active_session_count(), 1);

    drop(challenge.reply);
    pty.handle.abort();
    pool.disconnect_all().await;
    server_task.abort();
    agent_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_agent_disabled_never_requests_and_rejects_unsolicited_server_agent_channel() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let obs = Arc::new(ForwardAgentServerObs::default());
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let (addr, server_task) = start_server(
        host_key.clone(),
        ForwardAgentTestServer {
            allowed_user: "ops".to_owned(),
            allowed_password: "secret".to_owned(),
            obs: Arc::clone(&obs),
            action: Arc::new(ServerAgentAction::AttemptUnsolicitedOpen {
                tx: Arc::new(Mutex::new(Some(accepted_tx))),
            }),
            shell_ready: Arc::new(Notify::new()),
            pty_channel: None,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("disabled-reject");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(3802),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    assert!(
        !cfg.forward_agent,
        "forward_agent must default to false for least-privilege security"
    );

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(SshEvent::StateChanged {
            state: TransportSessionState::Connected,
            ..
        })) = tokio::time::timeout(Duration::from_millis(250), session.rx_events.recv()).await
        {
            break;
        }
    }

    let accepted = tokio::time::timeout(Duration::from_secs(5), accepted_rx)
        .await
        .expect("unsolicited agent open result timeout")
        .expect("unsolicited channel dropped");
    assert!(
        !obs.agent_request_received.load(Ordering::SeqCst),
        "auth-agent-req@openssh.com must NEVER be sent when forward_agent = false"
    );
    assert!(
        !accepted,
        "client MUST explicitly reject unsolicited auth-agent@openssh.com when forward_agent = false"
    );

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_agent_proxy_cancels_cleanly_on_session_teardown() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let agent_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("agent key");
    let (agent_addr, agent_task) = start_in_process_agent(&agent_key).await;

    let obs = Arc::new(ForwardAgentServerObs::default());
    let (opened_tx, opened_rx) = oneshot::channel();
    let (closed_tx, closed_rx) = oneshot::channel();
    let (addr, server_task) = start_server(
        host_key.clone(),
        ForwardAgentTestServer {
            allowed_user: "ops".to_owned(),
            allowed_password: "secret".to_owned(),
            obs: Arc::clone(&obs),
            action: Arc::new(ServerAgentAction::HoldAgentChannelOpen {
                opened_tx: Arc::new(Mutex::new(Some(opened_tx))),
                closed_tx: Arc::new(Mutex::new(Some(closed_tx))),
            }),
            shell_ready: Arc::new(Notify::new()),
            pty_channel: None,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("teardown");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(3803),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    cfg.forward_agent = true;
    cfg.forward_agent_connector = AgentConnector::Tcp(agent_addr);

    let (pool, _feed) = SessionPool::new(|| {});
    let mut pty = pool
        .open_pty(&cfg)
        .await
        .expect("open pooled PTY for teardown test");

    tokio::time::timeout(Duration::from_secs(5), opened_rx)
        .await
        .expect("agent channel open timeout")
        .expect("opened_tx dropped");

    pty.handle.abort();
    pool.disconnect_all().await;

    tokio::time::timeout(Duration::from_secs(5), closed_rx)
        .await
        .expect("forwarded agent channel must close promptly on session teardown")
        .expect("closed_tx dropped");

    server_task.abort();
    agent_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_tmux_session_executes_on_newly_opened_pooled_pty_channel() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let obs = Arc::new(ForwardAgentServerObs::default());
    let (addr, server_task) = start_server(
        host_key.clone(),
        ForwardAgentTestServer {
            allowed_user: "ops".to_owned(),
            allowed_password: "secret".to_owned(),
            obs: Arc::clone(&obs),
            action: Arc::new(ServerAgentAction::None),
            shell_ready: Arc::new(Notify::new()),
            pty_channel: None,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("auto-tmux-new");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(3804),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());
    cfg.auto_tmux_session = Some("ops-main".to_owned());

    let (pool, _feed) = SessionPool::new(|| {});
    let mut pending = pool.spawn_open_pty(&tokio::runtime::Handle::current(), cfg);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_tmux = false;
    while tokio::time::Instant::now() < deadline {
        if obs
            .received_inputs
            .lock()
            .await
            .iter()
            .any(|s| s.contains("tmux attach -t 'ops-main' || tmux new -s 'ops-main'"))
        {
            saw_tmux = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_tmux,
        "newly opened pooled PTY channel must run auto_tmux_session attach command"
    );

    pending.handle.abort();
    pool.disconnect_all().await;
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}
