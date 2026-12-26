use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use app_kernel::HostId;
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{
    AgentConnector, SessionPool, SshAuthMethod, SshConnectConfig, SshEvent, TransportSessionState,
    spawn_ssh_session,
};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, oneshot};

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

enum ServerAgentAction {
    /// On shell_request, open an agent channel back to the client, list identities, sign a payload,
    /// and report `(identities, signed_ok)` over `tx`.
    QueryAndSign {
        payload: Vec<u8>,
        tx: QueryAndSignReply,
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

    let (pool, _feed) = SessionPool::new(|| {});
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
