use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::HostId;
use bytes::Bytes;
use data_encoding::BASE64;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{
    AuthChallengeKind, AuthResponse, ProxyConfig, ProxySecret, SessionPool, SshAuthMethod,
    SshConnectConfig, SshEvent, TransportSessionState, spawn_ssh_session,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vt_core::PtyOutbound;

static PROXY_KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir_for(name: &str) -> PathBuf {
    let id = PROXY_KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vard-proxy-test-{}-{id}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[derive(Clone)]
struct ProxyEchoSshServer {
    allowed_user: String,
    allowed_password: String,
}

impl russh::server::Server for ProxyEchoSshServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for ProxyEchoSshServer {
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
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"PROXY_SSH_READY\r\n".as_slice())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut echoed = b"echo:".to_vec();
        echoed.extend_from_slice(data);
        session.data(channel, Bytes::from(echoed))?;
        Ok(())
    }
}

async fn start_ssh_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("gen host key");
    let config = Arc::new(russh::server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ssh server");
    let addr = listener.local_addr().expect("ssh addr");
    let mut server = ProxyEchoSshServer {
        allowed_user: "ops".to_owned(),
        allowed_password: "secret".to_owned(),
    };
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    (addr, task)
}

async fn start_http_connect_proxy(
    required_auth: Option<(String, String)>,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http proxy");
    let addr = listener.local_addr().expect("http proxy addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let task = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let required_auth = required_auth.clone();
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while let Ok(1) = client.read(&mut b).await {
                    req.push(b[0]);
                    if req.ends_with(b"\r\n\r\n") || req.len() > 8192 {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&req);
                let mut lines = text.lines();
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                if method != "CONNECT" || target.is_empty() {
                    let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    return;
                }
                if let Some((user, pass)) = required_auth {
                    let expected = format!(
                        "Basic {}",
                        BASE64.encode(format!("{user}:{pass}").as_bytes())
                    );
                    let auth_ok = lines.any(|line| {
                        line.split_once(':').is_some_and(|(k, v)| {
                            k.eq_ignore_ascii_case("Proxy-Authorization") && v.trim() == expected
                        })
                    });
                    if !auth_ok {
                        let _ = client
                            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                            .await;
                        return;
                    }
                }
                match TcpStream::connect(target).await {
                    Ok(mut upstream) => {
                        hits.fetch_add(1, Ordering::Relaxed);
                        if client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await
                            .is_ok()
                        {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        }
                    }
                    Err(_) => {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    }
                }
            });
        }
    });

    (addr, hits, task)
}

async fn start_socks5_proxy(
    required_auth: Option<(String, String)>,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind socks5 proxy");
    let addr = listener.local_addr().expect("socks5 proxy addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let task = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let required_auth = required_auth.clone();
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if client.read_exact(&mut head).await.is_err() || head[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(head[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if let Some((exp_u, exp_p)) = required_auth {
                    if !methods.contains(&0x02) {
                        let _ = client.write_all(&[0x05, 0xFF]).await;
                        return;
                    }
                    if client.write_all(&[0x05, 0x02]).await.is_err() {
                        return;
                    }
                    let mut auth_head = [0u8; 2];
                    if client.read_exact(&mut auth_head).await.is_err() || auth_head[0] != 0x01 {
                        return;
                    }
                    let mut ubuf = vec![0u8; usize::from(auth_head[1])];
                    if client.read_exact(&mut ubuf).await.is_err() {
                        return;
                    }
                    let mut plen = [0u8; 1];
                    if client.read_exact(&mut plen).await.is_err() {
                        return;
                    }
                    let mut pbuf = vec![0u8; usize::from(plen[0])];
                    if client.read_exact(&mut pbuf).await.is_err() {
                        return;
                    }
                    if ubuf == exp_u.as_bytes() && pbuf == exp_p.as_bytes() {
                        if client.write_all(&[0x01, 0x00]).await.is_err() {
                            return;
                        }
                    } else {
                        let _ = client.write_all(&[0x01, 0x01]).await;
                        return;
                    }
                } else {
                    if !methods.contains(&0x00) {
                        let _ = client.write_all(&[0x05, 0xFF]).await;
                        return;
                    }
                    if client.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                }

                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
                    return;
                }
                let host = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; usize::from(len[0])];
                        if client.read_exact(&mut dom).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&dom).into_owned()
                    }
                    0x04 => {
                        let mut ip = [0u8; 16];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(ip).to_string()
                    }
                    _ => return,
                };
                let mut port_bytes = [0u8; 2];
                if client.read_exact(&mut port_bytes).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port_bytes);

                match TcpStream::connect((host.as_str(), port)).await {
                    Ok(mut upstream) => {
                        hits.fetch_add(1, Ordering::Relaxed);
                        let reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
                        if client.write_all(&reply).await.is_ok() {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        }
                    }
                    Err(_) => {
                        let _ = client
                            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                    }
                }
            });
        }
    });

    (addr, hits, task)
}

async fn verify_ssh_roundtrip(config: SshConnectConfig) -> Result<(), String> {
    let mut ch = spawn_ssh_session(&tokio::runtime::Handle::current(), config, || {});
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut connected = false;
    let mut got_ready = false;
    let mut sent_ping = false;
    let mut got_echo = false;
    let mut output_acc = String::new();

    while Instant::now() < deadline && !got_echo {
        tokio::select! {
            Some(challenge) = ch.rx_auth_challenges.recv() => {
                match challenge.kind {
                    AuthChallengeKind::HostKeyTofu { .. } => {
                        let _ = challenge.reply.send(AuthResponse::Accept);
                    }
                    other => {
                        ch.handle.abort();
                        return Err(format!("unexpected challenge: {other:?}"));
                    }
                }
            }
            Some(ev) = ch.rx_events.recv() => {
                match ev {
                    SshEvent::StateChanged { state: TransportSessionState::Connected, .. } => {
                        connected = true;
                    }
                    SshEvent::Error { message, .. } => {
                        ch.handle.abort();
                        return Err(message);
                    }
                    _ => {}
                }
            }
            Some(bytes) = ch.rx_pty_output.recv() => {
                output_acc.push_str(&String::from_utf8_lossy(&bytes));
                if !got_ready && output_acc.contains("PROXY_SSH_READY") {
                    got_ready = true;
                }
                if got_ready && !sent_ping {
                    sent_ping = true;
                    let _ = ch.tx_pty_input.send(PtyOutbound::Bytes(Bytes::from_static(b"hello_proxy"))).await;
                }
                if output_acc.contains("echo:hello_proxy") {
                    got_echo = true;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }

    ch.handle.abort();
    if connected && got_echo {
        Ok(())
    } else {
        Err(format!(
            "timed out waiting for SSH roundtrip (connected={connected}, output={output_acc:?})"
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_session_connects_over_http_connect_proxy_with_and_without_basic_auth() {
    let (ssh_addr, ssh_task) = start_ssh_server().await;
    let dir = temp_dir_for("http-proxy");

    // 1. No-auth HTTP CONNECT proxy.
    let (proxy_addr, hits, proxy_task) = start_http_connect_proxy(None).await;
    let mut cfg = SshConnectConfig::new(
        HostId(1),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(dir.join("known_hosts"));
    cfg.proxy = Some(ProxyConfig::HttpConnect {
        host: proxy_addr.ip().to_string(),
        port: proxy_addr.port(),
        username: None,
        password: None,
    });
    verify_ssh_roundtrip(cfg)
        .await
        .expect("SSH over HTTP CONNECT proxy without auth must succeed");
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    proxy_task.abort();

    // 2. Authenticated HTTP CONNECT proxy (valid credentials succeed; wrong password fails cleanly).
    let (auth_proxy_addr, auth_hits, auth_proxy_task) =
        start_http_connect_proxy(Some(("proxyuser".to_owned(), "proxypass".to_owned()))).await;

    let mut cfg_ok = SshConnectConfig::new(
        HostId(2),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_ok.known_hosts_path = Some(dir.join("known_hosts"));
    cfg_ok.proxy = Some(ProxyConfig::HttpConnect {
        host: auth_proxy_addr.ip().to_string(),
        port: auth_proxy_addr.port(),
        username: Some("proxyuser".to_owned()),
        password: Some(ProxySecret::new("proxypass")),
    });
    verify_ssh_roundtrip(cfg_ok)
        .await
        .expect("SSH over authenticated HTTP CONNECT proxy must succeed");
    assert_eq!(auth_hits.load(Ordering::Relaxed), 1);

    let mut cfg_bad = SshConnectConfig::new(
        HostId(3),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_bad.known_hosts_path = Some(dir.join("known_hosts"));
    cfg_bad.proxy = Some(ProxyConfig::HttpConnect {
        host: auth_proxy_addr.ip().to_string(),
        port: auth_proxy_addr.port(),
        username: Some("proxyuser".to_owned()),
        password: Some(ProxySecret::new("wrongpass")),
    });
    let err = verify_ssh_roundtrip(cfg_bad)
        .await
        .expect_err("wrong HTTP proxy password must fail with 407");
    assert!(err.contains("407"), "expected 407 error, got: {err}");
    assert!(
        !err.contains("wrongpass"),
        "error message must never leak proxy password: {err}"
    );

    auth_proxy_task.abort();
    ssh_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_session_connects_over_socks5_proxy_with_and_without_auth_and_pools_by_proxy() {
    let (ssh_addr, ssh_task) = start_ssh_server().await;
    let dir = temp_dir_for("socks5-proxy");

    // 1. No-auth SOCKS5 proxy via SessionPool.
    let (proxy_addr, hits, proxy_task) = start_socks5_proxy(None).await;
    let (pool, mut feed) = SessionPool::new(|| {});

    let mut cfg = SshConnectConfig::new(
        HostId(10),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(dir.join("known_hosts"));
    cfg.proxy = Some(ProxyConfig::Socks5 {
        host: proxy_addr.ip().to_string(),
        port: proxy_addr.port(),
        username: None,
        password: None,
    });

    let tofu_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let mut pty = pool
        .open_pty(&cfg)
        .await
        .expect("SessionPool over no-auth SOCKS5 proxy must succeed");
    let first_chunk = tokio::time::timeout(Duration::from_secs(5), pty.rx_pty_output.recv())
        .await
        .expect("timeout")
        .expect("pty bytes");
    assert!(String::from_utf8_lossy(&first_chunk).contains("PROXY_SSH_READY"));
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    pool.disconnect_all().await;
    tofu_task.abort();
    proxy_task.abort();

    // 2. Username/password authenticated SOCKS5 proxy.
    let (auth_proxy_addr, auth_hits, auth_proxy_task) =
        start_socks5_proxy(Some(("socksuser".to_owned(), "sockspass".to_owned()))).await;

    let mut cfg_ok = SshConnectConfig::new(
        HostId(11),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_ok.known_hosts_path = Some(dir.join("known_hosts"));
    cfg_ok.proxy = Some(ProxyConfig::Socks5 {
        host: auth_proxy_addr.ip().to_string(),
        port: auth_proxy_addr.port(),
        username: Some("socksuser".to_owned()),
        password: Some(ProxySecret::new("sockspass")),
    });
    verify_ssh_roundtrip(cfg_ok)
        .await
        .expect("SSH over authenticated SOCKS5 proxy must succeed");
    assert_eq!(auth_hits.load(Ordering::Relaxed), 1);

    let mut cfg_bad = SshConnectConfig::new(
        HostId(12),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_bad.known_hosts_path = Some(dir.join("known_hosts"));
    cfg_bad.proxy = Some(ProxyConfig::Socks5 {
        host: auth_proxy_addr.ip().to_string(),
        port: auth_proxy_addr.port(),
        username: Some("socksuser".to_owned()),
        password: Some(ProxySecret::new("badpass")),
    });
    let err = verify_ssh_roundtrip(cfg_bad)
        .await
        .expect_err("wrong SOCKS5 password must be rejected");
    assert!(err.contains("authentication rejected"), "got: {err}");
    assert!(!err.contains("badpass"));

    auth_proxy_task.abort();
    ssh_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_session_connects_over_proxy_command_stdio_and_terminates_child_on_disconnect() {
    let python = ["python3", "python"].into_iter().find(|bin| {
        std::process::Command::new(bin)
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    let Some(python_bin) = python else {
        panic!("python3 or python is required to run ProxyCommand stdio relay seam test");
    };

    let (ssh_addr, ssh_task) = start_ssh_server().await;
    let dir = temp_dir_for("proxy-command");
    let marker_file = dir.join("args.txt");
    let script_path = dir.join("relay.py");
    let script = r#"
import socket, sys, threading

marker, host, port, user = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
with open(marker, "w", encoding="utf-8") as f:
    f.write(f"{host}|{port}|{user}")

sock = socket.create_connection((host, port))
stdin = sys.stdin.buffer
stdout = sys.stdout.buffer

def pump_in():
    try:
        while True:
            data = stdin.read1(4096) if hasattr(stdin, "read1") else stdin.read(4096)
            if not data:
                break
            sock.sendall(data)
    except Exception:
        pass
    finally:
        try:
            sock.shutdown(socket.SHUT_WR)
        except Exception:
            pass

t = threading.Thread(target=pump_in, daemon=True)
t.start()
try:
    while True:
        data = sock.recv(4096)
        if not data:
            break
        stdout.write(data)
        stdout.flush()
except Exception:
    pass
finally:
    sock.close()
"#;
    fs::write(&script_path, script).expect("write relay.py");

    let cmd = format!(
        r#"{python_bin} -u "{}" "{}" %h %p %r"#,
        script_path.display(),
        marker_file.display()
    );

    let mut cfg = SshConnectConfig::new(
        HostId(20),
        ssh_addr.ip().to_string(),
        ssh_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(dir.join("known_hosts"));
    cfg.proxy = Some(ProxyConfig::ProxyCommand { command: cmd });

    verify_ssh_roundtrip(cfg)
        .await
        .expect("SSH over ProxyCommand stdio relay must succeed");

    let recorded = fs::read_to_string(&marker_file).expect("marker written by ProxyCommand");
    assert_eq!(
        recorded,
        format!("{}|{}|ops", ssh_addr.ip(), ssh_addr.port()),
        "ProxyCommand must expand %h, %p, and %r accurately"
    );

    // Also verify `ProxyCommandStream` kills its child immediately on drop.
    let sleeper_cmd = format!(r#"{python_bin} -c "import time; time.sleep(30)""#);
    let stream = ssh_core::proxy::ProxyCommandStream::spawn(&sleeper_cmd, "127.0.0.1", 22, "ops")
        .expect("spawn sleeper ProxyCommand");
    let pid = stream.child_id().expect("child pid");
    drop(stream);
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Signal zero checks whether the process still exists without sending it a signal.
    #[cfg(unix)]
    {
        let check = std::process::Command::new(python_bin)
            .args([
                "-c",
                "import os, sys\ntry: os.kill(int(sys.argv[1]), 0)\nexcept ProcessLookupError: sys.exit(0)\nsys.exit(1)",
                &pid.to_string(),
            ])
            .status()
            .expect("check child process");
        assert!(check.success(), "ProxyCommand child pid {pid} still exists");
    }
    #[cfg(windows)]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .expect("tasklist");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.contains(&pid.to_string()),
            "ProxyCommand child pid {pid} should be terminated on drop, got: {text}"
        );
    }

    ssh_task.abort();
    let _ = fs::remove_dir_all(&dir);
}
