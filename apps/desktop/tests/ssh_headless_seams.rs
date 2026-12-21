use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{Environment, HostId};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use ssh_core::{SshAuthMethod, SshConnectConfig};
use tokio::net::TcpListener;
use vard_desktop::auth_dialog::AUTH_DIALOG_PANEL_KEY;
use vard_desktop::{DesktopApp, SshLaunchConfig, on_key, view};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path() -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-headless-ssh-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

#[derive(Clone)]
struct HeadlessSshServer;

impl russh::server::Server for HeadlessSshServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        Self
    }
}

impl russh::server::Handler for HeadlessSshServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "demo" && password == "pw" {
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
        session.data(channel, b"WELCOME-HEADLESS-SSH\r\n".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut out = b"SSH-ECHO:".to_vec();
        out.extend_from_slice(data);
        session.data(channel, out)?;
        Ok(())
    }
}

#[test]
fn headless_ssh_renders_tofu_dialog_within_bounds_accepts_and_echoes_over_real_ssh2() {
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("server runtime");

    let (addr, server_task) = server_rt.block_on(async {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
        let cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let mut srv = HeadlessSshServer;
        let task = tokio::spawn(async move {
            let _ = srv.run_on_socket(cfg, &listener).await;
        });
        (addr, task)
    });

    let kh_path = temp_known_hosts_path();
    let mut connect = SshConnectConfig::new(
        HostId(1),
        addr.ip().to_string(),
        addr.port(),
        "demo",
        SshAuthMethod::Password("pw".to_owned()),
    );
    connect.known_hosts_path = Some(kh_path.clone());

    let app = DesktopApp::new_ssh(SshLaunchConfig {
        host_label: format!("demo@{addr}"),
        environment: Environment::Staging,
        connect,
    });

    let win_w = 960.0;
    let win_h = 620.0;
    let mut rt = Runtime::new(app, view, (win_w, win_h), Env::new(true, 1.0));
    rt.on_key = Some(on_key);

    // 1. Wait for the HostKeyTofu modal dialog to open and render within window bounds.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut t = 0.0;
    let mut saw_dialog = false;
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;
        if rt.state.app_state.auth_dialog.is_open()
            && let Some((rect, _)) = rt.presented(AUTH_DIALOG_PANEL_KEY)
        {
            let [x, y, w, h] = rect;
            assert!(
                x >= -0.5 && y >= -0.5 && x + w <= win_w + 0.5 && y + h <= win_h + 0.5,
                "AuthChallenge dialog overflowed window: rect={rect:?}, window=({win_w}, {win_h})"
            );
            assert!(w > 0.0 && h > 0.0);
            saw_dialog = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_dialog,
        "expected HostKeyTofu AuthChallenge modal dialog to render in Rune headless mode"
    );

    // 2. Press Enter to accept TOFU via Rune's on_key handler.
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    rt.frame(t);
    assert!(
        !rt.state.app_state.auth_dialog.is_open(),
        "accepting TOFU should close the modal dialog"
    );

    // 3. Wait for real SSH2 welcome banner to render in VT snapshot.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_welcome = false;
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;
        if rt
            .state
            .app_state
            .focused_terminal()
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("WELCOME-HEADLESS-SSH")
        {
            saw_welcome = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_welcome,
        "expected real SSH2 shell banner to arrive after TOFU acceptance"
    );

    // 4. Send keystrokes through Rune headless input and confirm real SSH2 round-trip echo.
    for ch in ["o", "k"] {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_owned()),
            mods: Mods::NONE,
        });
    }
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_echo = false;
    while Instant::now() < deadline {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 1.0 / 60.0;
        if rt
            .state
            .app_state
            .focused_terminal()
            .unwrap()
            .snapshot()
            .grid
            .plain_text()
            .contains("SSH-ECHO:o")
        {
            saw_echo = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_echo,
        "expected keystrokes typed in Rune headless window to round-trip over real SSH2"
    );

    drop(rt);
    server_task.abort();
    server_rt.shutdown_background();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}
