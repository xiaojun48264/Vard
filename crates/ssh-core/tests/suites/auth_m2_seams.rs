use std::borrow::Cow;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use app_kernel::HostId;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Response, Server as _, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use ssh_core::totp::{TotpAlgorithm, TotpAuthMode, TotpConfig, TotpSecret};
use ssh_core::{
    AuthChallengeKind, AuthResponse, SshAuthMethod, SshConnectConfig, SshEvent,
    TransportSessionState, spawn_ssh_session,
};
use tokio::net::TcpListener;

static KH_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = KH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-auth-m2-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join("known_hosts")
}

/// Official RFC 6238 Appendix B test vectors (independent spec truth).
#[test]
fn totp_matches_rfc6238_appendix_b_test_vectors_for_sha1_sha256_sha512() {
    // RFC 6238 Appendix B test secrets:
    // SHA-1:   "12345678901234567890" (20 bytes)
    // SHA-256: "12345678901234567890123456789012" (32 bytes)
    // SHA-512: "1234567890123456789012345678901234567890123456789012345678901234" (64 bytes)
    let sha1_cfg = TotpConfig {
        secret: TotpSecret::from_bytes(b"12345678901234567890".to_vec()),
        digits: 8,
        period_secs: 30,
        algorithm: TotpAlgorithm::Sha1,
    };
    let sha256_cfg = TotpConfig {
        secret: TotpSecret::from_bytes(b"12345678901234567890123456789012".to_vec()),
        digits: 8,
        period_secs: 30,
        algorithm: TotpAlgorithm::Sha256,
    };
    let sha512_cfg = TotpConfig {
        secret: TotpSecret::from_bytes(
            b"1234567890123456789012345678901234567890123456789012345678901234".to_vec(),
        ),
        digits: 8,
        period_secs: 30,
        algorithm: TotpAlgorithm::Sha512,
    };

    let cases: &[(u64, &str, &str, &str)] = &[
        (59, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];

    for &(timestamp, exp_sha1, exp_sha256, exp_sha512) in cases {
        assert_eq!(
            sha1_cfg.generate_at(timestamp).expect("sha1 totp"),
            exp_sha1,
            "SHA-1 mismatch at t={timestamp}"
        );
        assert_eq!(
            sha256_cfg.generate_at(timestamp).expect("sha256 totp"),
            exp_sha256,
            "SHA-256 mismatch at t={timestamp}"
        );
        assert_eq!(
            sha512_cfg.generate_at(timestamp).expect("sha512 totp"),
            exp_sha512,
            "SHA-512 mismatch at t={timestamp}"
        );
    }
}

#[test]
fn totp_parses_base32_with_spaces_lowercase_padding_and_redacts_debug() {
    // Base32("12345678901234567890") = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    let raw_secret = "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq====";
    let secret = TotpSecret::from_base32(raw_secret).expect("valid base32");
    let cfg = TotpConfig::new_sha1_6digit(secret);
    // RFC 6238 t=59 => 94287082 -> 6-digit suffix "287082"
    assert_eq!(cfg.generate_at(59).expect("6-digit totp"), "287082");

    let dbg = format!("{cfg:?}");
    assert!(
        !dbg.contains("gezd") && !dbg.contains("GEZD") && !dbg.contains("1234567890"),
        "TotpConfig Debug must redact secret: {dbg}"
    );
    assert!(dbg.contains("redacted"), "expected redacted marker: {dbg}");

    assert!(TotpSecret::from_base32("!!!invalid!!!").is_err());
    assert!(TotpSecret::from_base32("   ").is_err());
}

#[derive(Clone)]
struct TotpTestServer {
    allowed_user: String,
    require_password_first: Option<String>,
    expected_code: String,
}

impl russh::server::Server for TotpTestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for TotpTestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.allowed_user && self.require_password_first.as_deref() == Some(password) {
            let mut next = MethodSet::empty();
            next.push(MethodKind::KeyboardInteractive);
            Ok(Auth::Reject {
                proceed_with_methods: Some(next),
                partial_success: true,
            })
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
        if user != self.allowed_user {
            return Ok(Auth::reject());
        }
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("TOTP Verification"),
                instructions: Cow::Borrowed("Enter 6-digit authenticator code"),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Verification code: "), false)]),
            }),
            Some(mut responses) => {
                let first = responses
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).into_owned());
                if first.as_deref() == Some(self.expected_code.as_str()) {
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
        session.data(channel, b"TOTP-AUTH-OK\r\n".to_vec())?;
        Ok(())
    }
}

async fn start_totp_server(
    host_key: PrivateKey,
    server: TotpTestServer,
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

async fn wait_connected(rx_events: &mut tokio::sync::mpsc::Receiver<SshEvent>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), rx_events.recv()).await {
            Ok(Some(SshEvent::StateChanged {
                state: TransportSessionState::Connected,
                ..
            })) => return,
            Ok(Some(SshEvent::Error { message, .. })) => {
                panic!("unexpected SSH error before Connected: {message}");
            }
            _ => {}
        }
    }
    panic!("timed out waiting for Connected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_auto_mode_authenticates_without_user_challenge_and_supports_mfa_partial_success() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let secret = TotpSecret::from_base32("JBSWY3DPEHPK3PXP").expect("base32 secret");
    // Use a large period (3600s) so the live code never rolls over mid-test.
    let totp_cfg = TotpConfig {
        secret,
        digits: 6,
        period_secs: 3600,
        algorithm: TotpAlgorithm::Sha1,
    };
    let expected_code = totp_cfg.generate_now().expect("live totp");

    let (addr, server_task) = start_totp_server(
        host_key.clone(),
        TotpTestServer {
            allowed_user: "ops".to_owned(),
            require_password_first: Some("first-factor-pw".to_owned()),
            expected_code,
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("totp-auto-mfa");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(50),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("first-factor-pw".to_owned()),
    );
    cfg.second_factor = Some(TotpAuthMode::Auto(totp_cfg));
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    wait_connected(&mut session.rx_events).await;
    assert!(
        session.rx_auth_challenges.try_recv().is_err(),
        "Auto TOTP mode should not prompt interactively"
    );

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn totp_interactive_mode_bridges_auth_challenge_totp_oneshot() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let (addr, server_task) = start_totp_server(
        host_key.clone(),
        TotpTestServer {
            allowed_user: "ops".to_owned(),
            require_password_first: None,
            expected_code: "654321".to_owned(),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("totp-interactive");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut cfg = SshConnectConfig::new(
        HostId(51),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Totp(TotpAuthMode::Interactive),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});

    let challenge = tokio::time::timeout(Duration::from_secs(5), session.rx_auth_challenges.recv())
        .await
        .expect("timed out waiting for Totp challenge")
        .expect("challenge channel closed");
    assert_eq!(challenge.host_id, HostId(51));
    assert_eq!(challenge.kind, AuthChallengeKind::Totp);
    challenge
        .reply
        .send(AuthResponse::Secret("654321".to_owned()))
        .expect("send TOTP response");

    wait_connected(&mut session.rx_events).await;

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[derive(Clone)]
struct Fido2TestServer {
    allowed_user: String,
    allowed_pubkey: russh::keys::PublicKey,
    verified_sk_count: Arc<AtomicU64>,
}

impl russh::server::Server for Fido2TestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for Fido2TestServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.allowed_user
            && key.public_key.key_data() == self.allowed_pubkey.key_data()
            && *key.algorithm == Algorithm::SkEd25519
        {
            self.verified_sk_count.fetch_add(1, Ordering::SeqCst);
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
        session.data(channel, b"FIDO2-SK-OK\r\n".to_vec())?;
        Ok(())
    }
}

async fn start_fido2_server(
    host_key: PrivateKey,
    server: Fido2TestServer,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fido2_sk_ed25519_signs_openssh_u2f_assertion_and_authenticates_against_russh_server() {
    use ssh_core::fido2::{Fido2AuthConfig, SoftwareSkEd25519Authenticator};

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let backing_key =
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("backing ed25519 key");
    let auth_dev = Arc::new(
        SoftwareSkEd25519Authenticator::new(backing_key, "ssh:", "YubiKey-5C")
            .expect("sk authenticator"),
    );
    let sk_pubkey = auth_dev.public_key().clone();
    assert_eq!(sk_pubkey.algorithm(), Algorithm::SkEd25519);

    let verified_count = Arc::new(AtomicU64::new(0));
    let (addr, server_task) = start_fido2_server(
        host_key.clone(),
        Fido2TestServer {
            allowed_user: "fido-ops".to_owned(),
            allowed_pubkey: sk_pubkey.clone(),
            verified_sk_count: Arc::clone(&verified_count),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("fido2-sk-ed25519");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let fido_cfg = Fido2AuthConfig::new(sk_pubkey, auth_dev.clone()).expect("fido config");
    let mut cfg = SshConnectConfig::new(
        HostId(52),
        addr.ip().to_string(),
        addr.port(),
        "fido-ops",
        SshAuthMethod::Fido2(fido_cfg),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    wait_connected(&mut session.rx_events).await;
    assert_eq!(verified_count.load(Ordering::SeqCst), 1);
    assert_eq!(auth_dev.sign_counter(), 1);

    let welcome = tokio::time::timeout(Duration::from_secs(3), session.rx_pty_output.recv())
        .await
        .expect("welcome timeout")
        .expect("welcome bytes");
    assert!(String::from_utf8_lossy(&welcome).contains("FIDO2-SK-OK"));

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fido2_pin_and_touch_challenges_bridge_oneshot_and_redact_pin_debug() {
    use ssh_core::fido2::{Fido2AuthConfig, Fido2Pin, SoftwareSkEd25519Authenticator};

    let pin_val = Fido2Pin::new("987654");
    let pin_dbg = format!("{pin_val:?}");
    assert!(
        !pin_dbg.contains("987654"),
        "Fido2Pin Debug must redact: {pin_dbg}"
    );
    assert!(pin_dbg.contains("redacted"));

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let backing_key =
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("backing ed25519 key");
    let auth_dev = Arc::new(
        SoftwareSkEd25519Authenticator::new(backing_key, "ssh:prod", "SoloKey-Pro")
            .expect("sk authenticator")
            .with_required_pin(pin_val)
            .with_touch_prompt(true),
    );
    let sk_pubkey = auth_dev.public_key().clone();

    let verified_count = Arc::new(AtomicU64::new(0));
    let (addr, server_task) = start_fido2_server(
        host_key.clone(),
        Fido2TestServer {
            allowed_user: "fido-pin".to_owned(),
            allowed_pubkey: sk_pubkey.clone(),
            verified_sk_count: Arc::clone(&verified_count),
        },
    )
    .await;

    let kh_path = temp_known_hosts_path("fido2-pin-touch");
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    let mut fido_cfg = Fido2AuthConfig::new(sk_pubkey.clone(), auth_dev.clone()).expect("cfg");
    fido_cfg.user_verification_required = true;
    let cfg_dbg = format!("{fido_cfg:?}");
    assert!(!cfg_dbg.contains("987654"));

    let mut cfg = SshConnectConfig::new(
        HostId(53),
        addr.ip().to_string(),
        addr.port(),
        "fido-pin",
        SshAuthMethod::Fido2(fido_cfg.clone()),
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    // 1. Happy path: PIN challenge -> Touch prompt -> Connected.
    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg.clone(), || {});
    let pin_challenge =
        tokio::time::timeout(Duration::from_secs(5), session.rx_auth_challenges.recv())
            .await
            .expect("PIN challenge timeout")
            .expect("PIN challenge missing");
    assert_eq!(pin_challenge.host_id, HostId(53));
    assert!(matches!(
        pin_challenge.kind,
        AuthChallengeKind::Fido2Pin { ref device_label } if device_label.contains("SoloKey-Pro")
    ));
    pin_challenge
        .reply
        .send(AuthResponse::Secret("987654".to_owned()))
        .expect("reply PIN");

    let touch_challenge =
        tokio::time::timeout(Duration::from_secs(5), session.rx_auth_challenges.recv())
            .await
            .expect("touch challenge timeout")
            .expect("touch challenge missing");
    assert!(matches!(
        touch_challenge.kind,
        AuthChallengeKind::Fido2Touch {
            ref device_label,
            ref application,
        } if device_label.contains("SoloKey-Pro") && application == "ssh:prod"
    ));
    touch_challenge
        .reply
        .send(AuthResponse::Accept)
        .expect("confirm touch");

    wait_connected(&mut session.rx_events).await;
    assert_eq!(verified_count.load(Ordering::SeqCst), 1);
    session.handle.abort();

    // 2. Dropping PIN oneshot aborts handshake cleanly without leaking task.
    let mut cancelled_session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    let pin_challenge = tokio::time::timeout(
        Duration::from_secs(5),
        cancelled_session.rx_auth_challenges.recv(),
    )
    .await
    .expect("PIN challenge timeout")
    .expect("PIN challenge missing");
    drop(pin_challenge);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !cancelled_session.handle.is_finished() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        cancelled_session.handle.is_finished(),
        "dropped FIDO2 PIN oneshot must terminate handshake task cleanly"
    );

    server_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fido2_sk_key_handle_file_authenticates_and_touch_cancel_aborts_pending_assertion() {
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::private::{KeypairData, SkEd25519 as SkPrivEd25519};
    use russh::keys::ssh_key::public::KeyData;
    use ssh_core::fido2::{
        Fido2Assertion, Fido2Authenticator, Fido2SignRequest, SSH_SK_USER_PRESENCE_REQD,
        SoftwareSkEd25519Authenticator,
    };
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;

    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let backing_key =
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("backing ed25519 key");
    let auth_dev = Arc::new(
        SoftwareSkEd25519Authenticator::new(backing_key, "ssh:corp", "YubiKey-5-NFC")
            .expect("sk authenticator")
            .with_touch_prompt(true),
    );
    let sk_pubkey = auth_dev.public_key().clone();
    let KeyData::SkEd25519(sk_pub_inner) = sk_pubkey.key_data() else {
        panic!("expected SkEd25519");
    };

    // Write a genuine OpenSSH `sk-ssh-ed25519@openssh.com` private key handle file to temp dir.
    let sk_priv = SkPrivEd25519::new(
        sk_pub_inner.clone(),
        SSH_SK_USER_PRESENCE_REQD,
        vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42],
    )
    .expect("sk private key handle");
    let sk_key_file_priv = PrivateKey::new(KeypairData::SkEd25519(sk_priv), "ops@yubikey")
        .expect("wrap sk private key");
    let kh_path = temp_known_hosts_path("fido2-file-handle");
    let dir = kh_path.parent().unwrap();
    fs::create_dir_all(dir).expect("create dir");
    let sk_key_path = dir.join("id_ed25519_sk");
    let pem = sk_key_file_priv
        .to_openssh(LineEnding::LF)
        .expect("encode sk pem");
    fs::write(&sk_key_path, pem.as_bytes()).expect("write sk key file");

    let verified_count = Arc::new(AtomicU64::new(0));
    let (addr, server_task) = start_fido2_server(
        host_key.clone(),
        Fido2TestServer {
            allowed_user: "sk-file-ops".to_owned(),
            allowed_pubkey: sk_pubkey.clone(),
            verified_sk_count: Arc::clone(&verified_count),
        },
    )
    .await;
    ssh_core::known_hosts::append_known_host(
        &addr.ip().to_string(),
        addr.port(),
        host_key.public_key(),
        &kh_path,
    )
    .expect("seed known_hosts");

    // 1. Happy path via `SshAuthMethod::Fido2File` reading the OpenSSH `sk-*` key handle file.
    let mut cfg = SshConnectConfig::new(
        HostId(54),
        addr.ip().to_string(),
        addr.port(),
        "sk-file-ops",
        SshAuthMethod::Fido2File {
            path: sk_key_path.clone(),
            passphrase: None,
            certificate_path: None,
            application_override: None,
            user_verification_required: false,
            authenticator: Some(auth_dev.clone()),
        },
    );
    cfg.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    let touch = tokio::time::timeout(Duration::from_secs(5), session.rx_auth_challenges.recv())
        .await
        .expect("touch timeout")
        .expect("touch challenge");
    assert!(matches!(
        touch.kind,
        AuthChallengeKind::Fido2Touch {
            ref device_label,
            ref application,
        } if device_label == "YubiKey-5-NFC" && application == "ssh:corp"
    ));
    touch
        .reply
        .send(AuthResponse::Accept)
        .expect("accept touch");
    wait_connected(&mut session.rx_events).await;
    assert_eq!(verified_count.load(Ordering::SeqCst), 1);
    session.handle.abort();

    // 2. OS-managed pending hardware prompt: rejecting Fido2Touch invokes `cancel_pending()` cleanly!
    struct BlockingOsAuthenticator {
        cancelled: Arc<AtomicBool>,
    }
    impl Fido2Authenticator for BlockingOsAuthenticator {
        fn label(&self) -> &str {
            "Mock-Win-WebAuthn"
        }
        fn requires_touch_prompt(&self) -> bool {
            true
        }
        fn manages_os_prompt(&self) -> bool {
            true
        }
        fn cancel_pending(&self) {
            self.cancelled.store(true, Ordering::SeqCst);
        }
        fn sign_assertion(
            &self,
            _request: Fido2SignRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Fido2Assertion, ssh_core::SshError>> + Send + '_>>
        {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Err(ssh_core::SshError::HandshakeCancelled)
            })
        }
    }

    let cancelled_flag = Arc::new(AtomicBool::new(false));
    let mut cancel_cfg = SshConnectConfig::new(
        HostId(55),
        addr.ip().to_string(),
        addr.port(),
        "sk-file-ops",
        SshAuthMethod::Fido2File {
            path: sk_key_path,
            passphrase: None,
            certificate_path: None,
            application_override: None,
            user_verification_required: false,
            authenticator: Some(Arc::new(BlockingOsAuthenticator {
                cancelled: Arc::clone(&cancelled_flag),
            })),
        },
    );
    cancel_cfg.known_hosts_path = Some(kh_path.clone());

    let mut cancel_session =
        spawn_ssh_session(&tokio::runtime::Handle::current(), cancel_cfg, || {});
    let touch2 = tokio::time::timeout(
        Duration::from_secs(5),
        cancel_session.rx_auth_challenges.recv(),
    )
    .await
    .expect("os touch timeout")
    .expect("os touch challenge");
    assert!(matches!(
        touch2.kind,
        AuthChallengeKind::Fido2Touch { ref device_label, .. } if device_label == "Mock-Win-WebAuthn"
    ));
    touch2
        .reply
        .send(AuthResponse::Reject)
        .expect("cancel touch");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !cancel_session.handle.is_finished() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        cancelled_flag.load(Ordering::SeqCst),
        "cancelling Fido2Touch modal must invoke authenticator.cancel_pending()"
    );
    assert!(
        cancel_session.handle.is_finished(),
        "cancelled FIDO2 handshake task must terminate promptly"
    );

    server_task.abort();
    let _ = fs::remove_dir_all(dir);
}
