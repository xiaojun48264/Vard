//! In-process `russh::server` seam tests for OpenSSH short-lived user certificates (`*-cert.pub`):
//! - CA-signed Ed25519 certificate authentication (`authenticate_openssh_cert`)
//! - Automatic OpenSSH `<identity_file>-cert.pub` sibling discovery
//! - Explicit `certificate_path` override
//! - Expired certificate actionable diagnostics
//! - FIDO2 `sk-ssh-ed25519@openssh.com` certificate authentication (`authenticate_certificate_with`)
//! - `list_local_ssh_keys` attaching sibling certificate metadata without duplicating `*-cert.pub`

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use app_kernel::{HostId, SshCertValidity};
use bytes::Bytes;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::certificate::{Builder as CertBuilder, CertType};
use russh::keys::{Algorithm, Certificate, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use ssh_core::{
    Fido2AuthConfig, SoftwareSkEd25519Authenticator, SshAuthMethod, SshConnectConfig, SshEvent,
    TransportSessionState, current_epoch_secs, list_local_ssh_keys, spawn_ssh_session,
};
use tokio::net::TcpListener;
use vt_core::PtyOutbound;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vard-cert-seam-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[derive(Clone)]
struct CertOnlySshServer {
    trusted_ca: PublicKey,
    accepted_certs: Arc<AtomicU64>,
}

impl server::Server for CertOnlySshServer {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for CertOnlySshServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _public_key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        // Explicitly reject raw public keys so tests prove certificate auth ran.
        Ok(Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
            partial_success: false,
        })
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<Auth, Self::Error> {
        let now = current_epoch_secs();
        let trusted_ca_matches = certificate.signature_key() == self.trusted_ca.key_data();
        let is_user_cert = certificate.cert_type() == CertType::User;
        let principal_ok = certificate.valid_principals().iter().any(|p| p == user);
        let time_ok = now >= certificate.valid_after() && now < certificate.valid_before();

        if trusted_ca_matches && is_user_cert && principal_ok && time_ok {
            self.accepted_certs.fetch_add(1, Ordering::SeqCst);
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
                partial_success: false,
            })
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
        _modes: &[(russh::Pty, u32)],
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
        session.data(channel, Bytes::from_static(b"CERT-SHELL-READY\r\n"))?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut reply = b"CERT-ECHO:".to_vec();
        reply.extend_from_slice(data);
        session.data(channel, Bytes::from(reply))?;
        Ok(())
    }
}

async fn start_cert_server(
    host_key: PrivateKey,
    handler: CertOnlySshServer,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        methods: MethodSet::from(&[MethodKind::PublicKey][..]),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let task = tokio::spawn(async move {
        let mut srv = handler;
        while let Ok((socket, peer)) = listener.accept().await {
            let cfg = Arc::clone(&config);
            let h = server::Server::new_client(&mut srv, Some(peer));
            tokio::spawn(async move {
                let _ = server::run_stream(cfg, socket, h).await;
            });
        }
    });
    (addr, task)
}

fn sign_user_cert(
    ca_key: &PrivateKey,
    user_pubkey: &PublicKey,
    key_id: &str,
    principals: &[&str],
    valid_after: u64,
    valid_before: u64,
) -> Certificate {
    let mut builder = CertBuilder::new_with_random_nonce(
        &mut rand::rng(),
        user_pubkey,
        valid_after,
        valid_before,
    )
    .expect("cert builder");
    builder.serial(7).expect("serial");
    builder.key_id(key_id).expect("key_id");
    builder.cert_type(CertType::User).expect("cert_type");
    for p in principals {
        builder.valid_principal(*p).expect("principal");
    }
    builder.sign(ca_key).expect("sign cert")
}

async fn wait_connected(rx: &mut tokio::sync::mpsc::Receiver<SshEvent>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(250), rx.recv()).await {
            Ok(Some(SshEvent::StateChanged {
                state: TransportSessionState::Connected,
                ..
            })) => return,
            Ok(Some(SshEvent::Error { message, .. })) => {
                panic!("unexpected SSH error while connecting: {message}");
            }
            Ok(None) => panic!("SSH event channel closed before Connected"),
            _ => {}
        }
    }
    panic!("timed out waiting for SSH Connected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openssh_user_cert_authenticates_via_auto_discovery_and_explicit_override() {
    let dir = temp_test_dir("valid");
    let kh_path = dir.join("known_hosts");
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let ca_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("ca key");
    let user_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("user key");

    let now = current_epoch_secs();
    let cert = sign_user_cert(
        &ca_key,
        user_key.public_key(),
        "alice-prod-8h",
        &["alice", "ops"],
        now.saturating_sub(60),
        now + 8 * 3600,
    );

    let key_path = dir.join("id_ed25519");
    let pub_path = dir.join("id_ed25519.pub");
    let sibling_cert_path = dir.join("id_ed25519-cert.pub");
    fs::write(
        &key_path,
        user_key.to_openssh(LineEnding::LF).expect("pem").as_bytes(),
    )
    .expect("write key");
    fs::write(
        &pub_path,
        format!("{}\n", user_key.public_key().to_openssh().expect("pub")),
    )
    .expect("write pub");
    fs::write(
        &sibling_cert_path,
        format!("{}\n", cert.to_openssh().expect("cert openssh")),
    )
    .expect("write sibling cert");

    // Verify `list_local_ssh_keys` attaches sibling cert metadata and does NOT list `-cert.pub` as a separate key.
    let discovered = list_local_ssh_keys(&dir, &[]);
    assert_eq!(discovered.len(), 1);
    let cert_info = discovered[0]
        .certificate
        .as_ref()
        .expect("sibling certificate metadata attached");
    assert_eq!(cert_info.key_id, "alice-prod-8h");
    assert_eq!(cert_info.principals, vec!["alice", "ops"]);
    assert!(matches!(
        cert_info.validity,
        SshCertValidity::ExpiringSoon { .. }
    ));

    let accepted_certs = Arc::new(AtomicU64::new(0));
    let (addr, server_task) = start_cert_server(
        host_key.clone(),
        CertOnlySshServer {
            trusted_ca: ca_key.public_key().clone(),
            accepted_certs: Arc::clone(&accepted_certs),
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

    // 1. Auto-discovery (`certificate_path: None`) finds `<identity_file>-cert.pub` automatically.
    let mut cfg_auto = SshConnectConfig::new(
        HostId(71),
        addr.ip().to_string(),
        addr.port(),
        "alice",
        SshAuthMethod::PrivateKeyFile {
            path: key_path.clone(),
            passphrase: None,
            certificate_path: None,
        },
    );
    cfg_auto.known_hosts_path = Some(kh_path.clone());

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg_auto, || {});
    wait_connected(&mut session.rx_events).await;
    assert_eq!(accepted_certs.load(Ordering::SeqCst), 1);

    session
        .tx_pty_input
        .try_send(PtyOutbound::Bytes(Bytes::from_static(b"ca-ok")))
        .expect("send bytes");
    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(200), session.rx_pty_output.recv()).await
        {
            received.extend_from_slice(&chunk);
            if String::from_utf8_lossy(&received).contains("CERT-ECHO:ca-ok") {
                break;
            }
        }
    }
    assert!(
        String::from_utf8_lossy(&received).contains("CERT-ECHO:ca-ok"),
        "expected PTY echo over CA certificate session"
    );
    session.handle.abort();

    // 2. Explicit `certificate_path` override in a different directory also authenticates.
    let alt_cert_path = dir.join("custom-short-lived-cert.pub");
    fs::write(
        &alt_cert_path,
        format!("{}\n", cert.to_openssh().expect("cert openssh")),
    )
    .expect("write alt cert");
    let _ = fs::remove_file(&sibling_cert_path);

    let mut cfg_explicit = SshConnectConfig::new(
        HostId(72),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::PrivateKeyFile {
            path: key_path,
            passphrase: None,
            certificate_path: Some(alt_cert_path),
        },
    );
    cfg_explicit.known_hosts_path = Some(kh_path);

    let mut session2 = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg_explicit, || {});
    wait_connected(&mut session2.rx_events).await;
    assert_eq!(accepted_certs.load(Ordering::SeqCst), 2);
    session2.handle.abort();

    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_openssh_user_cert_emits_actionable_diagnostic() {
    let dir = temp_test_dir("expired");
    let kh_path = dir.join("known_hosts");
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let ca_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("ca key");
    let user_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("user key");

    let now = current_epoch_secs();
    let expired_cert = sign_user_cert(
        &ca_key,
        user_key.public_key(),
        "alice-expired-cert",
        &["alice"],
        now.saturating_sub(7200),
        now.saturating_sub(3600),
    );

    let key_path = dir.join("id_ed25519");
    let cert_path = dir.join("id_ed25519-cert.pub");
    fs::write(
        &key_path,
        user_key.to_openssh(LineEnding::LF).expect("pem").as_bytes(),
    )
    .expect("write key");
    fs::write(
        &cert_path,
        format!("{}\n", expired_cert.to_openssh().expect("expired cert")),
    )
    .expect("write expired cert");

    let accepted_certs = Arc::new(AtomicU64::new(0));
    let (addr, server_task) = start_cert_server(
        host_key.clone(),
        CertOnlySshServer {
            trusted_ca: ca_key.public_key().clone(),
            accepted_certs: Arc::clone(&accepted_certs),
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

    let mut cfg = SshConnectConfig::new(
        HostId(73),
        addr.ip().to_string(),
        addr.port(),
        "alice",
        SshAuthMethod::PrivateKeyFile {
            path: key_path,
            passphrase: None,
            certificate_path: None,
        },
    );
    cfg.known_hosts_path = Some(kh_path);

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    let mut error_msg = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(250), session.rx_events.recv()).await {
            Ok(Some(SshEvent::Error { message, .. })) => {
                error_msg = Some(message);
                break;
            }
            Ok(Some(SshEvent::StateChanged {
                state: TransportSessionState::Connected,
                ..
            })) => panic!("expired certificate must never connect"),
            Ok(None) => break,
            _ => {}
        }
    }

    let msg = error_msg.expect("expected expired certificate error event");
    assert!(
        msg.contains("过期") && msg.contains("alice-expired-cert"),
        "expected actionable expired certificate diagnostic, got: {msg}"
    );
    assert_eq!(accepted_certs.load(Ordering::SeqCst), 0);

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fido2_sk_key_with_openssh_user_certificate_authenticates_end_to_end() {
    let dir = temp_test_dir("fido2-cert");
    let kh_path = dir.join("known_hosts");
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let ca_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("ca key");
    let backing_key =
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("backing ed25519 key");

    let sk_dev = Arc::new(
        SoftwareSkEd25519Authenticator::new(backing_key, "ssh:prod", "YubiKey-CA")
            .expect("sk auth"),
    );
    let now = current_epoch_secs();
    let sk_cert = sign_user_cert(
        &ca_key,
        sk_dev.public_key(),
        "yubikey-prod-4h",
        &["sre"],
        now.saturating_sub(60),
        now + 4 * 3600,
    );

    let accepted_certs = Arc::new(AtomicU64::new(0));
    let (addr, server_task) = start_cert_server(
        host_key.clone(),
        CertOnlySshServer {
            trusted_ca: ca_key.public_key().clone(),
            accepted_certs: Arc::clone(&accepted_certs),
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

    let mut fido_cfg = Fido2AuthConfig::new(sk_dev.public_key().clone(), sk_dev).expect("fido cfg");
    fido_cfg.certificate = Some(Box::new(sk_cert));

    let mut cfg = SshConnectConfig::new(
        HostId(74),
        addr.ip().to_string(),
        addr.port(),
        "sre",
        SshAuthMethod::Fido2(fido_cfg),
    );
    cfg.known_hosts_path = Some(kh_path);

    let mut session = spawn_ssh_session(&tokio::runtime::Handle::current(), cfg, || {});
    wait_connected(&mut session.rx_events).await;
    assert_eq!(accepted_certs.load(Ordering::SeqCst), 1);

    session.handle.abort();
    server_task.abort();
    let _ = fs::remove_dir_all(&dir);
}
