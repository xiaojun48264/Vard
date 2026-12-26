use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use ssh_core::known_hosts::{
    KnownHostStatus, append_known_host, check_known_host, pubkey_fingerprint, replace_known_host,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_known_hosts_path(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vard-ssh-kh-{}-{id}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir.join(".ssh").join("known_hosts")
}

fn gen_ed25519_pubkey() -> PublicKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .expect("generate ed25519 key")
        .public_key()
        .clone()
}

#[test]
fn known_hosts_tofu_append_match_mismatch_and_replace_preserve_unrelated_entries() {
    let path = temp_known_hosts_path("tofu-replace");
    let key_a = gen_ed25519_pubkey();
    let key_b = gen_ed25519_pubkey();
    let key_other = gen_ed25519_pubkey();

    let fp_a = pubkey_fingerprint(&key_a);
    let fp_b = pubkey_fingerprint(&key_b);
    assert!(
        fp_a.starts_with("SHA256:"),
        "expected SHA256 fingerprint, got {fp_a}"
    );
    assert_eq!(fp_a, key_a.fingerprint(HashAlg::Sha256).to_string());

    // 1. Missing file -> Unknown
    assert_eq!(
        check_known_host("127.0.0.1", 2222, &key_a, &path).expect("check unknown"),
        KnownHostStatus::Unknown {
            fingerprint: fp_a.clone(),
        }
    );

    // Seed an unrelated host + comment first, plus a multi-host line.
    append_known_host("other.internal", 22, &key_other, &path).expect("append other");
    let existing = fs::read_to_string(&path).expect("read seeded");
    fs::write(
        &path,
        format!(
            "# Vard test comment\n{existing}alpha.example,beta.example {}\n",
            key_a.to_openssh().expect("openssh")
        ),
    )
    .expect("write comment and multi-host");

    // 2. Append non-22 host via TOFU -> Match
    append_known_host("127.0.0.1", 2222, &key_a, &path).expect("append tofu");
    assert_eq!(
        check_known_host("127.0.0.1", 2222, &key_a, &path).expect("check matched"),
        KnownHostStatus::Match
    );

    // 3. Presenting rotated key_b -> Mismatch with expected/actual fingerprints
    let mismatch = check_known_host("127.0.0.1", 2222, &key_b, &path).expect("check mismatch");
    assert!(
        matches!(
            mismatch,
            KnownHostStatus::Mismatch {
                ref expected,
                ref actual,
                ..
            } if expected == &fp_a && actual == &fp_b
        ),
        "expected Mismatch with fp_a/fp_b, got {mismatch:?}"
    );

    // 4. Explicit replace updates 127.0.0.1:2222 while preserving comments & other.internal
    replace_known_host("127.0.0.1", 2222, &key_b, &path).expect("replace key");
    assert_eq!(
        check_known_host("127.0.0.1", 2222, &key_b, &path).expect("check replaced"),
        KnownHostStatus::Match
    );
    assert_eq!(
        check_known_host("other.internal", 22, &key_other, &path).expect("other preserved"),
        KnownHostStatus::Match
    );

    // 5. Replacing one host from a comma-separated line preserves the sibling host
    replace_known_host("alpha.example", 22, &key_b, &path).expect("replace alpha");
    assert_eq!(
        check_known_host("alpha.example", 22, &key_b, &path).expect("alpha updated"),
        KnownHostStatus::Match
    );
    assert_eq!(
        check_known_host("beta.example", 22, &key_a, &path).expect("beta preserved"),
        KnownHostStatus::Match
    );

    let contents = fs::read_to_string(&path).expect("read final known_hosts");
    assert!(
        contents.contains("# Vard test comment"),
        "expected comments to be preserved in known_hosts"
    );

    let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[test]
fn known_hosts_matches_hashed_openssh_host_entries() {
    let path = temp_known_hosts_path("hashed");
    fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    // Standard OpenSSH HMAC-SHA1 hashed entry for `example.com` (from russh known_hosts test vector).
    fs::write(
        &path,
        "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF\n",
    )
    .expect("write hashed known_hosts");

    let recorded = russh::keys::parse_public_key_base64(
        "AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF",
    )
    .expect("parse recorded key");
    let other = gen_ed25519_pubkey();

    assert_eq!(
        check_known_host("example.com", 22, &recorded, &path).expect("match hashed"),
        KnownHostStatus::Match
    );
    assert!(matches!(
        check_known_host("example.com", 22, &other, &path).expect("mismatch hashed"),
        KnownHostStatus::Mismatch { .. }
    ));

    let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[test]
fn known_hosts_rejects_revoked_host_key_even_when_plain_entry_exists() {
    let path = temp_known_hosts_path("revoked");
    fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    let revoked_key = gen_ed25519_pubkey();
    let other_key = gen_ed25519_pubkey();
    let revoked_fp = pubkey_fingerprint(&revoked_key);

    // Even if a plain entry exists BEFORE the @revoked entry, @revoked must reject the key.
    let contents = format!(
        "prod.example {}\n@revoked prod.example {}\n",
        revoked_key.to_openssh().expect("openssh"),
        revoked_key.to_openssh().expect("openssh"),
    );
    fs::write(&path, contents).expect("write revoked known_hosts");

    assert_eq!(
        check_known_host("prod.example", 22, &revoked_key, &path).expect("check revoked"),
        KnownHostStatus::Revoked {
            fingerprint: revoked_fp.clone(),
            line: 2,
        }
    );

    // A revoked-only entry for key_a must reject key_a, and treat an unrelated key_b as Unknown.
    fs::write(
        &path,
        format!(
            "@revoked [10.0.0.5]:2222 {}\n",
            revoked_key.to_openssh().expect("openssh")
        ),
    )
    .expect("write revoked-only known_hosts");
    assert_eq!(
        check_known_host("10.0.0.5", 2222, &revoked_key, &path).expect("check revoked-only"),
        KnownHostStatus::Revoked {
            fingerprint: revoked_fp,
            line: 1,
        }
    );
    assert_eq!(
        check_known_host("10.0.0.5", 2222, &other_key, &path).expect("check non-revoked key"),
        KnownHostStatus::Unknown {
            fingerprint: pubkey_fingerprint(&other_key),
        }
    );

    let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[test]
fn replace_known_host_preserves_revoked_and_cert_authority_lines_untouched() {
    let path = temp_known_hosts_path("preserve-markers");
    fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    let revoked_key = gen_ed25519_pubkey();
    let ca_key = gen_ed25519_pubkey();
    let old_key = gen_ed25519_pubkey();
    let new_key = gen_ed25519_pubkey();

    let revoked_line = format!(
        "@revoked prod.example {}",
        revoked_key.to_openssh().expect("openssh")
    );
    let ca_line = format!(
        "@cert-authority prod.example {}",
        ca_key.to_openssh().expect("openssh")
    );
    let old_line = format!("prod.example {}", old_key.to_openssh().expect("openssh"));

    fs::write(&path, format!("{revoked_line}\n{ca_line}\n{old_line}\n"))
        .expect("write marked known_hosts");

    replace_known_host("prod.example", 22, &new_key, &path).expect("replace known_host");

    let after = fs::read_to_string(&path).expect("read replaced known_hosts");
    assert!(
        after.lines().any(|l| l == revoked_line),
        "replace_known_host must preserve @revoked line untouched:\n{after}"
    );
    assert!(
        after.lines().any(|l| l == ca_line),
        "replace_known_host must preserve @cert-authority line untouched:\n{after}"
    );
    assert!(
        !after.lines().any(|l| l == old_line),
        "old plain host key line should be replaced:\n{after}"
    );
    assert_eq!(
        check_known_host("prod.example", 22, &new_key, &path).expect("check new key"),
        KnownHostStatus::Match
    );
    assert!(matches!(
        check_known_host("prod.example", 22, &revoked_key, &path).expect("check revoked key"),
        KnownHostStatus::Revoked { .. }
    ));

    let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[test]
fn known_hosts_list_and_atomic_delete_preserve_comments_and_hashed_entries() {
    let path = temp_known_hosts_path("list-and-delete");
    fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    let key_plain = gen_ed25519_pubkey();
    let key_revoked = gen_ed25519_pubkey();
    let hashed_line = "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF";
    let plain_line = format!(
        "web-01.prod.internal {} prod-edge",
        key_plain.to_openssh().expect("openssh")
    );
    let revoked_line = format!(
        "@revoked [10.0.0.9]:2222 {}",
        key_revoked.to_openssh().expect("openssh")
    );

    fs::write(
        &path,
        format!("# Header comment\n\n{hashed_line}\n{plain_line}\n{revoked_line}\n"),
    )
    .expect("seed known_hosts");

    let entries = ssh_core::list_known_hosts(&path).expect("list known_hosts");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].line_number, 3);
    assert!(entries[0].is_hashed);
    assert_eq!(entries[1].line_number, 4);
    assert!(!entries[1].is_hashed);
    assert_eq!(entries[1].host_pattern, "web-01.prod.internal");
    assert_eq!(entries[1].fingerprint, pubkey_fingerprint(&key_plain));
    assert_eq!(entries[1].comment.as_deref(), Some("prod-edge"));
    assert_eq!(entries[2].line_number, 5);
    assert_eq!(entries[2].marker.as_deref(), Some("@revoked"));

    // Deleting with a mismatched expected fingerprint must be a safe no-op.
    assert!(
        !ssh_core::delete_known_host_line(&path, 4, Some("SHA256:wrong")).expect("mismatch delete")
    );

    // Deleting line 4 with matching fingerprint removes only that entry.
    assert!(
        ssh_core::delete_known_host_line(&path, 4, Some(&entries[1].fingerprint))
            .expect("delete line 4")
    );

    let after_raw = fs::read_to_string(&path).expect("read after delete");
    assert!(after_raw.contains("# Header comment"));
    assert!(after_raw.contains(hashed_line));
    assert!(after_raw.contains(&revoked_line));
    assert!(!after_raw.contains("web-01.prod.internal"));

    let after_entries = ssh_core::list_known_hosts(&path).expect("list after delete");
    assert_eq!(after_entries.len(), 2);
    assert!(after_entries[0].is_hashed);
    assert_eq!(after_entries[1].marker.as_deref(), Some("@revoked"));

    let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
}

#[test]
fn ed25519_keygen_writes_atomic_keys_lists_vault_keys_and_rejects_overwrite_or_traversal() {
    let dir = std::env::temp_dir().join(format!(
        "vard-ssh-keygen-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    let ssh_dir = dir.join(".ssh");
    let external_dir = dir.join("custom-keys");

    // 1. Reject traversal & invalid names.
    assert!(ssh_core::generate_ed25519_keypair(&ssh_dir, "../escape", None, None).is_err());
    assert!(ssh_core::generate_ed25519_keypair(&ssh_dir, "a/b", None, None).is_err());
    assert!(ssh_core::generate_ed25519_keypair(&ssh_dir, "   ", None, None).is_err());

    // 2. Generate unencrypted Ed25519 keypair with comment.
    let plain =
        ssh_core::generate_ed25519_keypair(&ssh_dir, "id_ed25519_ops", Some("ops@vard"), None)
            .expect("generate plain ed25519");
    assert_eq!(plain.name, "id_ed25519_ops");
    assert_eq!(plain.algorithm, "ssh-ed25519");
    assert!(plain.fingerprint.starts_with("SHA256:"));
    assert_eq!(plain.comment.as_deref(), Some("ops@vard"));
    assert!(plain.private_key_path.as_ref().unwrap().is_file());
    assert!(plain.public_key_path.is_file());

    // Unencrypted private key parses cleanly via russh::keys.
    let loaded_plain = russh::keys::load_secret_key(plain.private_key_path.as_ref().unwrap(), None)
        .expect("load plain key");
    assert_eq!(
        pubkey_fingerprint(loaded_plain.public_key()),
        plain.fingerprint
    );

    // 3. Refuse to overwrite existing key.
    assert!(
        ssh_core::generate_ed25519_keypair(&ssh_dir, "id_ed25519_ops", None, None).is_err(),
        "must refuse to overwrite an existing keypair"
    );

    // 4. Generate passphrase-protected Ed25519 keypair in external dir (simulating Vault key).
    let encrypted = ssh_core::generate_ed25519_keypair(
        &external_dir,
        "id_ed25519_vault",
        Some("vault-key"),
        Some("s3cret-passphrase"),
    )
    .expect("generate encrypted ed25519");
    assert!(
        russh::keys::load_secret_key(encrypted.private_key_path.as_ref().unwrap(), None).is_err(),
        "encrypted key must require passphrase"
    );
    let loaded_enc = russh::keys::load_secret_key(
        encrypted.private_key_path.as_ref().unwrap(),
        Some("s3cret-passphrase"),
    )
    .expect("load encrypted key with passphrase");
    assert_eq!(
        pubkey_fingerprint(loaded_enc.public_key()),
        encrypted.fingerprint
    );

    // 5. list_local_ssh_keys discovers both ~/.ssh/*.pub and Vault-referenced extra paths without dupes.
    let listed = ssh_core::list_local_ssh_keys(
        &ssh_dir,
        &[
            plain.private_key_path.clone().unwrap(),
            encrypted.private_key_path.clone().unwrap(),
        ],
    );
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().any(|k| k.fingerprint == plain.fingerprint));
    assert!(
        listed
            .iter()
            .any(|k| k.fingerprint == encrypted.fingerprint)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let priv_mode = fs::metadata(plain.private_key_path.as_ref().unwrap())
            .expect("priv meta")
            .permissions()
            .mode()
            & 0o777;
        let pub_mode = fs::metadata(&plain.public_key_path)
            .expect("pub meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(priv_mode, 0o600);
        assert_eq!(pub_mode, 0o644);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn deploy_public_key_over_transport_is_safe_and_idempotent() {
    use app_kernel::HostId;
    use parking_lot::Mutex;
    use russh::server::{self, Msg, Server as _, Session};
    use russh::{Channel, ChannelId};
    use ssh_core::{
        DeployKeyOutcome, SessionPool, SshAuthMethod, SshConnectConfig,
        deploy_public_key_over_transport,
    };
    use std::sync::Arc;

    #[derive(Default)]
    struct RemoteAuthKeysState {
        authorized_keys: Vec<String>,
        stdin_buffers: std::collections::HashMap<ChannelId, Vec<u8>>,
        last_exec_command: Option<String>,
    }

    #[derive(Clone)]
    struct CopyIdServer {
        state: Arc<Mutex<RemoteAuthKeysState>>,
    }

    impl server::Server for CopyIdServer {
        type Handler = CopyIdHandler;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self::Handler {
            CopyIdHandler {
                state: Arc::clone(&self.state),
            }
        }
    }

    struct CopyIdHandler {
        state: Arc<Mutex<RemoteAuthKeysState>>,
    }

    impl server::Handler for CopyIdHandler {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<server::Auth, Self::Error> {
            if user == "ops" && password == "pw" {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                })
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<Msg>,
            handle: server::ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            handle.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let cmd = String::from_utf8_lossy(data).into_owned();
            let mut st = self.state.lock();
            st.last_exec_command = Some(cmd);
            st.stdin_buffers.insert(channel, Vec::new());
            drop(st);
            session.channel_success(channel)?;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            let mut st = self.state.lock();
            if let Some(buf) = st.stdin_buffers.get_mut(&channel) {
                buf.extend_from_slice(data);
            }
            Ok(())
        }

        async fn channel_eof(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let incoming = {
                let mut st = self.state.lock();
                st.stdin_buffers
                    .remove(&channel)
                    .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
                    .unwrap_or_default()
            };
            let key_body = incoming
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            let already_present = {
                let mut st = self.state.lock();
                if st
                    .authorized_keys
                    .iter()
                    .any(|existing| existing.contains(&key_body))
                {
                    true
                } else {
                    st.authorized_keys.push(incoming);
                    false
                }
            };
            let reply = if already_present {
                &b"VARD_KEY_ALREADY_PRESENT\n"[..]
            } else {
                &b"VARD_KEY_ADDED\n"[..]
            };
            session.data(channel, reply.to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            Ok(())
        }
    }

    let server_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("server key");
    let server_pub = server_key.public_key().clone();
    let mut srv_cfg = server::Config::default();
    srv_cfg.keys.push(server_key);
    let srv_cfg = Arc::new(srv_cfg);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let state = Arc::new(Mutex::new(RemoteAuthKeysState::default()));
    let mut server = CopyIdServer {
        state: Arc::clone(&state),
    };
    let srv_task = tokio::spawn(async move {
        let _ = server.run_on_socket(srv_cfg, &listener).await;
    });

    let kh_path = temp_known_hosts_path("copy-id");
    append_known_host("127.0.0.1", port, &server_pub, &kh_path).expect("seed known_hosts");

    let (pool, _feed) = SessionPool::new(|| {});
    let mut connect_cfg = SshConnectConfig::new(
        HostId(4601),
        "127.0.0.1",
        port,
        "ops",
        SshAuthMethod::Password("pw".to_owned()),
    );
    connect_cfg.known_hosts_path = Some(kh_path.clone());
    let transport = pool
        .acquire_session(&connect_cfg)
        .await
        .expect("acquire pooled transport");

    let new_key = gen_ed25519_pubkey();
    let pub_openssh = format!("{} ops@workstation", new_key.to_openssh().expect("openssh"));

    // Invalid multiline/injection public key must be rejected before opening any channel.
    assert!(
        deploy_public_key_over_transport(&transport, "ssh-ed25519 AAAA\nrm -rf /")
            .await
            .is_err()
    );

    // First deployment adds the key and executes the 0700/0600 POSIX script.
    let first = deploy_public_key_over_transport(&transport, &pub_openssh)
        .await
        .expect("first deploy");
    assert_eq!(first, DeployKeyOutcome::Added);
    {
        let st = state.lock();
        let cmd = st.last_exec_command.as_deref().unwrap_or("");
        assert!(cmd.contains("chmod 700"));
        assert!(cmd.contains("chmod 600"));
        assert_eq!(st.authorized_keys.len(), 1);
    }

    // Second deployment of the same key is idempotent -> AlreadyPresent.
    let second = deploy_public_key_over_transport(&transport, &pub_openssh)
        .await
        .expect("second deploy");
    assert_eq!(second, DeployKeyOutcome::AlreadyPresent);
    assert_eq!(state.lock().authorized_keys.len(), 1);

    pool.disconnect_all().await;
    srv_task.abort();
    let _ = fs::remove_dir_all(kh_path.parent().unwrap().parent().unwrap());
}
