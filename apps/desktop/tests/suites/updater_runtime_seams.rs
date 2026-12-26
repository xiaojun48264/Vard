use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    ACTIVE_RELEASE_SCHEMA_VERSION, ActiveReleaseState, AppCommand, AppEvent, Environment, PaneId,
    TARGET_WINDOWS_X86_64, UPDATE_MANIFEST_SCHEMA_VERSION, UpdateChannel, UpdateEvent, UpdateKind,
    UpdateManifest, UpdatePhase, UpdateSettings, UpdateTargetEntry,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use parking_lot::Mutex;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vard_desktop::tick::{FrameCtx, TickInput, run_tick};
use vard_desktop::updater_runtime::{
    DesktopUpdaterRuntime, UpdaterConfig, confirm_boot_health_and_prune, decode_ed25519_public_key,
    extract_and_activate_release_with_budget, verify_manifest_signature,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{AppState, DesktopApp, DesktopHost, poll, view};
use vault_core::{Argon2Params, InMemorySecretStore};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

struct TestKeypair {
    pair: Ed25519KeyPair,
    pubkey: [u8; 32],
}

impl TestKeypair {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate Ed25519 keypair");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse Ed25519 pkcs8");
        let pubkey: [u8; 32] = pair
            .public_key()
            .as_ref()
            .try_into()
            .expect("32-byte Ed25519 public key");
        Self { pair, pubkey }
    }

    fn sign_b64(&self, data: &[u8]) -> String {
        let sig = self.pair.sign(data);
        format!("{}\n", BASE64_STANDARD.encode(sig.as_ref()))
    }
}

struct MockRoute {
    status: u16,
    body: Vec<u8>,
    hits: Arc<AtomicUsize>,
}

struct MockHttpServer {
    addr: SocketAddr,
    routes: Arc<Mutex<BTreeMap<String, MockRoute>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockHttpServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock HTTP server");
        let addr = listener.local_addr().expect("local_addr");
        let routes: Arc<Mutex<BTreeMap<String, MockRoute>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let routes_bg = Arc::clone(&routes);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let routes_conn = Arc::clone(&routes_bg);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = match socket.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let target = first_line.split_whitespace().nth(1).unwrap_or("/");

                    let response = {
                        let guard = routes_conn.lock();
                        guard.get(target).map(|route| {
                            route.hits.fetch_add(1, Ordering::SeqCst);
                            (route.status, route.body.clone())
                        })
                    };

                    let (status, body) = response.unwrap_or((404, b"not found".to_vec()));
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let header = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        Self { addr, routes, task }
    }

    fn set_route(&self, path: &str, status: u16, body: Vec<u8>) -> Arc<AtomicUsize> {
        let hits = Arc::new(AtomicUsize::new(0));
        self.routes.lock().insert(
            path.to_owned(),
            MockRoute {
                status,
                body,
                hits: Arc::clone(&hits),
            },
        );
        hits
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in entries {
        writer.start_file(*name, options).expect("start zip file");
        writer.write_all(data).expect("write zip entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn build_manifest_bytes(
    version: &str,
    channel: UpdateChannel,
    min_launcher_version: &str,
    payload_url: String,
    payload_sha256: String,
    payload_size: u64,
    update_kind: UpdateKind,
) -> Vec<u8> {
    let mut targets = BTreeMap::new();
    targets.insert(
        TARGET_WINDOWS_X86_64.to_owned(),
        UpdateTargetEntry {
            payload_url,
            payload_sha256,
            payload_size,
            installer_url: Some("https://example.com/vard-setup.exe".to_owned()),
            installer_sha256: Some(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            ),
            update_kind,
        },
    );
    let manifest = UpdateManifest {
        schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
        version: version.to_owned(),
        channel,
        published_at: "2026-04-01T12:00:00Z".to_owned(),
        release_notes_md: format!("## Release {version}\n- Trusted updater runtime"),
        min_launcher_version: min_launcher_version.to_owned(),
        targets,
    };
    let mut bytes = serde_json::to_vec_pretty(&manifest).expect("serialize manifest");
    bytes.push(b'\n');
    bytes
}

async fn wait_until_idle_and_collect(runtime: &mut DesktopUpdaterRuntime) -> Vec<UpdateEvent> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut collected = Vec::new();
    loop {
        collected.extend(runtime.drain_events());
        if !runtime.is_in_flight() {
            // Drain any event sent right before `in_flight` flipped to false.
            tokio::time::sleep(Duration::from_millis(10)).await;
            collected.extend(runtime.drain_events());
            return collected;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for updater runtime task; events so far: {collected:?}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn base_test_config(
    server: &MockHttpServer,
    keypair: &TestKeypair,
    updates_dir: PathBuf,
    current_version: &str,
    launcher_version: Option<&str>,
) -> UpdaterConfig {
    UpdaterConfig {
        current_version: current_version.to_owned(),
        launcher_version: launcher_version.map(str::to_owned),
        launcher_exe: launcher_version.map(|_| PathBuf::from("vard-desktop-thin")),
        rolled_back_from: None,
        target_id: Some(TARGET_WINDOWS_X86_64.to_owned()),
        default_manifest_url: server.url("/latest.json"),
        public_key: Some(keypair.pubkey),
        updates_dir: Some(updates_dir),
        proxy_url: None,
    }
}

#[tokio::test]
async fn updater_up_to_date_when_running_current_version() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");

    let payload = build_zip_bytes(&[("vard_desktop.dll", b"v0.1.0")]);
    let manifest_bytes = build_manifest_bytes(
        "0.1.0",
        UpdateChannel::Stable,
        "0.1.0",
        server.url("/runtime.zip"),
        sha256_hex(&payload),
        payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);

    server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());
    let payload_hits = server.set_route("/runtime.zip", 200, payload);

    let cfg = base_test_config(&server, &keypair, dir.path().join("updates"), "0.1.0", None);
    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );

    assert!(rt.trigger_check(UpdateSettings::default()));
    let events = wait_until_idle_and_collect(&mut rt).await;
    assert!(matches!(events.first(), Some(UpdateEvent::CheckStarted)));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::UpToDate { .. })),
        "expected UpToDate event, got {events:?}"
    );
    assert_eq!(payload_hits.load(Ordering::SeqCst), 0);
    assert!(
        !dir.path()
            .join("updates")
            .join("active-release.json")
            .exists()
    );
}

#[tokio::test]
async fn updater_detects_new_release_and_enforces_min_launcher_version() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");

    let payload = build_zip_bytes(&[("vard_desktop.dll", b"v0.2.0")]);
    let manifest_bytes = build_manifest_bytes(
        "0.2.0",
        UpdateChannel::Stable,
        "0.1.5",
        server.url("/runtime.zip"),
        sha256_hex(&payload),
        payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);

    server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());

    // 1. Compatible launcher -> ThinRuntime available.
    let cfg_ok = base_test_config(
        &server,
        &keypair,
        dir.path().join("updates-ok"),
        "0.1.5",
        Some("0.1.5"),
    );
    let mut rt_ok = DesktopUpdaterRuntime::with_handle(
        cfg_ok,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );
    assert!(rt_ok.trigger_check(UpdateSettings::default()));
    let events = wait_until_idle_and_collect(&mut rt_ok).await;
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            UpdateEvent::UpdateAvailable {
                version,
                update_kind: UpdateKind::ThinRuntime,
                requires_launcher_upgrade: false,
                ..
            } if version == "0.2.0"
        )),
        "expected ThinRuntime UpdateAvailable, got {events:?}"
    );

    // 2. Outdated launcher -> downgraded to Installer with requires_launcher_upgrade = true.
    let cfg_old = base_test_config(
        &server,
        &keypair,
        dir.path().join("updates-old"),
        "0.1.0",
        Some("0.1.0"),
    );
    let mut rt_old = DesktopUpdaterRuntime::with_handle(
        cfg_old,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );
    assert!(rt_old.trigger_check(UpdateSettings::default()));
    let events_old = wait_until_idle_and_collect(&mut rt_old).await;
    assert!(
        events_old.iter().any(|ev| matches!(
            ev,
            UpdateEvent::UpdateAvailable {
                version,
                update_kind: UpdateKind::Installer,
                requires_launcher_upgrade: true,
                ..
            } if version == "0.2.0"
        )),
        "expected Installer downgrade when launcher < min_launcher_version, got {events_old:?}"
    );

    // 3. Standalone launch (NOT launched via `vard-desktop-thin`: `launcher_version: None`):
    //    even when `current_version >= min_launcher_version`, must downgrade to `Installer` and
    //    refuse in-place DLL swap on `trigger_download()`.
    let cfg_standalone = base_test_config(
        &server,
        &keypair,
        dir.path().join("updates-standalone"),
        "0.1.5",
        None,
    );
    assert!(!cfg_standalone.launched_via_thin_launcher());
    let mut rt_standalone = DesktopUpdaterRuntime::with_handle(
        cfg_standalone,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );
    assert!(rt_standalone.trigger_check(UpdateSettings::default()));
    let events_standalone = wait_until_idle_and_collect(&mut rt_standalone).await;
    assert!(
        events_standalone.iter().any(|ev| matches!(
            ev,
            UpdateEvent::UpdateAvailable {
                version,
                update_kind: UpdateKind::Installer,
                requires_launcher_upgrade: true,
                ..
            } if version == "0.2.0"
        )),
        "expected Installer fallback when not launched via thin launcher, got {events_standalone:?}"
    );
    assert!(rt_standalone.trigger_download());
    let dl_standalone = wait_until_idle_and_collect(&mut rt_standalone).await;
    assert!(
        dl_standalone
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::Failed { message } if message.contains("安装包"))),
        "standalone launch must refuse thin-runtime DLL swap, got {dl_standalone:?}"
    );
}

#[tokio::test]
async fn updater_channel_filtering_hides_beta_on_stable_and_exposes_on_beta() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");

    let payload = build_zip_bytes(&[("vard_desktop.dll", b"v0.2.0-beta.1")]);
    let manifest_bytes = build_manifest_bytes(
        "0.2.0-beta.1",
        UpdateChannel::Beta,
        "0.1.0",
        server.url("/runtime-beta.zip"),
        sha256_hex(&payload),
        payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);

    server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());

    let cfg = base_test_config(&server, &keypair, dir.path().join("updates"), "0.1.0", None);
    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );

    // Stable subscriber must NOT see beta release.
    let stable_settings = UpdateSettings {
        channel: UpdateChannel::Stable,
        ..UpdateSettings::default()
    };
    assert!(rt.trigger_check(stable_settings));
    let stable_events = wait_until_idle_and_collect(&mut rt).await;
    assert!(
        stable_events
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::UpToDate { .. })),
        "Stable channel should hide beta releases, got {stable_events:?}"
    );
    assert!(
        !stable_events
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::UpdateAvailable { .. }))
    );

    // Beta subscriber sees the beta release.
    let beta_settings = UpdateSettings {
        channel: UpdateChannel::Beta,
        ..UpdateSettings::default()
    };
    assert!(rt.trigger_check(beta_settings));
    let beta_events = wait_until_idle_and_collect(&mut rt).await;
    assert!(
        beta_events.iter().any(|ev| matches!(
            ev,
            UpdateEvent::UpdateAvailable {
                version,
                channel: UpdateChannel::Beta,
                ..
            } if version == "0.2.0-beta.1"
        )),
        "Beta channel should detect 0.2.0-beta.1, got {beta_events:?}"
    );
}

#[tokio::test]
async fn updater_skipped_version_suppression_works_end_to_end_via_tick_loop() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");

    let payload = build_zip_bytes(&[("vard_desktop.dll", b"v0.2.0")]);
    let manifest_bytes = build_manifest_bytes(
        "0.2.0",
        UpdateChannel::Stable,
        "0.1.0",
        server.url("/runtime.zip"),
        sha256_hex(&payload),
        payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);

    server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());

    let vault_cfg = VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir: dir.path().join("home"),
        secret_store: Arc::new(InMemorySecretStore::new()),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut host = DesktopHost::new_with_vault(PaneId(1), "dev", Environment::Dev, vault_cfg);
    host.set_updater_config(base_test_config(
        &server,
        &keypair,
        dir.path().join("updates"),
        "0.1.0",
        Some("0.1.0"),
    ));
    let mut state = AppState::new(PaneId(1));

    // 1. Trigger CheckForUpdates -> detects 0.2.0.
    state.push_input(TickInput::Command(AppCommand::CheckForUpdates));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 1.0,
            dark: true,
        },
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while state.update_status.phase != UpdatePhase::Available {
        assert!(Instant::now() < deadline, "timed out waiting for Available");
        tokio::time::sleep(Duration::from_millis(20)).await;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: 1.1,
                dark: true,
            },
        );
    }
    assert_eq!(
        state.update_status.available_version.as_deref(),
        Some("0.2.0")
    );

    // 2. Skip 0.2.0 -> persisted in VaultSettings and clears current available banner.
    state.push_input(TickInput::Command(AppCommand::SkipUpdateVersion {
        version: "0.2.0".to_owned(),
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.0,
            dark: true,
        },
    );
    assert_eq!(
        state.update_settings.skipped_version.as_deref(),
        Some("0.2.0")
    );
    assert_eq!(state.update_status.available_version, None);
    assert_eq!(state.update_status.phase, UpdatePhase::UpToDate);

    // 3. Re-check -> 0.2.0 is suppressed and stays UpToDate.
    let _ = host.drain_events();
    state.push_input(TickInput::Command(AppCommand::CheckForUpdates));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 3.0,
            dark: true,
        },
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_up_to_date = false;
    while !saw_up_to_date {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for suppressed UpToDate"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: 3.1,
                dark: true,
            },
        );
        for ev in host.drain_events() {
            assert!(
                !matches!(
                    ev,
                    AppEvent::UpdateEvent(UpdateEvent::UpdateAvailable { .. })
                ),
                "skipped version 0.2.0 must never emit UpdateAvailable again"
            );
            if matches!(ev, AppEvent::UpdateEvent(UpdateEvent::UpToDate { .. })) {
                saw_up_to_date = true;
            }
        }
    }
    assert_eq!(state.update_status.phase, UpdatePhase::UpToDate);
    assert_eq!(state.update_status.available_version, None);
}

#[tokio::test]
async fn updater_rejects_tampered_manifest_and_wrong_ed25519_key_without_mutating_staging() {
    let server = MockHttpServer::start().await;
    let trusted_key = TestKeypair::generate();
    let attacker_key = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");
    let updates_dir = dir.path().join("updates");
    fs::create_dir_all(&updates_dir).expect("create updates dir");

    let initial_active = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.1.5".to_owned()),
        previous_version: Some("0.1.0".to_owned()),
        pending_health_check: false,
        boot_attempts: 0,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 1000,
    };
    let active_path = updates_dir.join("active-release.json");
    let initial_active_bytes =
        serde_json::to_vec_pretty(&initial_active).expect("serialize active");
    fs::write(&active_path, &initial_active_bytes).expect("seed active-release.json");

    let payload = build_zip_bytes(&[("vard_desktop.dll", b"malicious")]);
    let manifest_bytes = build_manifest_bytes(
        "0.2.0",
        UpdateChannel::Stable,
        "0.1.0",
        server.url("/runtime.zip"),
        sha256_hex(&payload),
        payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let valid_sig = trusted_key.sign_b64(&manifest_bytes);
    let payload_hits = server.set_route("/runtime.zip", 200, payload);

    // Case A: Tamper 1 byte in latest.json after signing.
    let tampered_manifest = String::from_utf8(manifest_bytes.clone())
        .unwrap()
        .replace("0.2.0", "0.2.1")
        .into_bytes();
    server.set_route("/latest.json", 200, tampered_manifest);
    server.set_route("/latest.json.sig", 200, valid_sig.into_bytes());

    let cfg = base_test_config(&server, &trusted_key, updates_dir.clone(), "0.1.0", None);
    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );

    assert!(rt.trigger_check(UpdateSettings::default()));
    let events_a = wait_until_idle_and_collect(&mut rt).await;
    assert!(
        events_a
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::Failed { .. })),
        "tampered manifest must fail Ed25519 verification, got {events_a:?}"
    );
    assert!(
        !events_a
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::UpdateAvailable { .. }))
    );

    // Case B: Valid manifest signed by an untrusted attacker Ed25519 keypair.
    let attacker_sig = attacker_key.sign_b64(&manifest_bytes);
    server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, attacker_sig.into_bytes());

    assert!(rt.trigger_check(UpdateSettings::default()));
    let events_b = wait_until_idle_and_collect(&mut rt).await;
    assert!(
        events_b
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::Failed { .. })),
        "untrusted signer must fail Ed25519 verification, got {events_b:?}"
    );

    // Neither case may download payload or mutate versions/ or active-release.json.
    assert_eq!(payload_hits.load(Ordering::SeqCst), 0);
    assert!(!updates_dir.join("versions").exists());
    assert_eq!(
        fs::read(&active_path).expect("read active-release.json"),
        initial_active_bytes
    );
}

#[tokio::test]
async fn updater_rejects_sha256_tampered_payload_without_mutating_active_release() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");
    let updates_dir = dir.path().join("updates");
    fs::create_dir_all(&updates_dir).expect("create updates dir");

    let active_path = updates_dir.join("active-release.json");
    let initial_active_bytes =
        br#"{"schema_version":1,"active_version":"0.1.5","pending_health_check":false}"#.to_vec();
    fs::write(&active_path, &initial_active_bytes).expect("seed active-release.json");

    let good_payload = build_zip_bytes(&[("vard_desktop.dll", b"authentic-runtime-binary-v0.2.0")]);
    let mut tampered_payload = good_payload.clone();
    // Flip a byte while preserving exact length so SHA-256 check specifically catches it.
    let last_idx = tampered_payload.len() - 1;
    tampered_payload[last_idx] ^= 0xFF;

    let manifest_bytes = build_manifest_bytes(
        "0.2.0",
        UpdateChannel::Stable,
        "0.1.0",
        server.url("/runtime.zip"),
        sha256_hex(&good_payload),
        good_payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);

    server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());
    server.set_route("/runtime.zip", 200, tampered_payload);

    let cfg = base_test_config(
        &server,
        &keypair,
        updates_dir.clone(),
        "0.1.0",
        Some("0.1.0"),
    );
    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );

    assert!(rt.trigger_check(UpdateSettings::default()));
    let check_events = wait_until_idle_and_collect(&mut rt).await;
    assert!(
        check_events
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::UpdateAvailable { .. }))
    );

    assert!(rt.trigger_download());
    let dl_events = wait_until_idle_and_collect(&mut rt).await;
    assert!(
        dl_events
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::Verifying { .. })),
        "expected Verifying before SHA-256 rejection, got {dl_events:?}"
    );
    assert!(
        dl_events
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::Failed { message } if message.contains("SHA-256"))),
        "expected SHA-256 failure, got {dl_events:?}"
    );
    assert!(
        !dl_events
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::StagedReady { .. }))
    );
    assert!(!updates_dir.join("versions").join("0.2.0").exists());
    assert_eq!(
        fs::read(&active_path).expect("read active-release.json"),
        initial_active_bytes
    );
}

#[tokio::test]
async fn updater_rejects_zip_slip_path_traversal_without_mutating_staging_or_active_release() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");
    let updates_dir = dir.path().join("updates");
    fs::create_dir_all(&updates_dir).expect("create updates dir");

    let active_path = updates_dir.join("active-release.json");
    let initial_active_bytes =
        br#"{"schema_version":1,"active_version":"0.1.5","pending_health_check":false}"#.to_vec();
    fs::write(&active_path, &initial_active_bytes).expect("seed active-release.json");

    // Craft a validly hashed, validly signed archive carrying a zip-slip traversal entry.
    let evil_zip = build_zip_bytes(&[
        ("vard_desktop.dll", b"innocent-file"),
        ("../evil.dll", b"escaped-payload"),
    ]);
    let manifest_bytes = build_manifest_bytes(
        "0.2.0",
        UpdateChannel::Stable,
        "0.1.0",
        server.url("/evil.zip"),
        sha256_hex(&evil_zip),
        evil_zip.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);

    server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());
    server.set_route("/evil.zip", 200, evil_zip);

    let cfg = base_test_config(
        &server,
        &keypair,
        updates_dir.clone(),
        "0.1.0",
        Some("0.1.0"),
    );
    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );

    assert!(rt.trigger_check(UpdateSettings::default()));
    let _ = wait_until_idle_and_collect(&mut rt).await;

    assert!(rt.trigger_download());
    let dl_events = wait_until_idle_and_collect(&mut rt).await;
    assert!(
        dl_events
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::Failed { .. })),
        "zip-slip archive must be rejected, got {dl_events:?}"
    );
    assert!(
        !dl_events
            .iter()
            .any(|ev| matches!(ev, UpdateEvent::StagedReady { .. }))
    );

    // Ensure zero escaped files, zero version dir, and untouched active-release.json.
    assert!(!updates_dir.join("evil.dll").exists());
    assert!(!updates_dir.join("versions").join("evil.dll").exists());
    assert!(!updates_dir.join("versions").join("0.2.0").exists());
    assert!(!dir.path().join("evil.dll").exists());
    assert_eq!(
        fs::read(&active_path).expect("read active-release.json"),
        initial_active_bytes
    );
}

#[tokio::test]
async fn updater_clean_download_verify_atomic_extract_and_active_release_via_tick_loop() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");
    let updates_dir = dir.path().join("updates");
    fs::create_dir_all(&updates_dir).expect("create updates dir");

    // Pre-seed an existing active version 0.1.5 so we verify `previous_version` preservation and
    // removal of `0.2.0` from `failed_versions` on clean re-staging.
    let seeded = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.1.5".to_owned()),
        previous_version: Some("0.1.0".to_owned()),
        pending_health_check: false,
        boot_attempts: 2,
        failed_versions: vec!["0.2.0".to_owned(), "0.1.9".to_owned()],
        updated_at_epoch_secs: 1_700_000_000,
    };
    fs::write(
        updates_dir.join("active-release.json"),
        serde_json::to_vec_pretty(&seeded).unwrap(),
    )
    .expect("write seeded active-release.json");

    // Make payload > 128 KiB so streaming emits progress updates.
    let dll_bytes = vec![0x5Au8; 160 * 1024];
    let vt_bytes = b"ghostty-vt-shared-lib-bytes".to_vec();
    let runtime_zip = build_zip_bytes(&[
        ("vard_desktop.dll", &dll_bytes),
        ("ghostty-vt.dll", &vt_bytes),
    ]);
    let manifest_bytes = build_manifest_bytes(
        "0.2.0",
        UpdateChannel::Stable,
        "0.1.0",
        server.url("/vard-0.2.0-windows-x86_64-runtime.zip"),
        sha256_hex(&runtime_zip),
        runtime_zip.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);

    server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());
    server.set_route("/vard-0.2.0-windows-x86_64-runtime.zip", 200, runtime_zip);

    let vault_cfg = VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir: dir.path().join("home"),
        secret_store: Arc::new(InMemorySecretStore::new()),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut host = DesktopHost::new_with_vault(PaneId(1), "dev", Environment::Dev, vault_cfg);
    host.set_updater_config(base_test_config(
        &server,
        &keypair,
        updates_dir.clone(),
        "0.1.5",
        Some("0.1.0"),
    ));
    let mut state = AppState::new(PaneId(1));

    // Step 1: CheckForUpdates via 4-phase tick loop.
    state.push_input(TickInput::Command(AppCommand::CheckForUpdates));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 1.0,
            dark: true,
        },
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while state.update_status.phase != UpdatePhase::Available {
        assert!(Instant::now() < deadline, "timed out waiting for Available");
        tokio::time::sleep(Duration::from_millis(20)).await;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: 1.1,
                dark: true,
            },
        );
    }
    assert_eq!(
        state.update_status.launcher_version.as_deref(),
        Some("0.1.0")
    );
    assert_eq!(
        state.update_status.available_version.as_deref(),
        Some("0.2.0")
    );

    // Step 2: DownloadAvailableUpdate via 4-phase tick loop.
    let _ = host.drain_events();
    state.push_input(TickInput::Command(AppCommand::DownloadAvailableUpdate));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.0,
            dark: true,
        },
    );

    let mut saw_progress = false;
    let mut saw_verifying = false;
    let mut saw_staged = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while !saw_staged {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for StagedReady; current status: {:?}",
            state.update_status
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: 2.1,
                dark: true,
            },
        );
        for ev in host.drain_events() {
            match ev {
                AppEvent::UpdateEvent(UpdateEvent::DownloadProgress {
                    downloaded_bytes, ..
                }) if downloaded_bytes > 0 => saw_progress = true,
                AppEvent::UpdateEvent(UpdateEvent::Verifying { .. }) => saw_verifying = true,
                AppEvent::UpdateEvent(UpdateEvent::StagedReady { version })
                    if version == "0.2.0" =>
                {
                    saw_staged = true;
                }
                AppEvent::UpdateEvent(UpdateEvent::Failed { message }) => {
                    panic!("unexpected update failure: {message}");
                }
                _ => {}
            }
        }
    }
    assert!(saw_progress, "expected streaming DownloadProgress events");
    assert!(saw_verifying, "expected Verifying event before StagedReady");
    assert_eq!(state.update_status.phase, UpdatePhase::ReadyToRestart);
    assert_eq!(state.update_status.staged_version.as_deref(), Some("0.2.0"));

    // Step 3: Verify atomic extracted version directory and zero temp staging residue.
    let ver_dir = updates_dir.join("versions").join("0.2.0");
    assert_eq!(
        fs::read(ver_dir.join("vard_desktop.dll")).expect("read extracted dll"),
        dll_bytes
    );
    assert_eq!(
        fs::read(ver_dir.join("ghostty-vt.dll")).expect("read extracted vt dll"),
        vt_bytes
    );
    let version_entries: Vec<String> = fs::read_dir(updates_dir.join("versions"))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert_eq!(
        version_entries,
        vec!["0.2.0".to_owned()],
        "no leftover .staging-* directories may remain"
    );
    let leftover_parts: Vec<_> = fs::read_dir(updates_dir.join("downloads"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        leftover_parts.is_empty(),
        "temporary .zip.part file must be removed after staging"
    );

    // Step 4: Verify atomic active-release.json fields.
    let active_raw =
        fs::read_to_string(updates_dir.join("active-release.json")).expect("read active-release");
    let active: ActiveReleaseState =
        serde_json::from_str(&active_raw).expect("parse active-release.json");
    assert_eq!(active.schema_version, ACTIVE_RELEASE_SCHEMA_VERSION);
    assert_eq!(active.active_version.as_deref(), Some("0.2.0"));
    assert_eq!(active.previous_version.as_deref(), Some("0.1.5"));
    assert!(active.pending_health_check);
    assert_eq!(active.boot_attempts, 0);
    assert_eq!(active.failed_versions, vec!["0.1.9".to_owned()]);
    assert!(active.updated_at_epoch_secs > 0);

    // Step 5: ApplyStagedUpdateAndRestart emits UpdateRestartRequested.
    let _ = host.drain_events();
    state.push_input(TickInput::Command(AppCommand::ApplyStagedUpdateAndRestart));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 3.0,
            dark: true,
        },
    );
    assert_eq!(state.pending_update_restart.as_deref(), Some("0.2.0"));
    assert!(host.drain_events().iter().any(|ev| matches!(
        ev,
        AppEvent::UpdateRestartRequested { staged_version } if staged_version == "0.2.0"
    )));
}

#[tokio::test]
async fn updater_respects_configured_outbound_http_proxy() {
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");

    let payload = build_zip_bytes(&[("vard_desktop.dll", b"proxied-v0.3.0")]);
    let manifest_bytes = build_manifest_bytes(
        "0.3.0",
        UpdateChannel::Stable,
        "0.1.0",
        "http://localhost:1/runtime.zip".to_owned(),
        sha256_hex(&payload),
        payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig_bytes = keypair.sign_b64(&manifest_bytes).into_bytes();

    // Spin up an in-process HTTP forward proxy listening on loopback that serves absolute-URI
    // requests targeting an unreachable loopback port (`http://localhost:1`), proving traffic went
    // through `reqwest::Proxy::all(...)` while obeying HTTPS-except-loopback validation.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock proxy");
    let proxy_addr = listener.local_addr().expect("proxy addr");
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_bg = Arc::clone(&proxy_hits);

    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let manifest_body = manifest_bytes.clone();
            let sig_body = sig_bytes.clone();
            let hits = Arc::clone(&proxy_hits_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = match socket.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                hits.fetch_add(1, Ordering::SeqCst);

                let (status, body) = match target {
                    "http://localhost:1/latest.json" => (200, manifest_body),
                    "http://localhost:1/latest.json.sig" => (200, sig_body),
                    _ => (404, b"not found".to_vec()),
                };
                let header = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    let cfg = UpdaterConfig {
        current_version: "0.1.0".to_owned(),
        launcher_version: Some("0.1.0".to_owned()),
        launcher_exe: Some(PathBuf::from("vard-desktop-thin")),
        rolled_back_from: None,
        target_id: Some(TARGET_WINDOWS_X86_64.to_owned()),
        default_manifest_url: "http://localhost:1/latest.json".to_owned(),
        public_key: Some(keypair.pubkey),
        updates_dir: Some(dir.path().join("updates")),
        proxy_url: None,
    };
    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );

    let settings = UpdateSettings {
        proxy_url: Some(format!("http://{proxy_addr}")),
        ..UpdateSettings::default()
    };
    assert!(rt.trigger_check(settings));
    let events = wait_until_idle_and_collect(&mut rt).await;
    proxy_task.abort();

    assert!(
        proxy_hits.load(Ordering::SeqCst) >= 2,
        "expected manifest + sig requests to route through HTTP proxy"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            UpdateEvent::UpdateAvailable { version, .. } if version == "0.3.0"
        )),
        "expected UpdateAvailable via proxy, got {events:?}"
    );
}

#[test]
fn updater_rust_ed25519_verifier_is_compatible_with_node_release_manifest_script() {
    use std::process::Command;

    match Command::new("node").arg("--version").output() {
        Ok(out) if out.status.success() => {}
        _ => return,
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("scripts")
        .join("release-manifest.mjs");
    assert!(script.is_file(), "missing {}", script.display());

    let tmp = TempDir::new().expect("tempdir");
    let priv_key = tmp.path().join("update.key");
    let pub_raw = tmp.path().join("update.pub.b64");
    let latest_json = tmp.path().join("latest.json");
    let latest_sig = tmp.path().join("latest.json.sig");

    let out = Command::new("node")
        .args([
            script.to_str().unwrap(),
            "keygen",
            "--out-private",
            priv_key.to_str().unwrap(),
            "--out-public-raw",
            pub_raw.to_str().unwrap(),
        ])
        .output()
        .expect("node keygen");
    assert!(out.status.success());

    let manifest_bytes = br#"{"schema_version":1,"version":"0.2.0","channel":"stable"}"#;
    fs::write(&latest_json, manifest_bytes).expect("write latest.json");

    let out = Command::new("node")
        .args([
            script.to_str().unwrap(),
            "sign",
            "--input",
            latest_json.to_str().unwrap(),
            "--output",
            latest_sig.to_str().unwrap(),
            "--key-file",
            priv_key.to_str().unwrap(),
        ])
        .output()
        .expect("node sign");
    assert!(out.status.success());

    let pub_b64 = fs::read_to_string(&pub_raw).expect("read pub raw");
    let pubkey = decode_ed25519_public_key(&pub_b64).expect("decode node raw base64 pubkey");
    let sig_b64 = fs::read_to_string(&latest_sig).expect("read node sig");

    assert!(
        verify_manifest_signature(manifest_bytes, &sig_b64, &pubkey).is_ok(),
        "Rust ring Ed25519 verifier must accept signature generated by scripts/release-manifest.mjs"
    );
}

#[tokio::test]
async fn updater_confirm_boot_health_clears_pending_flag_and_prunes_obsolete_versions() {
    let dir = TempDir::new().expect("tempdir");
    let updates_dir = dir.path().join("updates");
    let versions_dir = updates_dir.join("versions");
    for ver in ["0.1.0", "0.1.2", "0.1.5", "0.2.0", ".staging-0.2.1-tmp"] {
        let ver_dir = versions_dir.join(ver);
        fs::create_dir_all(&ver_dir).expect("create version dir");
        fs::write(ver_dir.join("vard_desktop.dll"), ver.as_bytes()).expect("write dummy dll");
    }

    let pending = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.2.0".to_owned()),
        previous_version: Some("0.1.5".to_owned()),
        pending_health_check: true,
        boot_attempts: 1,
        failed_versions: vec!["0.1.9".to_owned()],
        updated_at_epoch_secs: 1_700_000_000,
    };
    let active_path = updates_dir.join("active-release.json");
    fs::write(&active_path, serde_json::to_vec_pretty(&pending).unwrap())
        .expect("seed active-release.json");

    let cfg = UpdaterConfig {
        current_version: "0.2.0".to_owned(),
        launcher_version: Some("0.1.0".to_owned()),
        launcher_exe: Some(PathBuf::from("vard-desktop-thin")),
        rolled_back_from: None,
        target_id: Some(TARGET_WINDOWS_X86_64.to_owned()),
        default_manifest_url: "http://127.0.0.1:1/latest.json".to_owned(),
        public_key: Some([0u8; 32]),
        updates_dir: Some(updates_dir.clone()),
        proxy_url: None,
    };
    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );

    assert!(rt.confirm_boot_health_async());
    // One-shot guard: repeated calls are no-ops.
    assert!(!rt.confirm_boot_health_async());

    let deadline = Instant::now() + Duration::from_secs(5);
    while rt.is_health_check_in_flight() {
        assert!(Instant::now() < deadline, "health check timed out");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let after: ActiveReleaseState =
        serde_json::from_str(&fs::read_to_string(&active_path).expect("read active-release"))
            .expect("parse active-release");
    assert_eq!(after.active_version.as_deref(), Some("0.2.0"));
    assert_eq!(after.previous_version.as_deref(), Some("0.1.5"));
    assert!(!after.pending_health_check);
    assert_eq!(after.boot_attempts, 0);
    assert_eq!(after.failed_versions, vec!["0.1.9".to_owned()]);

    // Active, previous, and dot-prefixed temp entries remain; stale older versions are pruned.
    assert!(versions_dir.join("0.2.0").is_dir());
    assert!(versions_dir.join("0.1.5").is_dir());
    assert!(versions_dir.join(".staging-0.2.1-tmp").is_dir());
    assert!(!versions_dir.join("0.1.0").exists());
    assert!(!versions_dir.join("0.1.2").exists());

    // Re-running direct helper when already confirmed is a clean no-op.
    let second = confirm_boot_health_and_prune(&updates_dir).expect("second confirm");
    assert!(!second.confirmed);
    assert!(second.pruned_versions.is_empty());
}

#[tokio::test]
async fn updater_confirm_boot_health_emits_rollback_detected_when_launched_after_rollback() {
    let dir = TempDir::new().expect("tempdir");
    let updates_dir = dir.path().join("updates");
    fs::create_dir_all(&updates_dir).expect("create updates dir");
    let rolled_back = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.1.5".to_owned()),
        previous_version: None,
        pending_health_check: false,
        boot_attempts: 0,
        failed_versions: vec!["0.2.0".to_owned()],
        updated_at_epoch_secs: 1_700_000_123,
    };
    fs::write(
        updates_dir.join("active-release.json"),
        serde_json::to_vec_pretty(&rolled_back).unwrap(),
    )
    .expect("seed rolled-back active-release.json");

    let cfg = UpdaterConfig {
        current_version: "0.1.5".to_owned(),
        launcher_version: Some("0.1.0".to_owned()),
        launcher_exe: Some(PathBuf::from("vard-desktop-thin")),
        rolled_back_from: Some("0.2.0".to_owned()),
        target_id: Some(TARGET_WINDOWS_X86_64.to_owned()),
        default_manifest_url: "http://127.0.0.1:1/latest.json".to_owned(),
        public_key: Some([0u8; 32]),
        updates_dir: Some(updates_dir),
        proxy_url: None,
    };
    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );

    assert!(rt.confirm_boot_health_async());
    let deadline = Instant::now() + Duration::from_secs(5);
    while rt.is_health_check_in_flight() {
        assert!(Instant::now() < deadline, "health check timed out");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let events = rt.drain_events();
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            UpdateEvent::RollbackDetected {
                failed_version,
                active_version: Some(active),
            } if failed_version == "0.2.0" && active == "0.1.5"
        )),
        "expected RollbackDetected event, got {events:?}"
    );
}

#[test]
fn desktop_app_headless_skips_boot_health_confirm_while_live_first_frame_confirms() {
    let dir = TempDir::new().expect("tempdir");
    let updates_dir = dir.path().join("updates");
    let versions_dir = updates_dir.join("versions");
    for ver in ["0.1.0", "0.1.5", "0.2.0"] {
        fs::create_dir_all(versions_dir.join(ver)).expect("create version dir");
    }
    let active_path = updates_dir.join("active-release.json");
    let seeded = ActiveReleaseState {
        schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
        active_version: Some("0.2.0".to_owned()),
        previous_version: Some("0.1.5".to_owned()),
        pending_health_check: true,
        boot_attempts: 1,
        failed_versions: Vec::new(),
        updated_at_epoch_secs: 1_700_000_000,
    };
    fs::write(&active_path, serde_json::to_vec_pretty(&seeded).unwrap())
        .expect("seed active-release.json");

    let make_cfg = || UpdaterConfig {
        current_version: "0.2.0".to_owned(),
        launcher_version: Some("0.1.0".to_owned()),
        launcher_exe: Some(PathBuf::from("vard-desktop-thin")),
        rolled_back_from: None,
        target_id: Some(TARGET_WINDOWS_X86_64.to_owned()),
        default_manifest_url: "http://127.0.0.1:1/latest.json".to_owned(),
        public_key: Some([0u8; 32]),
        updates_dir: Some(updates_dir.clone()),
        proxy_url: None,
    };

    // 1. Default headless `DesktopApp` must NOT touch `active-release.json` or prune versions.
    let mut headless_app = DesktopApp::new_loopback();
    headless_app.host.set_updater_config(make_cfg());
    let mut headless_rt = rune::Runtime::new(
        headless_app,
        view,
        (960.0, 620.0),
        rune::Env::new(true, 1.0),
    );
    headless_rt.poll = Some(poll);
    headless_rt.frame(0.0);
    headless_rt.frame(0.05);
    std::thread::sleep(Duration::from_millis(80));
    let still_pending: ActiveReleaseState =
        serde_json::from_str(&fs::read_to_string(&active_path).unwrap()).unwrap();
    assert!(
        still_pending.pending_health_check && still_pending.boot_attempts == 1,
        "headless DesktopApp must never confirm boot health"
    );
    assert!(versions_dir.join("0.1.0").is_dir());

    // 2. Live `DesktopApp::with_boot_health_confirmation(true)` confirms health off-UI-thread
    //    after the first live frame renders and prunes stale `0.1.0`.
    let mut live_app = DesktopApp::new_loopback().with_boot_health_confirmation(true);
    live_app.host.set_updater_config(make_cfg());
    let mut live_rt = rune::Runtime::new(live_app, view, (960.0, 620.0), rune::Env::new(true, 1.0));
    live_rt.poll = Some(poll);
    // Frame 1 renders `view` (sets `first_live_frame_rendered`); Frame 2 runs `poll` and dispatches
    // `confirm_boot_health_async()`.
    live_rt.frame(0.0);
    live_rt.frame(0.05);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let cur: ActiveReleaseState =
            serde_json::from_str(&fs::read_to_string(&active_path).unwrap()).unwrap();
        if !cur.pending_health_check && cur.boot_attempts == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "live DesktopApp failed to confirm boot health in time; state={cur:?}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(versions_dir.join("0.2.0").is_dir());
    assert!(versions_dir.join("0.1.5").is_dir());
    assert!(!versions_dir.join("0.1.0").exists());
}

#[tokio::test]
async fn updater_fails_closed_when_public_key_is_missing() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");
    let updates_dir = dir.path().join("updates");

    let payload = build_zip_bytes(&[("vard_desktop.dll", b"v0.2.0")]);
    let manifest_bytes = build_manifest_bytes(
        "0.2.0",
        UpdateChannel::Stable,
        "0.1.0",
        server.url("/runtime.zip"),
        sha256_hex(&payload),
        payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);
    let manifest_hits = server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());

    let mut cfg = base_test_config(
        &server,
        &keypair,
        updates_dir.clone(),
        "0.1.0",
        Some("0.1.0"),
    );
    cfg.public_key = None;

    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );

    assert!(rt.trigger_check(UpdateSettings::default()));
    let events = wait_until_idle_and_collect(&mut rt).await;
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            UpdateEvent::Failed { message }
                if message == "当前构建未内置官方更新验证公钥，已拒绝校验更新清单。"
        )),
        "missing public key must fail closed with localized Chinese error, got {events:?}"
    );
    assert_eq!(
        manifest_hits.load(Ordering::SeqCst),
        0,
        "fail-closed check must not even issue HTTP requests"
    );
    assert!(!updates_dir.join("active-release.json").exists());
}

#[tokio::test]
async fn updater_rejects_non_https_manifest_url_and_non_https_redirect() {
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");

    // 1. Direct non-loopback HTTP manifest URL rejected before network I/O.
    let cfg_http = UpdaterConfig {
        current_version: "0.1.0".to_owned(),
        launcher_version: Some("0.1.0".to_owned()),
        launcher_exe: Some(PathBuf::from("vard-desktop-thin")),
        rolled_back_from: None,
        target_id: Some(TARGET_WINDOWS_X86_64.to_owned()),
        default_manifest_url: "http://updates.example.com/latest.json".to_owned(),
        public_key: Some(keypair.pubkey),
        updates_dir: Some(dir.path().join("updates-http")),
        proxy_url: None,
    };
    let mut rt_http = DesktopUpdaterRuntime::with_handle(
        cfg_http,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );
    assert!(rt_http.trigger_check(UpdateSettings::default()));
    let events_http = wait_until_idle_and_collect(&mut rt_http).await;
    assert!(
        events_http.iter().any(|ev| matches!(
            ev,
            UpdateEvent::Failed { message } if message.contains("HTTPS")
        )),
        "non-loopback http:// manifest URL must be rejected, got {events_http:?}"
    );

    // 2. Redirect to non-loopback HTTP URL rejected by custom redirect policy.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect server");
    let addr = listener.local_addr().expect("redirect addr");
    let redirect_task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://evil.example.com/latest.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    let cfg_redir = UpdaterConfig {
        current_version: "0.1.0".to_owned(),
        launcher_version: Some("0.1.0".to_owned()),
        launcher_exe: Some(PathBuf::from("vard-desktop-thin")),
        rolled_back_from: None,
        target_id: Some(TARGET_WINDOWS_X86_64.to_owned()),
        default_manifest_url: format!("http://{addr}/latest.json"),
        public_key: Some(keypair.pubkey),
        updates_dir: Some(dir.path().join("updates-redir")),
        proxy_url: None,
    };
    let mut rt_redir = DesktopUpdaterRuntime::with_handle(
        cfg_redir,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );
    assert!(rt_redir.trigger_check(UpdateSettings::default()));
    let events_redir = wait_until_idle_and_collect(&mut rt_redir).await;
    redirect_task.abort();
    assert!(
        events_redir.iter().any(|ev| matches!(
            ev,
            UpdateEvent::Failed { message } if message.contains("获取更新清单失败")
        )),
        "redirect to non-loopback HTTP must be rejected, got {events_redir:?}"
    );
}

#[test]
fn updater_enforces_real_byte_budget_on_zip_bomb_and_cleans_staging_dir() {
    let dir = TempDir::new().expect("tempdir");
    let updates_dir = dir.path().join("updates");

    // Craft a highly compressible zip (128 KiB of zeros -> < 1 KiB compressed), then forge its
    // local and central directory uncompressed size fields to a tiny value (64 bytes) so Pass 1's
    // header check alone would be fooled while Pass 2's real `Read::take` budget catches it!
    let raw_payload = vec![0u8; 128 * 1024];
    let mut zip_bytes = build_zip_bytes(&[("vard_desktop.dll", &raw_payload)]);

    let orig_size_le = (raw_payload.len() as u32).to_le_bytes();
    let forged_size_le = 64u32.to_le_bytes();
    let mut patched = 0usize;
    for i in 0..zip_bytes.len().saturating_sub(4) {
        if zip_bytes[i..i + 4] == orig_size_le {
            zip_bytes[i..i + 4].copy_from_slice(&forged_size_le);
            patched += 1;
        }
    }
    assert!(
        patched >= 2,
        "expected to patch local + central header uncompressed size, patched={patched}"
    );

    let zip_path = dir.path().join("forged-bomb.zip");
    fs::write(&zip_path, &zip_bytes).expect("write forged bomb zip");

    // Budget is 4 KiB; Pass 1 sees forged 64 bytes, Pass 2 reads actual stream and MUST fail closed.
    let err = extract_and_activate_release_with_budget(&zip_path, &updates_dir, "0.2.0", 4096)
        .expect_err("forged zip-bomb must be rejected by real decompressed byte budget");
    assert!(
        err.contains("超出安全上限"),
        "expected budget error in Chinese, got: {err}"
    );

    // Zero leftover `.staging-*` directories, zero version directory, and no active-release.json.
    assert!(!updates_dir.join("versions").join("0.2.0").exists());
    assert!(!updates_dir.join("active-release.json").exists());
    if updates_dir.join("versions").is_dir() {
        let entries: Vec<_> = fs::read_dir(updates_dir.join("versions"))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            entries.is_empty(),
            "staging directory must be removed on zip-bomb rejection, found {entries:?}"
        );
    }
}

#[tokio::test]
async fn updater_channel_switch_invalidates_cached_candidate_and_resets_stale_projection() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");

    let payload = build_zip_bytes(&[("vard_desktop.dll", b"v0.2.0")]);
    let manifest_bytes = build_manifest_bytes(
        "0.2.0",
        UpdateChannel::Stable,
        "0.1.0",
        server.url("/runtime.zip"),
        sha256_hex(&payload),
        payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);
    server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());
    let payload_hits = server.set_route("/runtime.zip", 200, payload);

    let vault_cfg = VaultBootstrapConfig {
        vault_path: dir.path().join("vault.vard"),
        home_dir: dir.path().join("home"),
        secret_store: Arc::new(InMemorySecretStore::new()),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut host = DesktopHost::new_with_vault(PaneId(1), "dev", Environment::Dev, vault_cfg);
    host.set_updater_config(base_test_config(
        &server,
        &keypair,
        dir.path().join("updates"),
        "0.1.0",
        Some("0.1.0"),
    ));
    let mut state = AppState::new(PaneId(1));

    // 1. CheckForUpdates caches 0.2.0 and enters UpdatePhase::Available.
    state.push_input(TickInput::Command(AppCommand::CheckForUpdates));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 1.0,
            dark: true,
        },
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while state.update_status.phase != UpdatePhase::Available {
        assert!(Instant::now() < deadline, "timed out waiting for Available");
        tokio::time::sleep(Duration::from_millis(15)).await;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: 1.1,
                dark: true,
            },
        );
    }

    // 2. Switch channel Stable -> Beta: must reset projection to Idle and clear cached candidate.
    state.push_input(TickInput::Command(AppCommand::UpdateSettingsChanged(
        UpdateSettings {
            channel: UpdateChannel::Beta,
            ..state.update_settings.clone()
        },
    )));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.0,
            dark: true,
        },
    );
    assert_eq!(state.update_status.phase, UpdatePhase::Idle);
    assert_eq!(state.update_status.available_version, None);

    // 3. Attempting to download now must fail cleanly without hitting the payload endpoint.
    state.push_input(TickInput::Command(AppCommand::DownloadAvailableUpdate));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.1,
            dark: true,
        },
    );
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.2,
            dark: true,
        },
    );
    assert_eq!(state.update_status.phase, UpdatePhase::Error);
    assert_eq!(payload_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn updater_auto_check_schedules_initial_and_periodic_checks_only_when_enabled() {
    let server = MockHttpServer::start().await;
    let keypair = TestKeypair::generate();
    let dir = TempDir::new().expect("tempdir");

    let payload = build_zip_bytes(&[("vard_desktop.dll", b"v0.1.0")]);
    let manifest_bytes = build_manifest_bytes(
        "0.1.0",
        UpdateChannel::Stable,
        "0.1.0",
        server.url("/runtime.zip"),
        sha256_hex(&payload),
        payload.len() as u64,
        UpdateKind::ThinRuntime,
    );
    let sig = keypair.sign_b64(&manifest_bytes);
    let manifest_hits = server.set_route("/latest.json", 200, manifest_bytes);
    server.set_route("/latest.json.sig", 200, sig.into_bytes());

    let cfg = base_test_config(
        &server,
        &keypair,
        dir.path().join("updates"),
        "0.1.0",
        Some("0.1.0"),
    );

    // 1. Default DesktopApp (auto_update_check = false) performs ZERO network requests.
    let mut headless_app = DesktopApp::new_loopback();
    headless_app.host.set_updater_config(cfg.clone());
    let mut headless_rt = rune::Runtime::new(
        headless_app,
        view,
        (960.0, 620.0),
        rune::Env::new(true, 1.0),
    );
    headless_rt.poll = Some(poll);
    headless_rt.frame(0.0);
    headless_rt.frame(4000.0);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        manifest_hits.load(Ordering::SeqCst),
        0,
        "default/headless DesktopApp must never trigger background auto update checks"
    );

    // 2. Live DesktopApp with `with_auto_update_check(true)` schedules initial check once unlocked
    //    and periodic re-checks every `check_interval_hours.max(1)` hours when idle.
    let mut live_app = DesktopApp::new_loopback().with_auto_update_check(true);
    live_app.host.set_updater_config(cfg);
    live_app
        .app_state
        .push_input(TickInput::Command(AppCommand::UpdateSettingsChanged(
            UpdateSettings {
                auto_check_enabled: true,
                check_interval_hours: 1,
                ..UpdateSettings::default()
            },
        )));
    let mut live_rt = rune::Runtime::new(live_app, view, (960.0, 620.0), rune::Env::new(true, 1.0));
    live_rt.poll = Some(poll);
    // Note: `rune::Runtime::frame(dt)` advances the virtual clock by delta `dt` seconds.
    live_rt.frame(1.0);

    let deadline = Instant::now() + Duration::from_secs(10);
    while live_rt.state.app_state.update_status.phase != UpdatePhase::UpToDate
        || live_rt.state.host.updater_is_in_flight()
    {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for initial auto-check; phase={:?}",
            live_rt.state.app_state.update_status.phase
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        live_rt.frame(0.05);
    }
    let hits_after_initial = manifest_hits.load(Ordering::SeqCst);
    assert_eq!(hits_after_initial, 1);

    // 30 minutes later (< 1 hour interval): no re-check.
    live_rt.frame(1800.0);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(manifest_hits.load(Ordering::SeqCst), hits_after_initial);

    // Another 31 minutes later (total > 1 hour since initial check): periodic re-check fires.
    live_rt.frame(1860.0);
    let deadline = Instant::now() + Duration::from_secs(10);
    while manifest_hits.load(Ordering::SeqCst) < 2 || live_rt.state.host.updater_is_in_flight() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for periodic auto-check"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        live_rt.frame(0.05);
    }
    assert_eq!(manifest_hits.load(Ordering::SeqCst), 2);

    // While staged (`ReadyToRestart`), advancing another 2 hours must NOT trigger a re-check.
    live_rt.state.app_state.update_status.phase = UpdatePhase::ReadyToRestart;
    live_rt.state.app_state.update_status.staged_version = Some("0.2.0".to_owned());
    let hits_before_staged = manifest_hits.load(Ordering::SeqCst);
    live_rt.frame(7200.0);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(manifest_hits.load(Ordering::SeqCst), hits_before_staged);
}

#[tokio::test]
async fn updater_config_debug_and_proxy_error_redact_credentials() {
    let dir = TempDir::new().expect("tempdir");
    let cfg = UpdaterConfig {
        current_version: "0.1.0".to_owned(),
        launcher_version: Some("0.1.0".to_owned()),
        launcher_exe: None,
        rolled_back_from: None,
        target_id: Some(TARGET_WINDOWS_X86_64.to_owned()),
        default_manifest_url: "https://user:manifest_secret@example.com/latest.json".to_owned(),
        public_key: Some([0x11u8; 32]),
        updates_dir: Some(dir.path().join("updates")),
        proxy_url: Some("not-a-valid-scheme://alice:proxy_secret@proxy.local:99999".to_owned()),
    };
    let dbg = format!("{cfg:?}");
    assert!(
        !dbg.contains("manifest_secret"),
        "Debug leaked manifest secret: {dbg}"
    );
    assert!(
        !dbg.contains("proxy_secret"),
        "Debug leaked proxy secret: {dbg}"
    );
    assert!(dbg.contains("***@example.com"));
    assert!(dbg.contains("***@proxy.local:99999"));

    let mut rt = DesktopUpdaterRuntime::with_handle(
        cfg,
        tokio::runtime::Handle::current(),
        Arc::new(Mutex::new(None)),
    );
    assert!(rt.trigger_check(UpdateSettings::default()));
    let events = wait_until_idle_and_collect(&mut rt).await;
    let err_msg = events
        .iter()
        .find_map(|ev| match ev {
            UpdateEvent::Failed { message } => Some(message.as_str()),
            _ => None,
        })
        .expect("invalid proxy must emit Failed event");
    assert!(
        !err_msg.contains("proxy_secret"),
        "proxy error message leaked credentials: {err_msg}"
    );
    assert!(
        err_msg.contains("***@proxy.local:99999"),
        "proxy error message should show redacted host: {err_msg}"
    );
}
