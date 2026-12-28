use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::audit::{AuditKind, AuditRow};
use app_kernel::{
    ChallengeId, Environment, HostDraft, HostId, SftpEditId, SftpEvent, SftpTransferDirection,
    SftpTransferId, SftpTransferItem, SftpTransferStatus, TunnelEvent, TunnelId, TunnelStatus,
    VaultHost,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use ssh_core::{AuthChallenge, AuthChallengeKind, AuthResponse};
use tempfile::TempDir;
use tokio::sync::oneshot;
use vard_desktop::audit::Format;
use vard_desktop::audit_view::{
    AUDIT_CLOSE_BTN_KEY, AUDIT_ENV_PROD_KEY, AUDIT_EXPORT_CSV_BTN_KEY, AUDIT_EXPORT_JSON_BTN_KEY,
    AUDIT_HOST_FILTER_KEY, AUDIT_MODAL_KEY, AUDIT_OPEN_CAST_BTN_KEY, AUDIT_TAB_LOG_KEY,
    AUDIT_TAB_REPLAY_KEY, AUDIT_TRIGGER_BTN_KEY, AuditViewTab, REPLAY_CANVAS_KEY,
    REPLAY_NEXT_MARKER_BTN_KEY, REPLAY_PLAY_BTN_KEY, REPLAY_PREV_MARKER_BTN_KEY,
    REPLAY_SCRUBBER_KEY, audit_kind_btn_key, replay_marker_chip_key, replay_recording_btn_key,
    replay_speed_btn_key,
};
use vard_desktop::auth_dialog::AuthDialogAction;
use vard_desktop::danger_dialog::DangerDialogAction;
use vard_desktop::headless_scenes::{scene_audit_log_viewer, scene_cast_session_replay};
use vard_desktop::tick::TickInput;
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{DEFAULT_WINDOW_SIZE, DesktopApp, on_key_capture, view};
use vault_core::{Argon2Params, InMemorySecretStore};
use vt_core::replay::Speed;
use vt_core::{TerminalKey, TerminalModifiers};

fn build_persistent_vault_app(tmp: &TempDir) -> DesktopApp {
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    let cfg = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut app = DesktopApp::new_workspace_with_vault(cfg);
    app.step_tick_for_test(0.01);
    app
}

fn wait_audit_settled(app: &mut DesktopApp, t: &mut f64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        app.step_tick_for_test(*t);
        *t += 1.0 / 60.0;
        if !app.app_state.audit_view.has_pending_work() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for audit worker reply");
}

fn wait_replay_condition(
    app: &mut DesktopApp,
    t: &mut f64,
    mut pred: impl FnMut(&vard_desktop::audit_view::AuditViewState) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        app.step_tick_for_test(*t);
        *t += 1.0 / 60.0;
        if pred(&app.app_state.audit_view) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for replay condition");
}

fn settle_frames(rt: &mut Runtime<DesktopApp>, start_t: f64) -> f64 {
    let mut t = start_t + 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    t
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected clickable key `{key}` in presented tree"))
        .0;
    let cx = rect[0] + rect[2] * 0.5;
    let cy = rect[1] + rect[3] * 0.5;
    rt.pointer_move(cx, cy);
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    *t = settle_frames(rt, *t);
}

fn assert_rect_inside_viewport(
    rt: &Runtime<DesktopApp>,
    key: &str,
    win_w: f32,
    win_h: f32,
) -> [f32; 4] {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected key `{key}` in presented tree"))
        .0;
    assert!(
        rect[2] > 0.0 && rect[3] > 0.0,
        "key `{key}` must have positive bounds, got {rect:?}"
    );
    assert!(
        rect[0] >= -1.0
            && rect[1] >= -1.0
            && rect[0] + rect[2] <= win_w + 1.0
            && rect[1] + rect[3] <= win_h + 1.0,
        "key `{key}` bounds {rect:?} must stay inside viewport {win_w}x{win_h}"
    );
    rect
}

fn write_sample_cast(path: &Path) {
    let payload = concat!(
        "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1744279200}\n",
        "[0.0,\"o\",\"\\u001b]133;A\\u0007$ echo first\\r\\n\"]\n",
        "[0.2,\"i\",\"super-secret-password\\r\"]\n",
        "[0.5,\"o\",\"\\u001b]133;C\\u0007alpha-line\\r\\n\"]\n",
        "[1.0,\"r\",\"92x28\"]\n",
        "[1.2,\"o\",\"\\u001b]133;D;0\\u0007beta-line\\r\\n\"]\n",
        "[2.0,\"m\",\"deploy-done\"]\n"
    );
    fs::write(path, payload).expect("write sample .cast");
}

#[test]
fn audit_log_captures_all_four_event_families_redacts_secrets_filters_and_exports_json_csv() {
    let tmp = TempDir::new().expect("tempdir");
    let mut app = build_persistent_vault_app(&tmp);
    let mut t = 0.05;

    let make_host_draft =
        |alias: &str, label: Option<&str>, hostname: &str, env: Environment| HostDraft {
            host_id: None,
            alias: alias.to_owned(),
            label: label.map(str::to_owned),
            hostname: hostname.to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: env,
            group_id: None,
            tags: vec![],
            jump_chain: None,
            auth_mode: app_kernel::HostAuthMode::Agent,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: None,
            clear_totp_secret: false,
            forward_agent: None,
            export_to_ssh_config: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy_mode: app_kernel::HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        };

    // Seed a Production Host and a Host whose alias contains credential-shaped text.
    let prod_host: HostId = app
        .host
        .upsert_host(make_host_draft(
            "prod-db-01",
            Some("Prod DB 01"),
            "10.10.1.10",
            Environment::Prod,
        ))
        .expect("create prod host");

    let secret_host: HostId = app
        .host
        .upsert_host(make_host_draft(
            "Bearer tok_123456",
            None,
            "10.10.1.99",
            Environment::Staging,
        ))
        .expect("create secret-shaped host");

    // 1. Danger Guard block + override decision on loopback pane.
    let mut guard_app = DesktopApp::new_loopback();
    let mut pt = 0.05;
    guard_app.step_tick_for_test(pt);
    pt += 0.05;
    guard_app
        .app_state
        .push_input(TickInput::Paste("rm -rf /var/lib/postgresql\n".to_owned()));
    guard_app.step_tick_for_test(pt);
    pt += 0.05;
    assert!(
        guard_app.app_state.danger_dialog.is_open(),
        "dangerous paste must trigger Danger Guard"
    );
    guard_app
        .app_state
        .push_input(TickInput::DangerDialog(DangerDialogAction::ConfirmExecute));
    guard_app.step_tick_for_test(pt);
    pt += 0.05;
    guard_app.open_audit_viewer(AuditViewTab::AuditLog);
    wait_audit_settled(&mut guard_app, &mut pt);
    let guard_kinds: Vec<AuditKind> = guard_app
        .app_state
        .audit_view
        .rows
        .iter()
        .map(|r| r.kind)
        .collect();
    assert!(
        guard_kinds.contains(&AuditKind::DangerBlocked),
        "expected DangerBlocked audit entry, got {guard_kinds:?}"
    );
    assert!(
        guard_kinds.contains(&AuditKind::DangerOverride),
        "expected DangerOverride audit entry, got {guard_kinds:?}"
    );

    // 2. SFTP upload + safe-edit overwrite events on persistent vault app.
    app.host
        .inject_sftp_event_for_test(SftpEvent::TransferUpdated(SftpTransferItem {
            id: SftpTransferId(1),
            host_id: prod_host,
            direction: SftpTransferDirection::Upload,
            local_path: PathBuf::from("/tmp/release.tar.gz"),
            remote_path: "/srv/release.tar.gz".to_owned(),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 1024,
            total_bytes: Some(1024),
            resumed_from_offset: 0,
            status: SftpTransferStatus::Completed,
            is_recursive: false,
            files_completed: 1,
            total_files: Some(1),
            current_file: None,
        }));
    app.host
        .inject_sftp_event_for_test(SftpEvent::EditUploadCompleted {
            edit_id: SftpEditId(7),
            host_id: prod_host,
            remote_path: "/etc/nginx/nginx.conf".to_owned(),
            new_baseline_content: "worker_processes auto;\n".to_owned(),
            new_baseline_hash: "sha256:demo".to_owned(),
            new_mtime: Some(1_744_279_200),
            new_size: 23,
        });
    app.step_tick_for_test(t);
    t += 0.05;

    // 3. Tunnel start + stop lifecycle events (including secret-shaped alias redaction).
    app.host
        .inject_tunnel_event_for_test(TunnelEvent::StatusChanged {
            tunnel_id: TunnelId(42),
            host_id: secret_host,
            status: TunnelStatus::Active,
            effective_bind_port: Some(15432),
        });
    app.host
        .inject_tunnel_event_for_test(TunnelEvent::StatusChanged {
            tunnel_id: TunnelId(42),
            host_id: secret_host,
            status: TunnelStatus::Stopped,
            effective_bind_port: None,
        });
    app.step_tick_for_test(t);
    t += 0.05;

    // 4. known_hosts TOFU approve + mismatch override approvals.
    let (tx_tofu, mut rx_tofu) = oneshot::channel::<AuthResponse>();
    app.app_state.auth_dialog.enqueue(AuthChallenge {
        id: ChallengeId(101),
        host_id: prod_host,
        kind: AuthChallengeKind::HostKeyTofu {
            fingerprint: "SHA256:abc123".to_owned(),
        },
        reply: tx_tofu,
    });
    app.app_state
        .push_input(TickInput::AuthDialog(AuthDialogAction::AcceptTofu));
    app.step_tick_for_test(t);
    t += 0.05;
    assert_eq!(rx_tofu.try_recv().ok(), Some(AuthResponse::Accept));

    let (tx_mm, mut rx_mm) = oneshot::channel::<AuthResponse>();
    app.app_state.auth_dialog.enqueue(AuthChallenge {
        id: ChallengeId(102),
        host_id: prod_host,
        kind: AuthChallengeKind::HostKeyMismatch {
            expected: "SHA256:old".to_owned(),
            actual: "SHA256:new".to_owned(),
        },
        reply: tx_mm,
    });
    app.app_state
        .push_input(TickInput::AuthDialog(AuthDialogAction::ArmMismatchOverride));
    app.app_state.push_input(TickInput::AuthDialog(
        AuthDialogAction::ConfirmMismatchOverride,
    ));
    app.step_tick_for_test(t);
    t += 0.05;
    assert_eq!(
        rx_mm.try_recv().ok(),
        Some(AuthResponse::ConfirmHostKeyOverride)
    );

    // Also record an explicit SFTP delete with a secret-containing alias to verify redaction.
    app.host.record_audit_at_for_test(
        1_744_279_500,
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        Environment::Prod,
        AuditKind::SftpDelete,
    );

    // Open Audit viewer and verify all entries persisted and secrets were redacted on disk.
    app.open_audit_viewer(AuditViewTab::AuditLog);
    wait_audit_settled(&mut app, &mut t);

    let kinds: Vec<AuditKind> = app
        .app_state
        .audit_view
        .rows
        .iter()
        .map(|r| r.kind)
        .collect();
    assert!(kinds.contains(&AuditKind::SftpUpload));
    assert!(kinds.contains(&AuditKind::SftpOverwrite));
    assert!(kinds.contains(&AuditKind::SftpDelete));
    assert!(kinds.contains(&AuditKind::TunnelStarted));
    assert!(kinds.contains(&AuditKind::TunnelStopped));
    assert!(kinds.contains(&AuditKind::KnownHostApproved));
    assert!(kinds.contains(&AuditKind::KnownHostOverride));

    let raw_jsonl = fs::read_to_string(tmp.path().join("audit.jsonl")).expect("read audit.jsonl");
    assert!(!raw_jsonl.contains("Bearer"));
    assert!(!raw_jsonl.contains("tok_123456"));
    assert!(!raw_jsonl.contains("OPENSSH PRIVATE KEY"));
    assert!(raw_jsonl.contains("[已隐藏]"));

    // Filter to Prod + KnownHostOverride and export both JSON and CSV via headless seam.
    app.app_state.audit_view.filter.environment = Some(Environment::Prod);
    app.app_state.audit_view.filter.kind = Some(AuditKind::KnownHostOverride);
    app.app_state.audit_view.filter.host = "PROD-DB".to_owned();

    let json_out = tmp.path().join("prod-override.json");
    app.export_audit_log_to(json_out.clone(), Format::Json);
    wait_audit_settled(&mut app, &mut t);
    let exported_rows: Vec<AuditRow> =
        serde_json::from_str(&fs::read_to_string(&json_out).expect("read json export"))
            .expect("valid json export");
    assert_eq!(exported_rows.len(), 1);
    assert_eq!(exported_rows[0].host(), "prod-db-01");
    assert_eq!(exported_rows[0].kind, AuditKind::KnownHostOverride);
    assert!(
        app.app_state
            .audit_view
            .notice
            .as_deref()
            .is_some_and(|n| n.contains("已导出 1 条"))
    );

    let csv_out = tmp.path().join("prod-override.csv");
    app.export_audit_log_to(csv_out.clone(), Format::Csv);
    wait_audit_settled(&mut app, &mut t);
    let csv_data = fs::read_to_string(&csv_out).expect("read csv export");
    let csv_lines: Vec<&str> = csv_data.lines().collect();
    assert_eq!(csv_lines.len(), 2, "expected header + 1 row: {csv_data}");
    assert_eq!(csv_lines[0], "timestamp,host,environment,kind,summary");
    assert!(csv_lines[1].contains("prod-db-01"));
    assert!(csv_lines[1].contains("known_host_override"));
}

#[test]
fn cast_replay_viewer_loads_seeks_scales_jumps_markers_and_traps_keys() {
    let tmp = TempDir::new().expect("tempdir");
    let cast_path = tmp.path().join("session.cast");
    write_sample_cast(&cast_path);

    let mut app = DesktopApp::new_loopback();
    let mut t = 0.05;
    app.step_tick_for_test(t);
    t += 0.05;

    app.open_cast_replay_file(cast_path.clone());
    assert!(app.app_state.audit_view.open);
    assert!(app.app_state.has_blocking_modal());
    assert_eq!(app.app_state.audit_view.tab, AuditViewTab::Replay);

    // Initial frame arrives off UI thread without blocking.
    wait_replay_condition(&mut app, &mut t, |v| v.replay_frame.is_some());
    let initial = app.app_state.audit_view.replay_frame.as_ref().unwrap();
    assert_eq!(initial.duration, Duration::from_secs(2));
    assert_eq!(initial.markers.len(), 4);
    assert!(!initial.playing);
    assert_eq!(initial.speed, Speed::Normal);
    assert!(initial.snapshot.grid.plain_text().contains("echo first"));
    assert!(
        !initial
            .snapshot
            .grid
            .plain_text()
            .contains("super-secret-password")
    );

    // Jump to next OSC 133 marker (0.5s -> Output).
    assert!(app.app_state.audit_view.replay_jump_next_marker());
    wait_replay_condition(&mut app, &mut t, |v| {
        v.replay_frame
            .as_ref()
            .is_some_and(|f| f.position == Duration::from_millis(500))
    });
    assert!(
        app.app_state
            .audit_view
            .replay_frame
            .as_ref()
            .unwrap()
            .snapshot
            .grid
            .plain_text()
            .contains("alpha-line")
    );

    // Jump again via Right arrow key (1.2s -> Finished, after resize to 92x28).
    app.app_state.push_input(TickInput::Key {
        key: TerminalKey::Right,
        mods: TerminalModifiers::default(),
    });
    wait_replay_condition(&mut app, &mut t, |v| {
        v.replay_frame
            .as_ref()
            .is_some_and(|f| f.position == Duration::from_millis(1200))
    });
    let after_resize = app.app_state.audit_view.replay_frame.as_ref().unwrap();
    assert_eq!(after_resize.snapshot.cols, 92);
    assert!(
        after_resize
            .snapshot
            .grid
            .plain_text()
            .contains("beta-line")
    );

    // Speed change to 4x and toggle play via Space key.
    assert!(app.app_state.audit_view.replay_set_speed(Speed::Quadruple));
    app.app_state.push_input(TickInput::Key {
        key: TerminalKey::Text(" ".to_owned()),
        mods: TerminalModifiers::default(),
    });
    wait_replay_condition(&mut app, &mut t, |v| {
        v.replay_frame
            .as_ref()
            .is_some_and(|f| f.speed == Speed::Quadruple)
    });

    // Seek back to 0.0s and confirm resize state restored to 80 cols.
    assert!(app.app_state.audit_view.replay_seek(Duration::ZERO));
    wait_replay_condition(&mut app, &mut t, |v| {
        v.replay_frame
            .as_ref()
            .is_some_and(|f| f.position == Duration::ZERO && f.snapshot.cols == 80)
    });

    // Escape closes the modal and clears blocking state.
    app.app_state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::default(),
    });
    app.step_tick_for_test(t);
    assert!(!app.app_state.audit_view.open);
    assert!(!app.app_state.has_blocking_modal());
}

#[test]
fn headless_audit_and_replay_scenes_render_inside_standard_and_short_viewports() {
    for (win_w, win_h) in [DEFAULT_WINDOW_SIZE, (1140.0, 420.0)] {
        // 1. Audit Log viewer scene + interactive environment/kind filter clicks + launch replay.
        let mut app = DesktopApp::new_loopback();
        scene_audit_log_viewer(&mut app);
        let mut rt = Runtime::new(app, view, (win_w, win_h), Env::new(true, 1.0));
        rt.on_key = Some(on_key_capture);
        let mut t = settle_frames(&mut rt, 0.2);

        assert_rect_inside_viewport(&rt, AUDIT_TRIGGER_BTN_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rt, AUDIT_MODAL_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rt, AUDIT_TAB_LOG_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rt, AUDIT_TAB_REPLAY_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rt, AUDIT_OPEN_CAST_BTN_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rt, AUDIT_CLOSE_BTN_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rt, AUDIT_HOST_FILTER_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rt, AUDIT_ENV_PROD_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rt, AUDIT_EXPORT_JSON_BTN_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rt, AUDIT_EXPORT_CSV_BTN_KEY, win_w, win_h);
        assert_rect_inside_viewport(
            &rt,
            audit_kind_btn_key(AuditKind::DangerOverride),
            win_w,
            win_h,
        );

        // Click PROD filter and verify async filtered rows update.
        click_key(&mut rt, AUDIT_ENV_PROD_KEY, &mut t);
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            rt.update(|app, _| {
                app.step_tick_for_test(t);
            });
            rt.frame(t);
            t += 0.05;
            if !rt.state.app_state.audit_view.has_pending_work()
                && rt
                    .state
                    .app_state
                    .audit_view
                    .rows
                    .iter()
                    .all(|r| r.environment == Environment::Prod)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!rt.state.app_state.audit_view.rows.is_empty());
        assert!(
            rt.state
                .app_state
                .audit_view
                .rows
                .iter()
                .all(|r| r.environment == Environment::Prod)
        );

        // One-click recording launch from the audit tab (on tall viewport where row is visible).
        if win_h >= 600.0 && rt.presented(&replay_recording_btn_key(0)).is_some() {
            click_key(&mut rt, &replay_recording_btn_key(0), &mut t);
            assert_eq!(rt.state.app_state.audit_view.tab, AuditViewTab::Replay);
        }

        // 2. Cast Session Replay scene: verify playback controls stay inside viewport even at 1140x420!
        let mut replay_app = DesktopApp::new_loopback();
        scene_cast_session_replay(&mut replay_app);
        let mut rrt = Runtime::new(replay_app, view, (win_w, win_h), Env::new(true, 1.0));
        rrt.on_key = Some(on_key_capture);
        let mut rt_t = settle_frames(&mut rrt, 0.2);

        assert_rect_inside_viewport(&rrt, AUDIT_MODAL_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rrt, REPLAY_CANVAS_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rrt, REPLAY_SCRUBBER_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rrt, REPLAY_PLAY_BTN_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rrt, REPLAY_PREV_MARKER_BTN_KEY, win_w, win_h);
        assert_rect_inside_viewport(&rrt, REPLAY_NEXT_MARKER_BTN_KEY, win_w, win_h);
        for speed in Speed::ALL {
            assert_rect_inside_viewport(&rrt, replay_speed_btn_key(speed), win_w, win_h);
        }

        // Click 2x speed pill and verify worker applies it.
        click_key(&mut rrt, replay_speed_btn_key(Speed::Double), &mut rt_t);
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            rrt.update(|app, _| {
                app.step_tick_for_test(rt_t);
            });
            rrt.frame(rt_t);
            rt_t += 0.05;
            if rrt
                .state
                .app_state
                .audit_view
                .replay_frame
                .as_ref()
                .is_some_and(|f| f.speed == Speed::Double)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            rrt.state
                .app_state
                .audit_view
                .replay_frame
                .as_ref()
                .unwrap()
                .speed,
            Speed::Double
        );

        // On tall viewport, clicking marker chip 0 seeks to 0.0s.
        if win_h >= 600.0 && rrt.presented(&replay_marker_chip_key(0)).is_some() {
            click_key(&mut rrt, &replay_marker_chip_key(0), &mut rt_t);
        }

        // Escape dismisses cleanly via key capture.
        rrt.key(KeyEvent {
            key: Key::Escape,
            mods: Mods::NONE,
        });
        rt_t = settle_frames(&mut rrt, rt_t);
        assert!(!rrt.state.app_state.audit_view.open);
        let _ = rt_t;
    }
}

#[test]
fn large_cast_replay_auto_fits_inside_modal_without_overflow_and_toggles_actual_size() {
    use vard_desktop::audit_view::REPLAY_ZOOM_BTN_KEY;

    let tmp = TempDir::new().expect("temp dir");
    let cast_path = tmp.path().join("wide-session.cast");
    let mut cast = String::from(
        "{\"version\":2,\"width\":160,\"height\":48,\"timestamp\":1744279200,\"title\":\"wide-prod-session\"}\n",
    );
    for row in 0..48 {
        let line = format!(
            "[0.{:03},\"o\",\"row-{:02} | {} END\\r\\n\"]\n",
            row + 1,
            row,
            "x".repeat(140)
        );
        cast.push_str(&line);
    }
    fs::write(&cast_path, cast).expect("write wide cast");

    let mut app = DesktopApp::new_loopback();
    app.open_cast_replay_file(cast_path);

    let mut rt = Runtime::new(app, view, (1140.0, 740.0), Env::new(true, 1.0));
    rt.on_key = Some(on_key_capture);
    let mut t = 0.05;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        rt.update(|app, _| {
            app.step_tick_for_test(t);
        });
        rt.frame(t);
        t += 0.05;
        if rt.state.app_state.audit_view.replay_frame.is_some()
            && !rt.state.app_state.audit_view.replay_loading
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    t = settle_frames(&mut rt, t);

    assert!(
        !rt.state.app_state.audit_view.replay_actual_size,
        "replay should default to auto-fit mode"
    );

    let modal = rt
        .presented(AUDIT_MODAL_KEY)
        .expect("audit modal presented")
        .0;
    let frame = rt
        .presented("cast-replay-terminal-frame")
        .expect("replay terminal frame presented")
        .0;
    assert!(
        frame[0] >= modal[0] - 0.5
            && frame[1] >= modal[1] - 0.5
            && frame[0] + frame[2] <= modal[0] + modal[2] + 0.5
            && frame[1] + frame[3] <= modal[1] + modal[3] + 0.5,
        "auto-fitted 160x48 replay frame {frame:?} must stay strictly inside modal {modal:?}"
    );

    // Toggle to 1:1 actual size -> canvas container must still stay clipped inside the modal.
    click_key(&mut rt, REPLAY_ZOOM_BTN_KEY, &mut t);
    t = settle_frames(&mut rt, t);
    assert!(rt.state.app_state.audit_view.replay_actual_size);
    let canvas_1x = rt
        .presented(REPLAY_CANVAS_KEY)
        .expect("replay canvas presented in 1:1 mode")
        .0;
    assert!(
        canvas_1x[0] >= modal[0] - 0.5 && canvas_1x[0] + canvas_1x[2] <= modal[0] + modal[2] + 0.5,
        "1:1 replay canvas container {canvas_1x:?} must remain bounded within modal {modal:?}"
    );

    // Toggle back to auto-fit.
    click_key(&mut rt, REPLAY_ZOOM_BTN_KEY, &mut t);
    let _ = settle_frames(&mut rt, t);
    assert!(!rt.state.app_state.audit_view.replay_actual_size);
}
