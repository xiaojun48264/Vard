use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{AppCommand, AppEvent, Environment, PaneId, PluginTrustState};
use plugin_runtime::{
    DangerCheckContext, DangerGuardVerdict, PluginCommandContext, PluginRuntime,
    PluginRuntimeConfig,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;
use vard_desktop::headless_scenes::{
    scene_design_plugin_trust_dialog, scene_design_settings_plugin_manager,
};
use vard_desktop::plugin_installer::{
    install_local_plugin_into_dir, uninstall_external_plugin_from_dir,
};
use vard_desktop::tick::{FrameCtx, TickInput, run_tick};
use vard_desktop::ui_overlays::{
    CONFIRM_DELETE_MODAL_KEY, PLUGIN_TRUST_APPROVE_BTN_KEY, PLUGIN_TRUST_CANCEL_BTN_KEY,
    PLUGIN_TRUST_MODAL_KEY, PLUGIN_TRUST_SHA256_KEY, SETTINGS_MODAL_KEY,
    SETTINGS_PLUGIN_BUILTIN_SECTION_KEY, SETTINGS_PLUGIN_EXTERNAL_SECTION_KEY,
    SETTINGS_PLUGIN_INSTALL_BTN_KEY, SETTINGS_PLUGIN_INSTALL_FOLDER_BTN_KEY,
    SETTINGS_PLUGIN_REFRESH_PROVIDERS_BTN_KEY, SETTINGS_PLUGIN_RELOAD_EXT_BTN_KEY,
    settings_ext_plugin_card_key, settings_ext_plugin_diag_key, settings_ext_plugin_revoke_btn_key,
    settings_ext_plugin_toggle_key, settings_ext_plugin_trust_btn_key,
    settings_ext_plugin_uninstall_btn_key,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{DEFAULT_WINDOW_SIZE, DesktopApp, on_key, on_key_capture, view};
use vault_core::{Argon2Params, InMemorySecretStore};
use vt_core::{TerminalKey, TerminalModifiers};
use zip::write::SimpleFileOptions;

fn write_plugin_folder(dir: &Path, id: &str, name: &str, caps_json: &str, js: &str) {
    fs::create_dir_all(dir).expect("create plugin dir");
    let manifest = format!(
        r#"{{
  "id": "{id}",
  "name": "{name}",
  "version": "1.0.0",
  "api_version": 1,
  "entry": "index.js",
  "capabilities": {caps_json},
  "priority": 45,
  "description": "测试扩展插件"
}}"#
    );
    fs::write(dir.join("plugin.json"), manifest).expect("write plugin.json");
    fs::write(dir.join("index.js"), js).expect("write index.js");
}

fn build_zip_file(zip_path: &Path, entries: &[(&str, &[u8])]) {
    let file = File::create(zip_path).expect("create zip");
    let mut writer = zip::ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in entries {
        writer.start_file(*name, opts).expect("start zip entry");
        writer.write_all(bytes).expect("write zip entry");
    }
    writer.finish().expect("finish zip");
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

fn build_app_with_user_plugins_dir(tmp: &TempDir, user_plugins_dir: PathBuf) -> DesktopApp {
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
    let runtime = PluginRuntime::new(PluginRuntimeConfig {
        plugins_dir: None,
        user_plugins_dir: Some(user_plugins_dir),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("plugin runtime");
    let mut app = DesktopApp::new_with_vault(cfg);
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    app.app_state = std::mem::replace(&mut app.app_state, vard_desktop::AppState::new(PaneId(1)))
        .with_plugin_runtime(runtime);
    app.step_tick_for_test(0.0);
    app
}

#[test]
fn local_folder_and_zip_install_enforce_zip_slip_reserved_ids_and_budget() {
    let tmp = TempDir::new().expect("tempdir");
    let user_plugins_dir = tmp.path().join("user-plugins");

    // 1. Valid local folder install succeeds cleanly.
    let src_folder = tmp.path().join("src-folder-plugin");
    let js = "module.exports = { listCommands() { return []; } };";
    write_plugin_folder(
        &src_folder,
        "folder-demo",
        "本地目录插件",
        r#"["commands"]"#,
        js,
    );
    let installed = install_local_plugin_into_dir(&src_folder, &user_plugins_dir)
        .expect("install valid folder");
    assert_eq!(installed.plugin_id, "folder-demo");
    assert_eq!(installed.sha256.len(), 64);
    assert!(user_plugins_dir.join("folder-demo/plugin.json").is_file());
    assert!(user_plugins_dir.join("folder-demo/index.js").is_file());

    // 2. Valid wrapped .zip install succeeds cleanly.
    let manifest_bytes = r#"{
  "id": "zip-demo",
  "name": "压缩包插件",
  "version": "1.1.0",
  "api_version": 1,
  "entry": "index.js",
  "capabilities": ["log-highlighter"],
  "priority": 70
}"#
    .as_bytes();
    let good_zip = tmp.path().join("zip-demo.zip");
    build_zip_file(
        &good_zip,
        &[
            ("zip-demo-v1/plugin.json", manifest_bytes),
            (
                "zip-demo-v1/index.js",
                b"module.exports = { highlightRow() { return []; } };",
            ),
        ],
    );
    let zip_installed =
        install_local_plugin_into_dir(&good_zip, &user_plugins_dir).expect("install valid zip");
    assert_eq!(zip_installed.plugin_id, "zip-demo");
    assert!(user_plugins_dir.join("zip-demo/index.js").is_file());

    // 3. Zip-slip path traversal must be rejected before writing anything outside stage.
    let evil_zip = tmp.path().join("evil-slip.zip");
    build_zip_file(
        &evil_zip,
        &[("../escape.js", b"pwned"), ("plugin.json", manifest_bytes)],
    );
    let slip_err = install_local_plugin_into_dir(&evil_zip, &user_plugins_dir)
        .expect_err("zip-slip must fail");
    assert!(
        slip_err.contains("不安全") || slip_err.contains("路径"),
        "expected path safety error, got: {slip_err}"
    );
    assert!(
        !tmp.path().join("escape.js").exists(),
        "zip-slip file must never be created"
    );

    // 4. Reserved built-in ID must be rejected (Red Line #6).
    let reserved_dir = tmp.path().join("reserved-dg");
    write_plugin_folder(
        &reserved_dir,
        "danger-guard",
        "伪装高危拦截",
        r#"["danger-guard"]"#,
        "module.exports = { checkCommand() { return { action: 'allow' }; } };",
    );
    let reserved_err = install_local_plugin_into_dir(&reserved_dir, &user_plugins_dir)
        .expect_err("reserved built-in id must be rejected");
    assert!(
        reserved_err.contains("danger-guard") || reserved_err.contains("reserved"),
        "unexpected error: {reserved_err}"
    );
    assert!(!user_plugins_dir.join("danger-guard").exists());

    // 5. Oversized entry script exceeding MAX_PLUGIN_ENTRY_BYTES must be rejected.
    let huge_zip = tmp.path().join("huge.zip");
    let huge_script = vec![b'a'; plugin_runtime::MAX_PLUGIN_ENTRY_BYTES + 1024];
    build_zip_file(
        &huge_zip,
        &[("plugin.json", manifest_bytes), ("index.js", &huge_script)],
    );
    let huge_err = install_local_plugin_into_dir(&huge_zip, &user_plugins_dir)
        .expect_err("oversized entry must be rejected");
    assert!(
        huge_err.contains("上限"),
        "expected size limit error, got: {huge_err}"
    );

    // 6. Uninstall removes valid plugin dir and rejects traversal/built-in IDs.
    assert!(uninstall_external_plugin_from_dir("../escape", &user_plugins_dir).is_err());
    assert!(uninstall_external_plugin_from_dir("danger-guard", &user_plugins_dir).is_err());
    uninstall_external_plugin_from_dir("zip-demo", &user_plugins_dir).expect("uninstall zip-demo");
    assert!(!user_plugins_dir.join("zip-demo").exists());
}

#[test]
fn end_to_end_install_trust_toggle_tamper_reapprove_and_uninstall_lifecycle() {
    let tmp = TempDir::new().expect("tempdir");
    let user_plugins_dir = tmp.path().join("user-plugins");
    fs::create_dir_all(&user_plugins_dir).expect("create user plugins dir");

    let plugin_manifest = r#"{
  "id": "ops-helper",
  "name": "运维助手",
  "version": "1.0.0",
  "api_version": 1,
  "entry": "index.js",
  "capabilities": ["commands", "danger-guard"],
  "priority": 50,
  "description": "提供运维快捷草稿与额外高危拦截规则"
}"#
    .as_bytes();
    let plugin_js_v1 = r#"
module.exports = {
  listCommands() {
    return [{
      id: "tail-nginx",
      title: "查看 Nginx 错误日志",
      subtitle: "插入草稿命令",
      action: { type: "insert_snippet_draft", text: "tail -n 100 /var/log/nginx/error.log" }
    }];
  },
  checkCommand(ctx) {
    if (ctx.commandLine && ctx.commandLine.indexOf("flushdb") !== -1) {
      return { action: "block", rule_id: "ops-flushdb", severity: "critical", reason: "禁止执行 Redis flushdb" };
    }
    return { action: "allow" };
  }
};
"#
    .as_bytes();
    let zip_path = tmp.path().join("ops-helper.zip");
    build_zip_file(
        &zip_path,
        &[("plugin.json", plugin_manifest), ("index.js", plugin_js_v1)],
    );

    let mut app = build_app_with_user_plugins_dir(&tmp, user_plugins_dir.clone());
    let mut t = 0.05;

    // 1. Trigger off-UI-thread install via AppCommand::InstallLocalPlugin.
    app.app_state
        .push_input(TickInput::Command(AppCommand::InstallLocalPlugin {
            source_path: zip_path,
        }));
    let _ = run_tick(
        &mut app.app_state,
        &mut app.host,
        &FrameCtx {
            now_secs: t,
            dark: true,
        },
    );

    // Wait for background installer + background scanner to populate `PendingTrust` and auto-open dialog.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_installed_event = false;
    while Instant::now() < deadline {
        t += 0.02;
        let _ = run_tick(
            &mut app.app_state,
            &mut app.host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        for ev in app.host.drain_events_for_test() {
            if matches!(ev, AppEvent::PluginInstalled { ref plugin_id, .. } if plugin_id == "ops-helper")
            {
                saw_installed_event = true;
            }
        }
        if saw_installed_event && app.app_state.shell_ui.plugin_trust_dialog.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(saw_installed_event, "expected AppEvent::PluginInstalled");
    let dialog = app
        .app_state
        .shell_ui
        .plugin_trust_dialog
        .clone()
        .expect("newly installed plugin must automatically open Trust Approval Dialog");
    assert_eq!(dialog.plugin_id, "ops-helper");
    assert!(!dialog.is_reapproval);
    assert_eq!(dialog.sha256.len(), 64);

    // Newly installed plugin MUST NOT be auto-trusted or mounted yet!
    assert!(
        !app.app_state
            .plugin_runtime
            .loaded_external_plugin_ids()
            .contains(&"ops-helper".to_owned()),
        "PendingTrust plugin must never mount before explicit approval"
    );

    // 2. Blocking modal safety: has_blocking_modal() is true, Paste/IME cannot leak to prod Pane,
    //    and Enter NEVER auto-trusts!
    assert!(app.app_state.has_blocking_modal());
    app.app_state
        .push_input(TickInput::Paste("rm -rf /\n".to_owned()));
    app.app_state
        .push_input(TickInput::ImeCommit("echo leak\n".to_owned()));
    app.app_state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::default(),
    });
    t += 0.02;
    app.step_tick_for_test(t);
    assert!(
        app.app_state.shell_ui.plugin_trust_dialog.is_some(),
        "Enter must NEVER auto-trust or dismiss the Trust Approval Dialog"
    );
    assert!(
        !app.app_state.danger_dialog.is_open(),
        "Paste/IME while Trust Approval Dialog is open must never leak into prod terminal"
    );
    assert!(
        !app.app_state
            .plugin_runtime
            .loaded_external_plugin_ids()
            .contains(&"ops-helper".to_owned())
    );

    // Escape cancels cleanly without trusting.
    app.app_state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::default(),
    });
    t += 0.02;
    app.step_tick_for_test(t);
    assert!(app.app_state.shell_ui.plugin_trust_dialog.is_none());
    assert!(!app.app_state.has_blocking_modal());

    // 3. Explicitly approve trust -> VM mounts and hooks activate immediately.
    app.app_state
        .push_input(TickInput::Command(AppCommand::ApprovePluginTrust {
            plugin_id: dialog.plugin_id.clone(),
            sha256: dialog.sha256.clone(),
            capabilities: dialog.capabilities.clone(),
        }));
    t += 0.02;
    let _ = run_tick(
        &mut app.app_state,
        &mut app.host,
        &FrameCtx {
            now_secs: t,
            dark: true,
        },
    );
    let events = app.host.drain_events_for_test();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::PluginTrustApproved { plugin_id, .. } if plugin_id == "ops-helper"
        )),
        "expected PluginTrustApproved event, got {events:?}"
    );
    assert!(
        app.app_state
            .plugin_runtime
            .loaded_external_plugin_ids()
            .contains(&"ops-helper".to_owned()),
        "approved plugin VM must mount immediately"
    );
    let cmds = app
        .app_state
        .plugin_runtime
        .collect_commands(&PluginCommandContext::default());
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].command_id, "tail-nginx");

    let verdict = app
        .app_state
        .plugin_runtime
        .check_danger(&DangerCheckContext {
            command_line: "redis-cli flushdb".to_owned(),
            source: app_kernel::CommandBatchSource::TerminalEnter,
            environment: Environment::Prod,
            is_alt_screen: false,
            osc133_passthrough: false,
            strict_prod_mode: false,
        })
        .expect("check danger");
    assert!(matches!(verdict, DangerGuardVerdict::Block { .. }));

    // 4. Disable toggle unmounts VM; re-enable toggle remounts VM.
    app.app_state
        .push_input(TickInput::Command(AppCommand::SetExternalPluginEnabled {
            plugin_id: "ops-helper".to_owned(),
            enabled: false,
        }));
    t += 0.02;
    app.step_tick_for_test(t);
    assert!(
        !app.app_state
            .plugin_runtime
            .loaded_external_plugin_ids()
            .contains(&"ops-helper".to_owned()),
        "disabled external plugin must unload its VM"
    );
    app.app_state
        .push_input(TickInput::Command(AppCommand::SetExternalPluginEnabled {
            plugin_id: "ops-helper".to_owned(),
            enabled: true,
        }));
    t += 0.02;
    app.step_tick_for_test(t);
    assert!(
        app.app_state
            .plugin_runtime
            .loaded_external_plugin_ids()
            .contains(&"ops-helper".to_owned())
    );

    // 5. Tamper with index.js on disk -> rescan quarantines into ModifiedNeedsReapproval & unloads VM!
    fs::write(
        user_plugins_dir.join("ops-helper/index.js"),
        b"module.exports = { listCommands() { return []; }, checkCommand() { return { action: 'allow' }; } };",
    )
    .expect("tamper index.js");
    app.app_state
        .push_input(TickInput::Command(AppCommand::TriggerPluginReload));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut new_sha = None;
    while Instant::now() < deadline {
        t += 0.02;
        app.step_tick_for_test(t);
        let status = app.app_state.plugin_runtime.status_projection();
        if let Some(summary) = status
            .discovered_plugins
            .iter()
            .find(|p| p.id == "ops-helper")
            && summary.trust_state == PluginTrustState::ModifiedNeedsReapproval
        {
            new_sha = summary.sha256.clone();
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let new_sha = new_sha.expect("tampered plugin must enter ModifiedNeedsReapproval");
    assert_ne!(new_sha, dialog.sha256);
    assert!(
        !app.app_state
            .plugin_runtime
            .loaded_external_plugin_ids()
            .contains(&"ops-helper".to_owned()),
        "tampered plugin VM must be quarantined immediately"
    );

    // Re-approve with updated SHA-256 -> VM remounts!
    app.app_state
        .push_input(TickInput::Command(AppCommand::ApprovePluginTrust {
            plugin_id: "ops-helper".to_owned(),
            sha256: new_sha,
            capabilities: dialog.capabilities.clone(),
        }));
    t += 0.02;
    app.step_tick_for_test(t);
    assert!(
        app.app_state
            .plugin_runtime
            .loaded_external_plugin_ids()
            .contains(&"ops-helper".to_owned())
    );

    // 6. Uninstall removes directory, revokes Vault trust, and unloads VM.
    app.app_state
        .push_input(TickInput::Command(AppCommand::UninstallExternalPlugin {
            plugin_id: "ops-helper".to_owned(),
        }));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_uninstalled = false;
    while Instant::now() < deadline {
        t += 0.02;
        let _ = run_tick(
            &mut app.app_state,
            &mut app.host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        for ev in app.host.drain_events_for_test() {
            if matches!(ev, AppEvent::PluginUninstalled { ref plugin_id } if plugin_id == "ops-helper")
            {
                saw_uninstalled = true;
            }
        }
        if saw_uninstalled
            && !app
                .app_state
                .plugin_runtime
                .settings()
                .trusted_plugins
                .contains_key("ops-helper")
            && !app
                .app_state
                .plugin_runtime
                .loaded_external_plugin_ids()
                .contains(&"ops-helper".to_owned())
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(saw_uninstalled, "expected AppEvent::PluginUninstalled");
    assert!(!user_plugins_dir.join("ops-helper").exists());
    assert!(
        !app.app_state
            .plugin_runtime
            .settings()
            .trusted_plugins
            .contains_key("ops-helper")
    );
}

#[test]
fn headless_plugin_manager_and_trust_dialog_geometry_and_safety_seams() {
    // 1. Settings -> 插件与安全 scene at 1140x740.
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        DEFAULT_WINDOW_SIZE,
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);
    rt.update(|app, _tx| scene_design_settings_plugin_manager(app));
    let mut t = settle_frames(&mut rt, 0.0);

    assert_rect_inside_viewport(
        &rt,
        SETTINGS_MODAL_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    assert!(rt.presented(SETTINGS_PLUGIN_BUILTIN_SECTION_KEY).is_some());
    assert!(rt.presented(SETTINGS_PLUGIN_EXTERNAL_SECTION_KEY).is_some());
    assert!(rt.presented(SETTINGS_PLUGIN_INSTALL_BTN_KEY).is_some());
    assert!(
        rt.presented(SETTINGS_PLUGIN_INSTALL_FOLDER_BTN_KEY)
            .is_some()
    );
    assert!(
        rt.presented(SETTINGS_PLUGIN_REFRESH_PROVIDERS_BTN_KEY)
            .is_some()
    );
    assert!(rt.presented(SETTINGS_PLUGIN_RELOAD_EXT_BTN_KEY).is_some());

    // All 4 mixed external plugins appear in the tree with their expected controls.
    for id in [
        "corp-danger-rules",
        "k8s-ops-pack",
        "tailscale-hosts",
        "legacy-highlighter",
    ] {
        assert!(
            rt.presented(&settings_ext_plugin_card_key(id)).is_some(),
            "expected card for `{id}`"
        );
        assert!(
            rt.presented(&settings_ext_plugin_uninstall_btn_key(id))
                .is_some(),
            "expected uninstall button for `{id}`"
        );
    }
    assert!(
        rt.presented(&settings_ext_plugin_toggle_key("k8s-ops-pack"))
            .is_some(),
        "trusted plugin must render square_switch toggle"
    );
    assert!(
        rt.presented(&settings_ext_plugin_revoke_btn_key("k8s-ops-pack"))
            .is_some()
    );
    assert!(
        rt.presented(&settings_ext_plugin_trust_btn_key("tailscale-hosts"))
            .is_some()
    );
    assert!(
        rt.presented(&settings_ext_plugin_trust_btn_key("corp-danger-rules"))
            .is_some()
    );
    assert!(
        rt.presented(&settings_ext_plugin_diag_key("legacy-highlighter"))
            .is_some(),
        "runtime error diagnostic must render inline on errored plugin card"
    );

    // 2. Trust Approval Dialog scene at both 1140x740 and short viewport 1140x420.
    for (w, h) in [(1140.0, 740.0), (1140.0, 420.0)] {
        let mut rt_trust = Runtime::new(
            DesktopApp::new_loopback(),
            view,
            (w, h),
            Env::new(true, 1.0),
        );
        rt_trust.on_key = Some(on_key);
        rt_trust.hooks.on_key_capture = Some(on_key_capture);
        rt_trust.update(|app, _tx| scene_design_plugin_trust_dialog(app));
        let mut tt = settle_frames(&mut rt_trust, 0.0);

        assert!(rt_trust.state.app_state.has_blocking_modal());
        assert_rect_inside_viewport(&rt_trust, PLUGIN_TRUST_MODAL_KEY, w, h);
        assert_rect_inside_viewport(&rt_trust, PLUGIN_TRUST_CANCEL_BTN_KEY, w, h);
        assert_rect_inside_viewport(&rt_trust, PLUGIN_TRUST_APPROVE_BTN_KEY, w, h);
        assert!(rt_trust.presented(PLUGIN_TRUST_SHA256_KEY).is_some());

        // Clicking outside the modal card MUST NOT dismiss (`click_outside = false`).
        rt_trust.pointer_move(8.0, 8.0);
        rt_trust.pointer_down(8.0, 8.0);
        rt_trust.pointer_up(8.0, 8.0);
        tt = settle_frames(&mut rt_trust, tt);
        assert!(
            rt_trust
                .state
                .app_state
                .shell_ui
                .plugin_trust_dialog
                .is_some(),
            "click_outside = false must prevent backdrop dismissal on Trust Approval Dialog"
        );

        // Enter key MUST NOT auto-trust.
        rt_trust.key(KeyEvent {
            key: Key::Enter,
            mods: Mods::NONE,
        });
        tt = settle_frames(&mut rt_trust, tt);
        assert!(
            rt_trust
                .state
                .app_state
                .shell_ui
                .plugin_trust_dialog
                .is_some(),
            "Enter must never auto-approve plugin trust"
        );

        // Escape cancels cleanly.
        rt_trust.key(KeyEvent {
            key: Key::Escape,
            mods: Mods::NONE,
        });
        let _ = settle_frames(&mut rt_trust, tt);
        assert!(
            rt_trust
                .state
                .app_state
                .shell_ui
                .plugin_trust_dialog
                .is_none()
        );
    }

    // 3. Uninstall confirmation modal uses blocking secondary confirmation (Enter blocked, Esc cancels).
    rt.update(|app, _tx| {
        app.app_state.shell_ui.delete_confirm =
            Some(vard_desktop::ui_overlays::plugin_uninstall_confirm_state(
                "tailscale-hosts".to_owned(),
                "Tailscale 主机发现".to_owned(),
                "~/.vard/plugins/tailscale-hosts".to_owned(),
            ));
    });
    t = settle_frames(&mut rt, t);
    assert_rect_inside_viewport(
        &rt,
        CONFIRM_DELETE_MODAL_KEY,
        DEFAULT_WINDOW_SIZE.0,
        DEFAULT_WINDOW_SIZE.1,
    );
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    t = settle_frames(&mut rt, t);
    assert!(
        rt.state.app_state.shell_ui.delete_confirm.is_some(),
        "Enter must never auto-confirm plugin uninstall"
    );
    click_key(&mut rt, "vard-confirm-delete-cancel", &mut t);
    assert!(rt.state.app_state.shell_ui.delete_confirm.is_none());
}

#[test]
fn locked_vault_trust_commands_fail_safely_and_vault_lock_clears_plugin_modals() {
    let tmp = TempDir::new().expect("tempdir");
    let user_plugins_dir = tmp.path().join("user-plugins");
    fs::create_dir_all(&user_plugins_dir).expect("create user plugins dir");
    let mut app = build_app_with_user_plugins_dir(&tmp, user_plugins_dir);

    let sha = "a".repeat(64);
    app.app_state.shell_ui.plugin_trust_dialog =
        Some(vard_desktop::ui_overlays::PluginTrustDialogState {
            plugin_id: "locked-test".to_owned(),
            plugin_name: "Locked Test".to_owned(),
            version: "1.0.0".to_owned(),
            description: String::new(),
            entry_display: "~/.vard/plugins/locked-test/index.js".to_owned(),
            sha256: sha.clone(),
            previous_approved_sha256: None,
            capabilities: vec![app_kernel::PluginCapability::Commands],
            is_reapproval: false,
        });
    app.app_state.shell_ui.delete_confirm =
        Some(vard_desktop::ui_overlays::plugin_uninstall_confirm_state(
            "locked-test".to_owned(),
            "Locked Test".to_owned(),
            "~/.vard/plugins/locked-test".to_owned(),
        ));
    app.app_state
        .shell_ui
        .plugin_settings_ui
        .pending_trust_dialog_target = Some(("locked-test".to_owned(), sha.clone()));

    // 1. Locking the Vault clears plugin_trust_dialog, delete_confirm, and pending_trust_dialog_target.
    app.app_state
        .push_input(TickInput::Command(AppCommand::LockVault));
    app.step_tick_for_test(0.1);
    assert!(!app.app_state.vault_status.lock_state.is_unlocked());
    assert!(app.app_state.shell_ui.plugin_trust_dialog.is_none());
    assert!(app.app_state.shell_ui.delete_confirm.is_none());
    assert!(
        app.app_state
            .shell_ui
            .plugin_settings_ui
            .pending_trust_dialog_target
            .is_none()
    );

    // 2. Submitting ApprovePluginTrust while Vault is locked must NOT close the dialog or show a
    //    success banner, and must surface an error in `manager_error` + `PluginOperationFailed`.
    app.app_state.shell_ui.plugin_trust_dialog =
        Some(vard_desktop::ui_overlays::PluginTrustDialogState {
            plugin_id: "locked-test".to_owned(),
            plugin_name: "Locked Test".to_owned(),
            version: "1.0.0".to_owned(),
            description: String::new(),
            entry_display: "~/.vard/plugins/locked-test/index.js".to_owned(),
            sha256: sha.clone(),
            previous_approved_sha256: None,
            capabilities: vec![app_kernel::PluginCapability::Commands],
            is_reapproval: false,
        });
    app.app_state
        .push_input(TickInput::Command(AppCommand::ApprovePluginTrust {
            plugin_id: "locked-test".to_owned(),
            sha256: sha,
            capabilities: vec![app_kernel::PluginCapability::Commands],
        }));
    app.step_tick_for_test(0.2);

    assert!(
        app.app_state.shell_ui.plugin_trust_dialog.is_some(),
        "locked Vault failure must not close plugin_trust_dialog"
    );
    assert!(
        app.app_state
            .shell_ui
            .plugin_settings_ui
            .manager_notice
            .is_none()
    );
    assert!(
        app.app_state
            .shell_ui
            .plugin_settings_ui
            .manager_error
            .as_deref()
            .is_some_and(|e| e.contains("锁定")),
        "expected locked-vault error in manager_error, got {:?}",
        app.app_state.shell_ui.plugin_settings_ui.manager_error
    );
    let events = app.host.drain_events_for_test();
    assert!(events.iter().any(|e| matches!(
        e,
        AppEvent::PluginOperationFailed {
            plugin_id: Some(id),
            ..
        } if id == "locked-test"
    )));
}

#[test]
fn localized_plugin_error_formatter_translates_core_english_errors_to_chinese() {
    use vard_desktop::plugin_installer::format_plugin_error_zh;

    let cases = [
        (
            "plugin id `danger-guard` collides with a reserved built-in plugin",
            "danger-guard",
            "内置核心插件",
        ),
        (
            "plugin manifest declares duplicate capability `commands`",
            "commands",
            "重复声明",
        ),
        (
            "plugin exports error: plugin `external/foo/index.js` missing required export `listCommands`",
            "listCommands",
            "缺少",
        ),
        (
            "plugin execution budget exceeded: StepExceeded",
            "配额",
            "隔离",
        ),
        (
            "插件已自定义中文报错",
            "插件已自定义中文报错",
            "插件已自定义中文报错",
        ),
    ];
    for (raw, must_a, must_b) in cases {
        let formatted = format_plugin_error_zh(raw);
        assert!(
            formatted.contains(must_a) && formatted.contains(must_b),
            "formatted `{formatted}` from `{raw}` missing `{must_a}` / `{must_b}`"
        );
    }
}

#[test]
fn upgrade_reinstall_waits_for_matching_sha256_before_auto_opening_trust_dialog() {
    let tmp = TempDir::new().expect("tempdir");
    let user_plugins_dir = tmp.path().join("user-plugins");
    fs::create_dir_all(&user_plugins_dir).expect("create user plugins dir");
    let mut app = build_app_with_user_plugins_dir(&tmp, user_plugins_dir.clone());

    let old_sha = "1".repeat(64);
    let new_sha = "2".repeat(64);
    let make_discovered = |sha: &str| plugin_runtime::DiscoveredPlugin {
        fallback_id: "upgrade-demo".to_owned(),
        root_dir: user_plugins_dir.join("upgrade-demo"),
        entry_path: Some(user_plugins_dir.join("upgrade-demo").join("index.js")),
        manifest: Some(app_kernel::PluginManifest {
            id: "upgrade-demo".to_owned(),
            name: "升级测试插件".to_owned(),
            version: "1.0.0".to_owned(),
            api_version: 1,
            entry: "index.js".to_owned(),
            capabilities: vec![app_kernel::PluginCapability::Commands],
            priority: 50,
            description: String::new(),
        }),
        sha256: Some(sha.to_owned()),
        source: Some("module.exports = { listCommands() { return []; } };".to_owned()),
        is_builtin_override: false,
        error: None,
    };

    // 1. Seed v1 (`old_sha`) and approve it as Trusted.
    app.app_state
        .plugin_runtime
        .seed_discovered_plugins_for_scene(
            Some(user_plugins_dir.clone()),
            vec![make_discovered(&old_sha)],
            &[],
        );
    app.app_state
        .push_input(TickInput::Command(AppCommand::ApprovePluginTrust {
            plugin_id: "upgrade-demo".to_owned(),
            sha256: old_sha.clone(),
            capabilities: vec![app_kernel::PluginCapability::Commands],
        }));
    app.step_tick_for_test(0.05);

    // 2. Simulate upgrade installer finishing with `new_sha` BEFORE background scanner updates:
    //    `discovered_plugins` still holds `old_sha` (`Trusted`). `pending_trust_dialog_target`
    //    MUST NOT clear prematurely or open a stale dialog!
    app.app_state
        .shell_ui
        .plugin_settings_ui
        .pending_trust_dialog_target = Some(("upgrade-demo".to_owned(), new_sha.clone()));
    app.step_tick_for_test(0.10);
    assert!(
        app.app_state.shell_ui.plugin_trust_dialog.is_none(),
        "stale old_sha must not trigger dialog"
    );
    assert_eq!(
        app.app_state
            .shell_ui
            .plugin_settings_ui
            .pending_trust_dialog_target
            .as_ref(),
        Some(&("upgrade-demo".to_owned(), new_sha.clone())),
        "pending_trust_dialog_target must stay armed until expected new_sha is scanned"
    );

    // 3. Background scanner delivers `new_sha` -> dialog auto-opens in re-approval mode and target clears!
    app.app_state
        .plugin_runtime
        .seed_discovered_plugins_for_scene(
            Some(user_plugins_dir.clone()),
            vec![make_discovered(&new_sha)],
            &[],
        );
    app.step_tick_for_test(0.15);
    let dialog = app
        .app_state
        .shell_ui
        .plugin_trust_dialog
        .as_ref()
        .expect("dialog must open once expected new_sha is discovered");
    assert_eq!(dialog.sha256, new_sha);
    assert!(dialog.is_reapproval);
    assert_eq!(
        dialog.previous_approved_sha256.as_deref(),
        Some(old_sha.as_str())
    );
    assert!(
        app.app_state
            .shell_ui
            .plugin_settings_ui
            .pending_trust_dialog_target
            .is_none()
    );
}
