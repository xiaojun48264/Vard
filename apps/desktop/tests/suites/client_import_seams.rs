use std::fs;
use std::time::{Duration, Instant};

use app_kernel::VaultHost;
use rune::{Env, Runtime};
use tempfile::TempDir;
use vard_desktop::client_import::{
    CLIENT_IMPORT_CANCEL_BTN_KEY, CLIENT_IMPORT_CONFIRM_BTN_KEY, CLIENT_IMPORT_DUPLICATES_KEY,
    CLIENT_IMPORT_MODAL_KEY, CLIENT_IMPORT_POLICY_MERGE_KEY, CLIENT_IMPORT_POLICY_RENAME_KEY,
    CLIENT_IMPORT_POLICY_SKIP_KEY, CLIENT_IMPORT_SUMMARY_KEY, ClientImportInput,
    SETTINGS_CLIENT_IMPORT_CARD_KEY, SETTINGS_CLIENT_IMPORT_FINALSHELL_BTN_KEY,
    SETTINGS_CLIENT_IMPORT_XSHELL_BTN_KEY, client_import_host_row_key,
};
use vard_desktop::headless_scenes::scene_client_import_preview;
use vard_desktop::tick::TickInput;
use vard_desktop::ui_overlays::SettingsTab;
use vard_desktop::{DEFAULT_WINDOW_SIZE, DesktopApp, on_key, on_key_capture, view};
use vault_core::{ClientImportConflictPolicy, ClientImportSource};

fn settle_frames(rt: &mut Runtime<DesktopApp>, start_t: f64) -> f64 {
    let mut t = start_t + 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    t
}

fn write_xshell_fixture(root: &std::path::Path) {
    let prod = root.join("Production").join("EU");
    fs::create_dir_all(&prod).unwrap();
    fs::write(
        prod.join("prod-db.xsh"),
        "[CONNECTION]\nHost=10.20.0.10\nPort=2222\nUserName=ops\nPassword=plain-secret\n\
         [FORWARDING]\nLocalForward=8080:127.0.0.1:80\nDynamicForward=1080\n",
    )
    .unwrap();
    let dev = root.join("Development");
    fs::create_dir_all(&dev).unwrap();
    fs::write(
        dev.join("dev-web.xsh"),
        "[CONNECTION]\nHost=dev.example.com\nPort=22\nUserName=dev\n\
         [FORWARDING]\nRemoteForward=9000:127.0.0.1:3000\n",
    )
    .unwrap();
}

fn wait_for_parse(app: &mut DesktopApp, mut t: f64) -> f64 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        app.step_tick_for_test(t);
        if !app.app_state.shell_ui.client_import.busy {
            return t;
        }
        assert!(
            Instant::now() < deadline,
            "background client import parse did not complete in time"
        );
        std::thread::sleep(Duration::from_millis(5));
        t += 1.0 / 60.0;
    }
}

#[test]
fn client_import_preview_modal_renders_groups_hosts_tunnels_and_policy_controls() {
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        DEFAULT_WINDOW_SIZE,
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);
    rt.update(|app, _tx| scene_client_import_preview(app));
    let _t = settle_frames(&mut rt, 0.0);

    assert!(rt.presented(CLIENT_IMPORT_MODAL_KEY).is_some());
    assert!(rt.presented(CLIENT_IMPORT_SUMMARY_KEY).is_some());
    assert!(rt.presented(CLIENT_IMPORT_DUPLICATES_KEY).is_some());
    assert!(rt.presented(&client_import_host_row_key(0)).is_some());
    assert!(rt.presented(&client_import_host_row_key(1)).is_some());
    assert!(rt.presented(CLIENT_IMPORT_POLICY_SKIP_KEY).is_some());
    assert!(rt.presented(CLIENT_IMPORT_POLICY_RENAME_KEY).is_some());
    assert!(rt.presented(CLIENT_IMPORT_POLICY_MERGE_KEY).is_some());
    assert!(rt.presented(CLIENT_IMPORT_CANCEL_BTN_KEY).is_some());
    assert!(rt.presented(CLIENT_IMPORT_CONFIRM_BTN_KEY).is_some());
    let state = &rt.state.app_state.shell_ui.client_import;
    assert!(state.open);
    assert_eq!(state.duplicate_count(), 1);
    assert_eq!(state.report.as_ref().unwrap().hosts.len(), 2);
    assert_eq!(state.report.as_ref().unwrap().tunnel_count(), 3);

    // Settings → Vault & Security exposes the Xshell / FinalShell importer entry.
    let mut rt_settings = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        DEFAULT_WINDOW_SIZE,
        Env::new(true, 1.0),
    );
    rt_settings.on_key = Some(on_key);
    rt_settings.hooks.on_key_capture = Some(on_key_capture);
    rt_settings.update(|app, _tx| {
        app.app_state.shell_ui.settings_tab = SettingsTab::VaultSecurity;
        app.app_state.shell_ui.settings_open = true;
        app.step_tick_for_test(0.05);
    });
    let _t = settle_frames(&mut rt_settings, 0.1);
    assert!(
        rt_settings
            .presented(SETTINGS_CLIENT_IMPORT_CARD_KEY)
            .is_some()
    );
    assert!(
        rt_settings
            .presented(SETTINGS_CLIENT_IMPORT_XSHELL_BTN_KEY)
            .is_some()
    );
    assert!(
        rt_settings
            .presented(SETTINGS_CLIENT_IMPORT_FINALSHELL_BTN_KEY)
            .is_some()
    );
}

#[test]
fn client_import_parses_off_ui_thread_previews_duplicates_and_commits_atomically() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("xshell");
    write_xshell_fixture(&root);

    let mut app = DesktopApp::new_loopback();
    let mut t = 0.1;
    app.app_state
        .push_input(TickInput::ClientImport(ClientImportInput::StartParse {
            source: ClientImportSource::Xshell,
            root_dir: root.clone(),
        }));
    t = wait_for_parse(&mut app, t);
    let state = &app.app_state.shell_ui.client_import;
    assert!(state.open);
    assert!(state.error.is_none(), "unexpected error: {:?}", state.error);
    let report = state.report.as_ref().expect("preview report");
    assert_eq!(report.hosts.len(), 2);
    assert_eq!(report.tunnel_count(), 3);
    assert_eq!(state.duplicate_count(), 0);
    assert!(state.existing_aliases.is_empty());

    // Confirm imports all hosts, groups, and tunnels into the Vault.
    app.app_state
        .push_input(TickInput::ClientImport(ClientImportInput::ConfirmApply));
    t += 1.0 / 60.0;
    app.step_tick_for_test(t);
    assert!(!app.app_state.shell_ui.client_import.is_open());
    let notice = app
        .app_state
        .shell_ui
        .vault_security
        .status_notice
        .as_deref()
        .expect("import success notice");
    assert!(notice.contains("已从 Xshell 导入"));
    assert!(notice.contains("新增 2 台主机"));
    assert!(notice.contains("新增 3 条隧道"));
    let hosts = app.host.host_summaries();
    assert_eq!(hosts.len(), 2);
    let prod = hosts.iter().find(|h| h.alias == "prod-db").unwrap();
    assert_eq!(prod.hostname, "10.20.0.10");
    assert_eq!(prod.port, 2222);
    assert_eq!(prod.user.as_deref(), Some("ops"));
    assert!(!prod.has_saved_password);
    assert!(
        hosts
            .iter()
            .any(|h| h.alias == "dev-web" && h.hostname == "dev.example.com")
    );
    let groups: Vec<String> = app
        .host
        .group_summaries()
        .into_iter()
        .map(|g| g.name)
        .collect();
    assert!(groups.iter().any(|name| name == "Production"));
    assert!(groups.iter().any(|name| name == "EU"));
    assert!(groups.iter().any(|name| name == "Development"));
    assert_eq!(app.host.tunnel_specs().len(), 3);

    // Second scan highlights duplicates; SkipDuplicate skips all hosts.
    app.app_state
        .push_input(TickInput::ClientImport(ClientImportInput::StartParse {
            source: ClientImportSource::Xshell,
            root_dir: root.clone(),
        }));
    t = wait_for_parse(&mut app, t + 1.0 / 60.0);
    assert_eq!(app.app_state.shell_ui.client_import.duplicate_count(), 2);
    app.app_state
        .push_input(TickInput::ClientImport(ClientImportInput::SetPolicy(
            ClientImportConflictPolicy::SkipDuplicate,
        )));
    app.app_state
        .push_input(TickInput::ClientImport(ClientImportInput::ConfirmApply));
    t += 1.0 / 60.0;
    app.step_tick_for_test(t);
    let notice = app
        .app_state
        .shell_ui
        .vault_security
        .status_notice
        .as_deref()
        .unwrap();
    assert!(notice.contains("跳过 2 台重复主机"));
    assert_eq!(app.host.host_summaries().len(), 2);

    // Third scan with RenameImported creates deterministic suffixed aliases.
    app.app_state
        .push_input(TickInput::ClientImport(ClientImportInput::StartParse {
            source: ClientImportSource::Xshell,
            root_dir: root,
        }));
    t = wait_for_parse(&mut app, t + 1.0 / 60.0);
    app.app_state
        .push_input(TickInput::ClientImport(ClientImportInput::SetPolicy(
            ClientImportConflictPolicy::RenameImported,
        )));
    app.app_state
        .push_input(TickInput::ClientImport(ClientImportInput::ConfirmApply));
    t += 1.0 / 60.0;
    app.step_tick_for_test(t);
    let hosts = app.host.host_summaries();
    assert_eq!(hosts.len(), 4);
    assert!(hosts.iter().any(|h| h.alias == "prod-db-imported"));
    assert!(hosts.iter().any(|h| h.alias == "dev-web-imported"));
}
