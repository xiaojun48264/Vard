use std::path::PathBuf;

use app_kernel::{
    AppCommand, AppEvent, HostId, PaneId, SftpEntry, SftpEntryKind, SftpEvent, SftpHost,
    SftpTargetContext, SftpTransferDirection, SftpTransferId, SftpTransferItem, SftpTransferStatus,
};
use feature_sftp_browser::SftpBrowserState;
use rune_kit::SortDir;

#[derive(Default)]
struct FakeSftpHost {
    incoming: Vec<SftpEvent>,
    commands: Vec<AppCommand>,
    events: Vec<AppEvent>,
}

impl SftpHost for FakeSftpHost {
    fn drain_sftp_events(&mut self) -> Vec<SftpEvent> {
        std::mem::take(&mut self.incoming)
    }

    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push(cmd);
    }

    fn emit_sftp_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

fn target_ctx(pane: u64, host: u64, label: &str, cwd: Option<&str>) -> SftpTargetContext {
    SftpTargetContext {
        pane_id: PaneId(pane),
        host_id: HostId(host),
        host_label: label.to_owned(),
        cwd: cwd.map(str::to_owned),
        connected: true,
    }
}

#[test]
fn derive_focused_pane_is_pure_and_react_dispatches_queued_navigation_effects() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 10, "prod-web-1", Some("/srv/app"));

    assert!(state.derive_focused_pane(Some(&ctx)));
    assert_eq!(state.active_host_id(), Some(HostId(10)));
    assert_eq!(state.current_path(), ".");
    assert!(
        host.commands.is_empty() && host.events.is_empty(),
        "Derive must not push SFTP commands or emit events directly"
    );

    assert!(state.react_pending(&mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(10),
            path: ".".to_owned(),
        }]
    );
    assert_eq!(
        host.events,
        vec![AppEvent::SftpTargetChanged {
            host_id: HostId(10),
            path: ".".to_owned(),
            followed_cwd: false,
        }]
    );
    assert!(!state.react_pending(&mut host));
}

#[test]
fn derive_follows_focused_pane_osc7_cwd_when_enabled_and_ignores_when_disabled() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();

    // 0. Sync defaults to OFF: initial focused pane binds SFTP host and defaults to user home (".").
    assert!(
        !state.follow_cwd(),
        "Terminal -> SFTP CWD sync must default to OFF"
    );
    let ctx1 = target_ctx(1, 10, "prod-web-1", Some("/var/www"));
    assert!(state.derive_focused_pane(Some(&ctx1)));
    state.react_pending(&mut host);
    assert_eq!(state.active_host_id(), Some(HostId(10)));
    assert_eq!(state.current_path(), ".");
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(10),
            path: ".".to_owned(),
        }]
    );
    host.commands.clear();
    host.events.clear();

    // 1. Enabling follow_cwd immediately syncs to the focused pane's observed CWD (/var/www).
    assert!(state.react_set_follow_cwd(true, &mut host));
    assert!(state.follow_cwd());
    assert_eq!(state.current_path(), "/var/www");
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(10),
            path: "/var/www".to_owned(),
        }]
    );
    host.commands.clear();
    host.events.clear();

    // 2. Focused pane emits OSC 7 cd -> /var/log/nginx with follow_cwd ON -> auto-follows.
    let ctx2 = target_ctx(1, 10, "prod-web-1", Some("/var/log/nginx"));
    assert!(state.derive_focused_pane(Some(&ctx2)));
    state.react_pending(&mut host);
    assert_eq!(state.current_path(), "/var/log/nginx");
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(10),
            path: "/var/log/nginx".to_owned(),
        }]
    );
    assert!(host.events.contains(&AppEvent::SftpTargetChanged {
        host_id: HostId(10),
        path: "/var/log/nginx".to_owned(),
        followed_cwd: true,
    }));
    host.commands.clear();
    host.events.clear();

    // 3. Disable follow_cwd -> subsequent OSC 7 cd must NOT switch SFTP path.
    assert!(state.react_set_follow_cwd(false, &mut host));
    assert!(!state.follow_cwd());
    host.commands.clear();
    host.events.clear();

    let ctx3 = target_ctx(1, 10, "prod-web-1", Some("/etc/systemd"));
    assert!(!state.derive_focused_pane(Some(&ctx3)));
    state.react_pending(&mut host);
    assert_eq!(state.current_path(), "/var/log/nginx");
    assert!(host.commands.is_empty());

    // 4. Re-enabling follow_cwd immediately syncs to the focused pane's latest CWD.
    assert!(state.react_set_follow_cwd(true, &mut host));
    assert_eq!(state.current_path(), "/etc/systemd");
    assert!(host.commands.contains(&AppCommand::SftpNavigate {
        host_id: HostId(10),
        path: "/etc/systemd".to_owned(),
    }));
}

#[test]
fn switching_focused_pane_switches_sftp_host_and_directory_context() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();

    let pane1 = target_ctx(1, 10, "dev-api", Some("/srv/api"));
    state.derive_focused_pane(Some(&pane1));
    state.react_pending(&mut host);
    host.incoming.push(SftpEvent::DirectoryListed {
        host_id: HostId(10),
        path: "/srv/api".to_owned(),
        entries: vec![SftpEntry {
            name: "main.rs".to_owned(),
            path: "/srv/api/main.rs".to_owned(),
            kind: SftpEntryKind::File,
            size: 1200,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        }],
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.entries().len(), 1);
    host.commands.clear();

    // Switch focus to Pane 2 on a different Host (HostId(20)) while follow_cwd is OFF -> defaults
    // to the new host's home directory (".") and clears stale entries from the previous host.
    assert!(!state.follow_cwd());
    let pane2 = target_ctx(2, 20, "prod-db", Some("/var/lib/postgresql"));
    assert!(state.derive_focused_pane(Some(&pane2)));
    state.react_pending(&mut host);
    assert_eq!(state.active_pane_id(), Some(PaneId(2)));
    assert_eq!(state.active_host_id(), Some(HostId(20)));
    assert_eq!(state.active_host_label(), "prod-db");
    assert_eq!(state.current_path(), ".");
    assert!(
        state.entries().is_empty(),
        "stale entries from previous host must clear on host switch"
    );
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(20),
            path: ".".to_owned(),
        }]
    );
    host.commands.clear();

    // With follow_cwd ON, switching back to Pane 1 immediately follows Pane 1's CWD.
    assert!(state.react_set_follow_cwd(true, &mut host));
    host.commands.clear();
    assert!(state.derive_focused_pane(Some(&pane1)));
    state.react_pending(&mut host);
    assert_eq!(state.current_path(), "/srv/api");
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(10),
            path: "/srv/api".to_owned(),
        }]
    );
}

#[test]
fn ingest_updates_directory_entries_and_transfer_progress_non_blockingly() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 10, "staging", Some("/opt"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    host.commands.clear();
    host.events.clear();

    host.incoming.push(SftpEvent::DirectoryListed {
        host_id: HostId(10),
        path: "/opt".to_owned(),
        entries: vec![
            SftpEntry {
                name: "zeta.log".to_owned(),
                path: "/opt/zeta.log".to_owned(),
                kind: SftpEntryKind::File,
                size: 512,
                modified_epoch_secs: Some(100),
                permissions: Some(0o644),
                symlink_target: None,
                symlink_target_is_dir: None,
                detected_type: None,
            },
            SftpEntry {
                name: "bin".to_owned(),
                path: "/opt/bin".to_owned(),
                kind: SftpEntryKind::Directory,
                size: 4096,
                modified_epoch_secs: Some(200),
                permissions: Some(0o755),
                symlink_target: None,
                symlink_target_is_dir: None,
                detected_type: None,
            },
            SftpEntry {
                name: "alpha.conf".to_owned(),
                path: "/opt/alpha.conf".to_owned(),
                kind: SftpEntryKind::File,
                size: 1024,
                modified_epoch_secs: Some(300),
                permissions: Some(0o600),
                symlink_target: None,
                symlink_target_is_dir: None,
                detected_type: None,
            },
        ],
    });
    host.incoming
        .push(SftpEvent::TransferUpdated(SftpTransferItem {
            id: SftpTransferId(7),
            host_id: HostId(10),
            direction: SftpTransferDirection::Upload,
            local_path: PathBuf::from("/tmp/app.bin"),
            remote_path: "/opt/app.bin".to_owned(),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 65_536,
            total_bytes: Some(131_072),
            resumed_from_offset: 32_768,
            status: SftpTransferStatus::Running,
            is_recursive: false,
            files_completed: 0,
            total_files: None,
            current_file: None,
        }));

    assert!(state.ingest(&mut host));
    // Directories sort before files, then ascending by name.
    let names: Vec<&str> = state.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["bin", "alpha.conf", "zeta.log"]);

    // Sorting by size descending keeps directory first, then largest file first.
    state.react_sort("size", SortDir::Descending);
    let sorted_names: Vec<&str> = state.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(sorted_names, vec!["bin", "alpha.conf", "zeta.log"]);

    assert_eq!(state.transfers().len(), 1);
    assert_eq!(state.transfers()[0].id, SftpTransferId(7));
    assert_eq!(state.transfers()[0].resumed_from_offset, 32_768);
    assert!(host.events.contains(&AppEvent::SftpDirectoryLoaded {
        host_id: HostId(10),
        path: "/opt".to_owned(),
        entry_count: 3,
    }));
    assert!(host.events.contains(&AppEvent::SftpTransferProgressed {
        transfer_id: SftpTransferId(7),
        bytes_transferred: 65_536,
        total_bytes: Some(131_072),
        status: SftpTransferStatus::Running,
    }));
}

#[test]
fn drop_upload_drag_download_and_mutations_emit_narrow_app_commands() {
    let mut state = SftpBrowserState::new();
    state.set_default_download_dir(PathBuf::from("/local/downloads"));
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 55, "prod", Some("/srv/app"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    state.react_navigate("/srv/app", &mut host);
    host.commands.clear();

    // Drop local files onto SFTP panel -> SftpUploadFiles into /srv/app.
    assert!(state.react_drop_files(
        vec![PathBuf::from("/local/a.txt"), PathBuf::from("/local/b.bin")],
        &mut host,
    ));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpUploadFiles {
            host_id: HostId(55),
            local_paths: vec![PathBuf::from("/local/a.txt"), PathBuf::from("/local/b.bin")],
            remote_dir: "/srv/app".to_owned(),
        })
    );

    // Download remote file -> SftpDownloadFile into default_download_dir.
    assert!(state.react_download_entry("/srv/app/config.toml", None, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpDownloadFile {
            host_id: HostId(55),
            remote_path: "/srv/app/config.toml".to_owned(),
            local_path: PathBuf::from("/local/downloads").join("config.toml"),
        })
    );

    // Navigate up, create dir, rename, resume, cancel.
    assert!(state.react_navigate_up(&mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpNavigate {
            host_id: HostId(55),
            path: "/srv".to_owned(),
        })
    );

    assert!(state.react_create_dir("releases", &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpCreateDir {
            host_id: HostId(55),
            parent_path: "/srv".to_owned(),
            name: "releases".to_owned(),
        })
    );

    assert!(state.react_rename("/srv/old.txt", "new.txt", &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpRename {
            host_id: HostId(55),
            old_path: "/srv/old.txt".to_owned(),
            new_path: "/srv/new.txt".to_owned(),
        })
    );

    assert!(state.react_resume_transfer(SftpTransferId(9), &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpResumeTransfer {
            transfer_id: SftpTransferId(9),
        })
    );

    assert!(state.react_cancel_transfer(SftpTransferId(9), &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpCancelTransfer {
            transfer_id: SftpTransferId(9),
        })
    );
}

#[test]
fn disconnected_pane_does_not_open_sftp_until_connected_and_panel_open() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();

    // 1. Disconnected pane (handshake still in progress) must NOT emit SftpNavigate.
    let disconnected = SftpTargetContext {
        pane_id: PaneId(1),
        host_id: HostId(77),
        host_label: "bastion".to_owned(),
        cwd: None,
        connected: false,
    };
    assert!(state.derive_focused_pane(Some(&disconnected)));
    state.react_pending(&mut host);
    assert_eq!(state.active_host_id(), Some(HostId(77)));
    assert!(!state.is_loading());
    assert!(
        host.commands.is_empty(),
        "disconnected pane must not issue SftpNavigate before Transport Session connects: {:?}",
        host.commands
    );

    // 2. Pane connects while SFTP panel is still CLOSED -> no unsolicited SFTP channel open.
    let connected = SftpTargetContext {
        connected: true,
        ..disconnected.clone()
    };
    state.derive_focused_pane(Some(&connected));
    state.react_pending(&mut host);
    assert!(
        host.commands.is_empty(),
        "connecting a pane with SFTP panel closed must not open an unsolicited SFTP channel: {:?}",
        host.commands
    );

    // 3. Opening SFTP panel while connected triggers SftpRefresh on the reused Transport Session
    // defaulting to the current user's home directory (".").
    assert!(state.react_toggle_panel(&mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpRefresh {
            host_id: HostId(77),
            path: ".".to_owned(),
        }]
    );
    host.commands.clear();

    // 4. Switching to a disconnected pane while panel is OPEN waits until it connects, then navigates.
    let pane2_disconnected = SftpTargetContext {
        pane_id: PaneId(2),
        host_id: HostId(88),
        host_label: "prod-app".to_owned(),
        cwd: Some("/srv/app".to_owned()),
        connected: false,
    };
    assert!(state.derive_focused_pane(Some(&pane2_disconnected)));
    state.react_pending(&mut host);
    assert!(host.commands.is_empty());

    let pane2_connected = SftpTargetContext {
        connected: true,
        ..pane2_disconnected
    };
    assert!(state.derive_focused_pane(Some(&pane2_connected)));
    state.react_pending(&mut host);
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(88),
            path: ".".to_owned(),
        }]
    );
}

#[test]
fn download_destination_sanitizes_malicious_traversal_names_within_download_dir() {
    let mut state = SftpBrowserState::new();
    let dl_dir = PathBuf::from("/local/downloads");
    state.set_default_download_dir(dl_dir.clone());
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 90, "prod", Some("/srv/app"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    host.commands.clear();

    let malicious_remote_paths = [
        "/srv/app/..\\..\\evil.cmd",
        "/etc/cron.d/pwn",
        "/srv/app/C:\\Windows\\System32\\evil.dll",
        "/srv/app/nginx&calc.exe.conf",
        "/srv/app/..",
    ];

    for remote_path in malicious_remote_paths {
        assert!(state.react_download_entry(remote_path, None, &mut host));
        let Some(AppCommand::SftpDownloadFile { local_path, .. }) = host.commands.pop() else {
            panic!("expected SftpDownloadFile for {remote_path}");
        };
        assert_eq!(
            local_path.parent(),
            Some(dl_dir.as_path()),
            "download path `{local_path:?}` for `{remote_path}` must never escape `{dl_dir:?}`"
        );
        let file_name = local_path
            .file_name()
            .expect("must have file_name")
            .to_string_lossy();
        assert!(!file_name.contains(".."));
        assert!(!file_name.contains('/'));
        assert!(!file_name.contains('\\'));
        assert!(!file_name.contains('&'));
    }

    // Even if a malicious SftpEntry somehow reached the UI table, `download_path_for_entry`
    // stays strictly inside `default_download_dir`.
    let evil_entry = SftpEntry {
        name: "..\\..\\evil.cmd".to_owned(),
        path: "/srv/app/..\\..\\evil.cmd".to_owned(),
        kind: SftpEntryKind::File,
        size: 16,
        modified_epoch_secs: None,
        permissions: Some(0o644),
        symlink_target: None,
        symlink_target_is_dir: None,
        detected_type: None,
    };
    let dest = state.download_path_for_entry(&evil_entry);
    assert_eq!(dest.parent(), Some(dl_dir.as_path()));
    assert_eq!(dest.file_name().unwrap(), "evil.cmd");
}

#[test]
fn inline_name_prompt_supports_create_dir_and_rename_with_keyboard_and_paste_capture() {
    use vt_core::{TerminalKey, TerminalModifiers};

    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 91, "staging", Some("/srv/app"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    state.react_navigate("/srv/app", &mut host);
    host.commands.clear();

    state.set_entries_for_test(vec![SftpEntry {
        name: "old.conf".to_owned(),
        path: "/srv/app/old.conf".to_owned(),
        kind: SftpEntryKind::File,
        size: 100,
        modified_epoch_secs: None,
        permissions: Some(0o644),
        symlink_target: None,
        symlink_target_is_dir: None,
        detected_type: None,
    }]);

    // 1. +Dir inline prompt -> type + paste -> Enter emits SftpCreateDir.
    assert!(!state.is_name_prompt_open());
    assert!(state.open_create_dir_prompt());
    assert!(state.is_name_prompt_open());
    assert!(state.captures_input());

    let no_mods = TerminalModifiers::default();
    assert!(state.react_key(&TerminalKey::Text("rel".to_owned()), no_mods, &mut host));
    assert!(state.react_paste("ease-v2\n"));
    assert!(state.react_key(&TerminalKey::Enter, no_mods, &mut host));
    assert!(!state.is_name_prompt_open());
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpCreateDir {
            host_id: HostId(91),
            parent_path: "/srv/app".to_owned(),
            name: "release-v2".to_owned(),
        })
    );

    // 2. Rename selected entry inline prompt -> prefilled with old.conf -> edit -> Enter emits SftpRename.
    state.file_table.select("/srv/app/old.conf");
    assert!(state.open_rename_selected_prompt());
    assert!(state.is_name_prompt_open());
    assert_eq!(
        state.name_prompt().map(|p| p.input.as_str()),
        Some("old.conf")
    );
    // Clear via Backspace x 8 and type new name via IME commit.
    for _ in 0..8 {
        assert!(state.react_key(&TerminalKey::Backspace, no_mods, &mut host));
    }
    assert!(state.react_ime_commit("nginx.conf"));
    assert!(state.react_key(&TerminalKey::Enter, no_mods, &mut host));
    assert!(!state.is_name_prompt_open());
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpRename {
            host_id: HostId(91),
            old_path: "/srv/app/old.conf".to_owned(),
            new_path: "/srv/app/nginx.conf".to_owned(),
        })
    );

    // 3. Escape cancels without emitting any command.
    assert!(state.open_create_dir_prompt());
    assert!(state.react_key(&TerminalKey::Escape, no_mods, &mut host));
    assert!(!state.is_name_prompt_open());
    assert!(host.commands.is_empty());
}

#[test]
fn selected_directory_download_and_delete_emit_recursive_download_and_confirmation_request() {
    let mut state = SftpBrowserState::new();
    let dl_dir = PathBuf::from("/local/downloads");
    state.set_default_download_dir(dl_dir.clone());
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 92, "prod", Some("/srv/app"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    host.commands.clear();

    state.set_entries_for_test(vec![
        SftpEntry {
            name: "releases".to_owned(),
            path: "/srv/app/releases".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: None,
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            name: "config.toml".to_owned(),
            path: "/srv/app/config.toml".to_owned(),
            kind: SftpEntryKind::File,
            size: 256,
            modified_epoch_secs: None,
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
    ]);

    // 1. Selecting a directory and downloading emits SftpDownloadDir into sanitized download_dir.
    state.file_table.select("/srv/app/releases");
    assert!(state.react_download_selected(&mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpDownloadDir {
            host_id: HostId(92),
            remote_path: "/srv/app/releases".to_owned(),
            local_dir: dl_dir.join("releases"),
        })
    );

    // 2. Malicious folder name is sanitized inside download_dir.
    assert!(state.react_download_dir("/srv/app/..\\..\\CON", None, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpDownloadDir {
            host_id: HostId(92),
            remote_path: "/srv/app/..\\..\\CON".to_owned(),
            local_dir: dl_dir.join("_CON"),
        })
    );

    // 3. Deleting a selected directory routes through SftpRequestDelete (secondary confirmation).
    assert!(state.react_delete_selected(&mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpRequestDelete {
            host_id: HostId(92),
            path: "/srv/app/releases".to_owned(),
            is_dir: true,
        })
    );

    // 4. Ingesting recursive transfer updates preserves aggregated file count and current_file.
    host.incoming
        .push(SftpEvent::TransferUpdated(SftpTransferItem {
            id: SftpTransferId(15),
            host_id: HostId(92),
            direction: SftpTransferDirection::Download,
            local_path: dl_dir.join("releases"),
            remote_path: "/srv/app/releases".to_owned(),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 128_000,
            total_bytes: Some(256_000),
            resumed_from_offset: 0,
            status: SftpTransferStatus::Running,
            is_recursive: true,
            files_completed: 3,
            total_files: Some(8),
            current_file: Some("v2/app.bin".to_owned()),
        }));
    assert!(state.ingest(&mut host));
    let item = &state.transfers()[0];
    assert!(item.is_recursive);
    assert_eq!(item.files_completed, 3);
    assert_eq!(item.total_files, Some(8));
    assert_eq!(item.current_file.as_deref(), Some("v2/app.bin"));
}

#[test]
fn chmod_modal_synchronizes_rwx_bits_octal_input_special_bits_and_recursive_flag() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 94, "prod", Some("/srv/app"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    host.commands.clear();

    state.set_entries_for_test(vec![
        SftpEntry {
            name: "deploy.sh".to_owned(),
            path: "/srv/app/deploy.sh".to_owned(),
            kind: SftpEntryKind::File,
            size: 512,
            modified_epoch_secs: None,
            permissions: Some(0o104644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            name: "releases".to_owned(),
            path: "/srv/app/releases".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: None,
            permissions: Some(0o040755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
    ]);

    // 1. Open chmod modal on file with setuid bit (0o4644) -> strips file-type bits, keeps special bits.
    assert!(state.open_chmod_modal_for("/srv/app/deploy.sh"));
    assert!(state.is_chmod_modal_open());
    assert!(state.captures_input());
    {
        let m = state.chmod_modal().expect("chmod modal");
        assert_eq!(m.mode, 0o4644);
        assert_eq!(m.octal_input, "4644");
        assert!(!m.is_dir);
        assert!(!m.recursive);
        assert!(m.validation_error.is_none());
    }

    // 2. Toggle Owner Execute (0o100) -> updates mode + octal input while preserving setuid bit 4!
    assert!(state.toggle_chmod_bit(0o100));
    {
        let m = state.chmod_modal().expect("chmod modal");
        assert_eq!(m.mode, 0o4744);
        assert_eq!(m.octal_input, "4744");
    }

    // 3. Edit octal input to 3-digit "755" -> syncs bits cleanly.
    assert!(state.set_chmod_octal_input("755"));
    {
        let m = state.chmod_modal().expect("chmod modal");
        assert_eq!(m.mode, 0o0755);
        assert!(m.validation_error.is_none());
    }

    // 4. Edit octal input to 4-digit "2750" -> syncs setgid + rwx bits.
    assert!(state.set_chmod_octal_input("2750"));
    {
        let m = state.chmod_modal().expect("chmod modal");
        assert_eq!(m.mode, 0o2750);
        assert!(m.validation_error.is_none());
    }

    // 5. Invalid octal sets validation error and blocks confirm.
    assert!(state.set_chmod_octal_input("0899"));
    assert!(
        state
            .chmod_modal()
            .expect("modal")
            .validation_error
            .is_some()
    );
    assert!(state.confirm_chmod_modal().is_none());
    assert!(state.is_chmod_modal_open());

    // 6. Recursive toggle is rejected on files.
    assert!(!state.set_chmod_recursive(true));
    assert!(!state.chmod_modal().expect("modal").recursive);

    // 7. Valid octal confirms and emits AppCommand::SftpChmod { recursive: false }.
    assert!(state.set_chmod_octal_input("0640"));
    assert_eq!(
        state.confirm_chmod_modal(),
        Some(AppCommand::SftpChmod {
            host_id: HostId(94),
            path: "/srv/app/deploy.sh".to_owned(),
            mode: 0o0640,
            recursive: false,
        })
    );
    assert!(!state.is_chmod_modal_open());

    // 8. Directory chmod allows recursive toggle and emits AppCommand::SftpChmod { recursive: true }.
    assert!(state.open_chmod_modal_for("/srv/app/releases"));
    assert!(state.set_chmod_recursive(true));
    assert!(state.toggle_chmod_bit(0o001)); // 0755 -> 0754
    assert_eq!(
        state.confirm_chmod_modal(),
        Some(AppCommand::SftpChmod {
            host_id: HostId(94),
            path: "/srv/app/releases".to_owned(),
            mode: 0o0754,
            recursive: true,
        })
    );
    assert!(!state.is_chmod_modal_open());
}

#[test]
fn editable_breadcrumb_address_bar_navigates_on_enter_and_cancels_on_escape() {
    use vt_core::{TerminalKey, TerminalModifiers};

    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 95, "staging", Some("/var/log"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    state.react_navigate("/var/log", &mut host);
    host.commands.clear();

    assert!(!state.is_path_editing());
    assert!(state.begin_path_edit());
    assert!(state.is_path_editing());
    assert!(state.captures_input());
    assert_eq!(state.path_edit().text, "/var/log");

    // Edit path to non-normalized input and press Enter -> navigates to normalized path.
    state.set_path_edit_text("/var/log/../../etc/nginx/");
    let no_mods = TerminalModifiers::default();
    assert!(state.react_key(&TerminalKey::Enter, no_mods, &mut host));
    assert!(!state.is_path_editing());
    assert!(!state.captures_input());
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpNavigate {
            host_id: HostId(95),
            path: "/etc/nginx".to_owned(),
        })
    );

    // Re-enter edit mode and press Escape -> restores breadcrumbs without issuing RPC.
    assert!(state.begin_path_edit());
    state.set_path_edit_text("/tmp/discard");
    assert!(state.react_key(&TerminalKey::Escape, no_mods, &mut host));
    assert!(!state.is_path_editing());
    assert!(host.commands.is_empty());
}

#[test]
fn inline_directory_filter_filters_live_case_insensitively_with_show_hidden_and_clears_on_dir_change()
 {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 96, "dev", Some("/etc/nginx"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    host.commands.clear();

    state.set_entries_for_test(vec![
        SftpEntry {
            name: "nginx.conf".to_owned(),
            path: "/etc/nginx/nginx.conf".to_owned(),
            kind: SftpEntryKind::File,
            size: 1024,
            modified_epoch_secs: None,
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            name: "Sites-Enabled".to_owned(),
            path: "/etc/nginx/Sites-Enabled".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: None,
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            name: ".env.nginx".to_owned(),
            path: "/etc/nginx/.env.nginx".to_owned(),
            kind: SftpEntryKind::File,
            size: 64,
            modified_epoch_secs: None,
            permissions: Some(0o600),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
    ]);

    // 1. Live case-insensitive filter issues zero remote RPCs and composes with show_hidden=false.
    assert!(state.set_filter_query("NGINX"));
    assert!(
        host.commands.is_empty(),
        "filtering must issue zero remote RPCs"
    );
    let visible: Vec<&str> = state
        .visible_entries()
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(visible, vec!["nginx.conf"]);

    // 2. Enabling show_hidden includes matching dotfiles.
    state.set_show_hidden(true);
    let visible_with_hidden: Vec<&str> = state
        .visible_entries()
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(visible_with_hidden, vec![".env.nginx", "nginx.conf"]);

    // 3. Focusing filter captures input; blur_inline_inputs releases capture without clearing query.
    state.set_filter_focused(true);
    assert!(state.captures_input());
    state.blur_inline_inputs();
    assert!(!state.captures_input());
    assert_eq!(state.filter_query(), "NGINX");

    // 4. Navigating to another directory clears the filter cleanly.
    state.react_navigate("/var/log", &mut host);
    assert!(state.filter_query().is_empty());
}

#[test]
fn symlink_target_jump_resolves_relative_and_absolute_dir_and_file_targets() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 97, "prod", Some("/srv/app"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    host.commands.clear();

    let dir_link = SftpEntry {
        name: "current".to_owned(),
        path: "/srv/app/current".to_owned(),
        kind: SftpEntryKind::Symlink,
        size: 0,
        modified_epoch_secs: None,
        permissions: Some(0o777),
        symlink_target: Some("../releases/v2".to_owned()),
        symlink_target_is_dir: Some(true),
        detected_type: None,
    };
    let file_link = SftpEntry {
        name: "active.conf".to_owned(),
        path: "/srv/app/active.conf".to_owned(),
        kind: SftpEntryKind::Symlink,
        size: 0,
        modified_epoch_secs: None,
        permissions: Some(0o777),
        symlink_target: Some("/etc/nginx/sites-available/prod.conf".to_owned()),
        symlink_target_is_dir: Some(false),
        detected_type: None,
    };
    let unknown_link = SftpEntry {
        name: "dangling".to_owned(),
        path: "/srv/app/dangling".to_owned(),
        kind: SftpEntryKind::Symlink,
        size: 0,
        modified_epoch_secs: None,
        permissions: Some(0o777),
        symlink_target: Some("../shared/missing.txt".to_owned()),
        symlink_target_is_dir: None,
        detected_type: None,
    };

    assert_eq!(
        SftpBrowserState::symlink_jump_destination(&dir_link).as_deref(),
        Some("/srv/releases/v2")
    );
    assert_eq!(
        SftpBrowserState::symlink_jump_destination(&file_link).as_deref(),
        Some("/etc/nginx/sites-available")
    );
    assert_eq!(
        SftpBrowserState::symlink_jump_destination(&unknown_link).as_deref(),
        Some("/srv/shared")
    );

    assert!(state.react_jump_to_symlink_target(&dir_link, &mut host));
    assert_eq!(
        host.commands.pop(),
        Some(AppCommand::SftpNavigate {
            host_id: HostId(97),
            path: "/srv/releases/v2".to_owned(),
        })
    );
}

#[test]
fn opening_sftp_panel_syncs_terminal_cwd_when_follow_enabled_and_defaults_to_user_home() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();

    // Without OSC 7 CWD, initial target path defaults to "." (resolved to user home directory).
    let ctx_no_cwd = target_ctx(1, 50, "linux-box", None);
    state.derive_focused_pane(Some(&ctx_no_cwd));
    state.react_pending(&mut host);
    assert_eq!(state.current_path(), ".");

    // Connected event updates "." to the resolved user home directory.
    host.incoming.push(SftpEvent::Connected {
        host_id: HostId(50),
        initial_path: "/home/alice".to_owned(),
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.current_path(), "/home/alice");
    host.commands.clear();

    // Terminal emits CWD /var/log/app while SFTP panel is closed and follow_cwd is OFF by default.
    assert!(!state.follow_cwd());
    let ctx_cwd = target_ctx(1, 50, "linux-box", Some("/var/log/app"));
    state.derive_focused_pane(Some(&ctx_cwd));
    state.react_pending(&mut host);
    state.react_navigate("/etc", &mut host);
    assert_eq!(state.current_path(), "/etc");
    host.commands.clear();

    // Opening SFTP panel with follow_cwd OFF (default) stays on /etc.
    assert!(state.react_toggle_panel(&mut host));
    assert!(state.panel_open());
    assert_eq!(state.current_path(), "/etc");
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpRefresh {
            host_id: HostId(50),
            path: "/etc".to_owned(),
        }]
    );
    host.commands.clear();

    // Close panel, enable follow_cwd, browse to /tmp, re-open -> automatically switches to /var/log/app.
    state.react_toggle_panel(&mut host);
    assert!(state.react_set_follow_cwd(true, &mut host));
    assert!(state.follow_cwd());
    state.react_navigate("/tmp", &mut host);
    assert_eq!(state.current_path(), "/tmp");
    host.commands.clear();

    assert!(state.react_toggle_panel(&mut host));
    assert_eq!(state.current_path(), "/var/log/app");
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(50),
            path: "/var/log/app".to_owned(),
        }]
    );
}

#[test]
fn probed_terminal_cwd_resolves_home_and_syncs_one_way_terminal_to_sftp_only() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();

    let ctx = target_ctx(1, 60, "ubuntu-box", None);
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    host.incoming.push(SftpEvent::Connected {
        host_id: HostId(60),
        initial_path: "/home/ubuntu".to_owned(),
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.current_path(), "/home/ubuntu");
    host.commands.clear();

    // Enable Terminal -> SFTP sync.
    assert!(state.react_set_follow_cwd(true, &mut host));
    host.commands.clear();

    // Probed CWD arrives as ~/projects -> resolved against host home dir and SFTP navigates.
    host.incoming.push(SftpEvent::TerminalCwdProbed {
        host_id: HostId(60),
        pane_id: PaneId(1),
        cwd: "~/projects".to_owned(),
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.current_path(), "/home/ubuntu/projects");
    assert!(host.commands.contains(&AppCommand::UpdatePaneCwd {
        pane_id: PaneId(1),
        cwd: "/home/ubuntu/projects".to_owned(),
    }));
    assert!(host.commands.contains(&AppCommand::SftpNavigate {
        host_id: HostId(60),
        path: "/home/ubuntu/projects".to_owned(),
    }));
    host.commands.clear();

    // Navigating inside SFTP is strictly one-way (must NEVER emit SftpCdInTerminal or PTY bytes).
    assert!(state.react_navigate("/etc/nginx", &mut host));
    assert_eq!(state.current_path(), "/etc/nginx");
    assert!(!host.commands.iter().any(|cmd| matches!(
        cmd,
        AppCommand::SftpCdInTerminal { .. }
            | AppCommand::SendPtyBytes { .. }
            | AppCommand::SendCommandBatch { .. }
    )));
}

#[test]
fn transfers_are_scoped_per_ssh_connection_and_clearable() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();

    let ctx_a = target_ctx(1, 10, "host-a", Some("/home/a"));
    state.derive_focused_pane(Some(&ctx_a));
    state.react_pending(&mut host);
    host.commands.clear();

    let make_transfer =
        |id: u64, hid: u64, name: &str, status: SftpTransferStatus| SftpTransferItem {
            id: SftpTransferId(id),
            host_id: HostId(hid),
            direction: SftpTransferDirection::Upload,
            local_path: PathBuf::from(format!("/local/{name}")),
            remote_path: format!("/remote/{name}"),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 100,
            total_bytes: Some(100),
            resumed_from_offset: 0,
            status,
            is_recursive: false,
            files_completed: 1,
            total_files: Some(1),
            current_file: None,
        };

    state.upsert_transfer_for_test(make_transfer(
        1,
        10,
        "done-a.txt",
        SftpTransferStatus::Completed,
    ));
    state.upsert_transfer_for_test(make_transfer(
        2,
        10,
        "run-a.txt",
        SftpTransferStatus::Running,
    ));
    state.upsert_transfer_for_test(make_transfer(
        3,
        20,
        "done-b.txt",
        SftpTransferStatus::Completed,
    ));

    // Active Host A sees ONLY Host A's transfers (2 items, not Host B's).
    assert_eq!(state.active_transfers().len(), 2);
    assert!(state.has_clearable_active_transfers());

    // Switch to Host B -> Host A's transfers disappear, only Host B's transfer is visible.
    let ctx_b = target_ctx(2, 20, "host-b", Some("/home/b"));
    state.derive_focused_pane(Some(&ctx_b));
    state.react_pending(&mut host);
    assert_eq!(state.active_transfers().len(), 1);
    assert_eq!(state.active_transfers()[0].id, SftpTransferId(3));

    // Clearing Host B removes Host B's completed item while keeping Host A untouched.
    host.commands.clear();
    assert!(state.react_clear_transfers(&mut host));
    assert!(state.active_transfers().is_empty());
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpClearTransfers {
            host_id: HostId(20),
        }]
    );

    // Switch back to Host A -> Host A still has its 2 transfers; clearing removes only Completed,
    // preserving the Running transfer.
    state.derive_focused_pane(Some(&ctx_a));
    state.react_pending(&mut host);
    assert_eq!(state.active_transfers().len(), 2);
    assert_eq!(state.clear_transfers_for_host(HostId(10)), 1);
    assert_eq!(state.active_transfers().len(), 1);
    assert_eq!(state.active_transfers()[0].id, SftpTransferId(2));
}

#[test]
fn directory_cache_serves_instant_entries_on_parent_child_navigation_and_formats_type_and_mtime() {
    use feature_sftp_browser::{format_entry_type, format_modified_epoch};

    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 33, "fast-sftp", Some("/srv"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);

    let root_entries = vec![
        SftpEntry {
            name: "app".to_owned(),
            path: "/srv/app".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 0,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            name: "nginx.conf".to_owned(),
            path: "/srv/nginx.conf".to_owned(),
            kind: SftpEntryKind::File,
            size: 512,
            modified_epoch_secs: Some(1_700_000_120),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("TXT".to_owned()),
        },
    ];
    host.incoming.push(SftpEvent::DirectoryListed {
        host_id: HostId(33),
        path: "/srv".to_owned(),
        entries: root_entries.clone(),
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.visible_entries().len(), 2);

    // Formatting checks for file type (folders stay "文件夹", regular files use content-probed
    // detected_type and fall back to "未知类型", never "文件" or filename extension) & mtime.
    assert_eq!(format_entry_type(&root_entries[0]), "文件夹");
    assert_eq!(format_entry_type(&root_entries[1]), "TXT");
    let spoofed_png = SftpEntry {
        name: "photo.txt".to_owned(),
        path: "/srv/photo.txt".to_owned(),
        kind: SftpEntryKind::File,
        size: 128,
        modified_epoch_secs: None,
        permissions: Some(0o100_644),
        symlink_target: None,
        symlink_target_is_dir: None,
        detected_type: Some("PNG".to_owned()),
    };
    assert_eq!(format_entry_type(&spoofed_png), "PNG");
    assert_eq!(
        format_modified_epoch(Some(1_700_000_000)),
        "2023-11-14 22:13"
    );
    assert_eq!(format_modified_epoch(None), "—");

    // Special POSIX inode types (`S_IFMT` bits in `permissions`) resolve independently of filename.
    let make_special = |name: &str, kind: SftpEntryKind, perms: Option<u32>| SftpEntry {
        name: name.to_owned(),
        path: format!("/dev/{name}"),
        kind,
        size: 0,
        modified_epoch_secs: None,
        permissions: perms,
        symlink_target: None,
        symlink_target_is_dir: None,
        detected_type: None,
    };
    assert_eq!(
        format_entry_type(&make_special(
            "app.sock",
            SftpEntryKind::Other,
            Some(0o140_755)
        )),
        "套接字"
    );
    assert_eq!(
        format_entry_type(&make_special(
            "null.txt",
            SftpEntryKind::Other,
            Some(0o020_666)
        )),
        "字符设备"
    );
    assert_eq!(
        format_entry_type(&make_special(
            "sda.conf",
            SftpEntryKind::Other,
            Some(0o060_660)
        )),
        "块设备"
    );
    assert_eq!(
        format_entry_type(&make_special(
            "pipe.log",
            SftpEntryKind::Other,
            Some(0o010_644)
        )),
        "命名管道"
    );
    assert_eq!(
        format_entry_type(&make_special(
            "link.tar.gz",
            SftpEntryKind::Symlink,
            Some(0o120_777)
        )),
        "符号链接"
    );

    // Navigate into uncached child "/srv/app" -> stale parent rows clear immediately.
    state.note_navigated_path(HostId(33), "/srv/app");
    assert_eq!(state.current_path(), "/srv/app");
    assert!(state.visible_entries().is_empty());

    // Populate child directory with an undetected regular file -> renders "未知类型" (never "文件").
    host.incoming.push(SftpEvent::DirectoryListed {
        host_id: HostId(33),
        path: "/srv/app".to_owned(),
        entries: vec![SftpEntry {
            name: "server.rs".to_owned(),
            path: "/srv/app/server.rs".to_owned(),
            kind: SftpEntryKind::File,
            size: 2048,
            modified_epoch_secs: Some(1_700_000_500),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        }],
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.visible_entries().len(), 1);
    assert_eq!(format_entry_type(state.visible_entries()[0]), "未知类型");

    // Navigate back up to "/srv" -> cached entries render IMMEDIATELY before network replies!
    state.note_navigated_path(HostId(33), "/srv");
    assert_eq!(state.current_path(), "/srv");
    assert_eq!(
        state.visible_entries().len(),
        2,
        "cached parent directory entries must display immediately on navigate up"
    );
    assert_eq!(state.visible_entries()[0].name, "app");
    assert_eq!(format_entry_type(state.visible_entries()[1]), "TXT");

    // Raw revalidation with matching size/mtime preserves cached detected_type without flicker.
    host.incoming.push(SftpEvent::DirectoryListed {
        host_id: HostId(33),
        path: "/srv".to_owned(),
        entries: vec![
            root_entries[0].clone(),
            SftpEntry {
                detected_type: None,
                ..root_entries[1].clone()
            },
        ],
    });
    assert!(state.ingest(&mut host));
    assert_eq!(format_entry_type(state.visible_entries()[1]), "TXT");

    // Changing size invalidates the cached detected_type so stale types are never kept.
    host.incoming.push(SftpEvent::DirectoryListed {
        host_id: HostId(33),
        path: "/srv".to_owned(),
        entries: vec![
            root_entries[0].clone(),
            SftpEntry {
                size: 1024,
                detected_type: None,
                ..root_entries[1].clone()
            },
        ],
    });
    assert!(state.ingest(&mut host));
    assert_eq!(format_entry_type(state.visible_entries()[1]), "未知类型");

    // Vault lock must wipe directory cache completely.
    state.reset_on_vault_lock();
    state.derive_focused_pane(Some(&ctx));
    assert!(state.visible_entries().is_empty());
}

#[test]
fn incremental_file_types_detected_patches_visible_rows_and_cache_without_disrupting_selection() {
    use feature_sftp_browser::format_entry_type;

    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 44, "async-types", Some("/srv"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);

    host.incoming.push(SftpEvent::DirectoryListed {
        host_id: HostId(44),
        path: "/srv".to_owned(),
        entries: vec![
            SftpEntry {
                name: "sub".to_owned(),
                path: "/srv/sub".to_owned(),
                kind: SftpEntryKind::Directory,
                size: 0,
                modified_epoch_secs: Some(1_700_000_000),
                permissions: Some(0o755),
                symlink_target: None,
                symlink_target_is_dir: None,
                detected_type: None,
            },
            SftpEntry {
                name: "photo.txt".to_owned(),
                path: "/srv/photo.txt".to_owned(),
                kind: SftpEntryKind::File,
                size: 256,
                modified_epoch_secs: Some(1_700_000_100),
                permissions: Some(0o644),
                symlink_target: None,
                symlink_target_is_dir: None,
                detected_type: None,
            },
            SftpEntry {
                name: "report.bin".to_owned(),
                path: "/srv/report.bin".to_owned(),
                kind: SftpEntryKind::File,
                size: 512,
                modified_epoch_secs: Some(1_700_000_200),
                permissions: Some(0o644),
                symlink_target: None,
                symlink_target_is_dir: None,
                detected_type: None,
            },
        ],
    });
    assert!(state.ingest(&mut host));
    host.events.clear();
    state.file_table.select("/srv/photo.txt");
    assert_eq!(format_entry_type(state.visible_entries()[1]), "未知类型");
    assert_eq!(format_entry_type(state.visible_entries()[2]), "未知类型");

    // First async batch updates photo.txt in-place without clearing selection or emitting reload.
    host.incoming.push(SftpEvent::FileTypesDetected {
        host_id: HostId(44),
        path: "/srv".to_owned(),
        updates: vec![("/srv/photo.txt".to_owned(), "PNG".to_owned())],
    });
    assert!(state.ingest(&mut host));
    assert!(host.events.is_empty());
    assert!(state.file_table.is_selected("/srv/photo.txt"));
    assert_eq!(format_entry_type(state.visible_entries()[1]), "PNG");
    assert_eq!(format_entry_type(state.visible_entries()[2]), "未知类型");

    // Navigate into /srv/sub; a late FileTypesDetected for /srv still warms its dir_cache.
    state.note_navigated_path(HostId(44), "/srv/sub");
    host.incoming.push(SftpEvent::FileTypesDetected {
        host_id: HostId(44),
        path: "/srv".to_owned(),
        updates: vec![("/srv/report.bin".to_owned(), "PDF".to_owned())],
    });
    let _ = state.ingest(&mut host);

    // Navigating back to /srv immediately renders both cached types on frame 1.
    state.note_navigated_path(HostId(44), "/srv");
    assert_eq!(format_entry_type(state.visible_entries()[1]), "PNG");
    assert_eq!(format_entry_type(state.visible_entries()[2]), "PDF");
}

#[test]
fn refresh_repopulates_dir_cache_kind_sort_updates_on_async_types_and_peer_selection_stays_synced()
{
    use feature_sftp_browser::format_entry_type;

    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 55, "review-fixes", Some("/srv"));
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);

    let initial = vec![
        SftpEntry {
            name: "alpha.dat".to_owned(),
            path: "/srv/alpha.dat".to_owned(),
            kind: SftpEntryKind::File,
            size: 100,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o100_644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("TXT".to_owned()),
        },
        SftpEntry {
            name: "beta.dat".to_owned(),
            path: "/srv/beta.dat".to_owned(),
            kind: SftpEntryKind::File,
            size: 200,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o100_644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("PNG".to_owned()),
        },
    ];
    host.incoming.push(SftpEvent::DirectoryListed {
        host_id: HostId(55),
        path: "/srv".to_owned(),
        entries: initial.clone(),
    });
    assert!(state.ingest(&mut host));

    // Explicit refresh invalidates dir_cache; subsequent unchanged DirectoryListed must clear
    // stale detected_type and repopulate dir_cache (not skip caching via unchanged fast-path).
    assert!(state.react_refresh(&mut host));
    let raw_after_refresh: Vec<SftpEntry> = initial
        .iter()
        .map(|e| SftpEntry {
            detected_type: None,
            ..e.clone()
        })
        .collect();
    host.incoming.push(SftpEvent::DirectoryListed {
        host_id: HostId(55),
        path: "/srv".to_owned(),
        entries: raw_after_refresh,
    });
    assert!(state.ingest(&mut host));
    assert_eq!(format_entry_type(state.visible_entries()[0]), "未知类型");

    // Sort by "kind" ascending: once FileTypesDetected arrives ("ZIP" vs "JSON"), rows re-sort!
    state.react_sort("kind", SortDir::Ascending);
    host.incoming.push(SftpEvent::FileTypesDetected {
        host_id: HostId(55),
        path: "/srv".to_owned(),
        updates: vec![
            ("/srv/alpha.dat".to_owned(), "ZIP".to_owned()),
            ("/srv/beta.dat".to_owned(), "JSON".to_owned()),
        ],
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.visible_entries()[0].name, "beta.dat");
    assert_eq!(format_entry_type(state.visible_entries()[0]), "JSON");
    assert_eq!(state.visible_entries()[1].name, "alpha.dat");
    assert_eq!(format_entry_type(state.visible_entries()[1]), "ZIP");

    // Navigating away and back proves dir_cache was repopulated and updated by FileTypesDetected.
    state.note_navigated_path(HostId(55), "/tmp");
    assert!(state.visible_entries().is_empty());
    state.note_navigated_path(HostId(55), "/srv");
    assert_eq!(state.visible_entries().len(), 2);
    assert_eq!(format_entry_type(state.visible_entries()[0]), "JSON");

    // Dual-pane peer_table selection stays synced with peer_selected_path across LocalFileTypesDetected
    // and peer_navigate_up.
    let local_dir = std::path::PathBuf::from("/local/dir");
    let _ = state.select_peer_local(Some(local_dir.clone()));
    host.incoming.push(SftpEvent::LocalDirectoryListed {
        path: local_dir.clone(),
        entries: vec![SftpEntry {
            name: "doc.bin".to_owned(),
            path: "/local/dir/doc.bin".to_owned(),
            kind: SftpEntryKind::File,
            size: 64,
            modified_epoch_secs: None,
            permissions: None,
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        }],
    });
    assert!(state.ingest(&mut host));
    host.incoming.push(SftpEvent::LocalFileTypesDetected {
        path: local_dir,
        updates: vec![("/local/dir/doc.bin".to_owned(), "PDF".to_owned())],
    });
    assert!(state.ingest(&mut host));
    assert_eq!(format_entry_type(&state.peer_entries()[0]), "PDF");

    state.select_peer_entry("/local/dir/doc.bin".to_owned());
    assert!(state.peer_table.is_selected("/local/dir/doc.bin"));
    let _ = state.peer_navigate_up();
    assert!(state.peer_selected_path().is_none());
    assert!(!state.peer_table.is_selected("/local/dir/doc.bin"));
}
