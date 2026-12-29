use std::path::PathBuf;

use app_kernel::{
    AppCommand, AppEvent, HostId, PaneId, SftpEvent, SftpHost, SftpSyncAction, SftpSyncEntry,
    SftpSyncPlan, SftpSyncReport, SftpTargetContext,
};
use feature_sftp_browser::SftpBrowserState;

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

fn target_ctx(host: u64, label: &str, cwd: &str) -> SftpTargetContext {
    SftpTargetContext {
        pane_id: PaneId(1),
        host_id: HostId(host),
        host_label: label.to_owned(),
        cwd: Some(cwd.to_owned()),
        connected: true,
    }
}

fn sample_plan(local_root: PathBuf, remote_root: &str) -> SftpSyncPlan {
    SftpSyncPlan {
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.clone(),
        remote_root: remote_root.to_owned(),
        entries: vec![
            SftpSyncEntry {
                relative_path: "added.txt".to_owned(),
                action: SftpSyncAction::Add,
                local_path: Some(local_root.join("added.txt")),
                remote_path: format!("{remote_root}/added.txt"),
                local_size: Some(12),
                remote_size: None,
                local_mtime_epoch_secs: Some(1_700_000_000),
                remote_mtime_epoch_secs: None,
            },
            SftpSyncEntry {
                relative_path: "app.conf".to_owned(),
                action: SftpSyncAction::Overwrite,
                local_path: Some(local_root.join("app.conf")),
                remote_path: format!("{remote_root}/app.conf"),
                local_size: Some(24),
                remote_size: Some(20),
                local_mtime_epoch_secs: Some(1_700_000_010),
                remote_mtime_epoch_secs: Some(1_700_000_000),
            },
            SftpSyncEntry {
                relative_path: "extra.log".to_owned(),
                action: SftpSyncAction::DeleteExtraneous,
                local_path: None,
                remote_path: format!("{remote_root}/extra.log"),
                local_size: None,
                remote_size: Some(64),
                local_mtime_epoch_secs: None,
                remote_mtime_epoch_secs: Some(1_700_000_000),
            },
            SftpSyncEntry {
                relative_path: "same.txt".to_owned(),
                action: SftpSyncAction::Unchanged,
                local_path: Some(local_root.join("same.txt")),
                remote_path: format!("{remote_root}/same.txt"),
                local_size: Some(5),
                remote_size: Some(5),
                local_mtime_epoch_secs: Some(1_700_000_000),
                remote_mtime_epoch_secs: Some(1_700_000_000),
            },
        ],
    }
}

#[test]
fn prod_sync_delete_is_disabled_by_default_and_requires_second_step_confirmation() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    state.derive_focused_pane(Some(&target_ctx(7, "prod-api", "/srv/app")));
    state.react_pending(&mut host);
    host.commands.clear();

    let cmd = state
        .react_open_sync_preview("/srv/app", "prod-api", true)
        .expect("sync command");
    let AppCommand::SftpComputeSyncPlan {
        host_id,
        local_root,
        remote_root,
        ..
    } = cmd
    else {
        panic!("expected SftpComputeSyncPlan, got {cmd:?}");
    };
    assert_eq!(host_id, HostId(7));
    assert_eq!(remote_root, "/srv/app");
    assert_eq!(local_root, state.sync_local_root_for_remote_dir("/srv/app"));
    assert!(state.is_sync_preview_open());
    assert!(!state.is_sync_delete_confirm_open());

    // Plan arrives with a DeleteExtraneous candidate; prod delete remains off by default.
    let plan = sample_plan(local_root.clone(), "/srv/app");
    host.incoming.push(SftpEvent::SyncPlanReady {
        host_id,
        plan: plan.clone(),
    });
    assert!(state.ingest(&mut host));
    let sync = state.sync_ui().expect("sync ui");
    assert!(!sync.scanning);
    assert!(!sync.include_delete, "prod --delete must default OFF");
    assert!(!sync.delete_confirmed);
    assert_eq!(plan.delete_paths(), vec!["/srv/app/extra.log".to_owned()]);
    assert!(!state.effective_sync_include_delete(true));

    // Even if a caller requests delete, prod execution carries include_delete=false.
    let exec_cmd = state.react_sync_execute(false).expect("execute command");
    match exec_cmd {
        AppCommand::SftpExecuteSyncPlan {
            include_delete,
            dry_run,
            ..
        } => {
            assert!(
                !include_delete,
                "prod delete must be disabled before confirmation"
            );
            assert!(!dry_run);
        }
        other => panic!("unexpected command: {other:?}"),
    }
    host.incoming.push(SftpEvent::SyncExecuted {
        host_id,
        report: SftpSyncReport {
            dry_run: false,
            include_delete: false,
            added: 1,
            overwritten: 1,
            deleted: 0,
            unchanged: 1,
            bytes_transferred: 36,
        },
    });
    state.ingest(&mut host);

    // First toggle attempt opens second-step strong confirmation; does NOT enable deletion.
    assert!(state.react_sync_toggle_delete());
    assert!(state.is_sync_delete_confirm_open());
    assert!(!state.sync_ui().unwrap().include_delete);
    assert!(!state.sync_ui().unwrap().delete_confirmed);
    let exec_cmd = state.react_sync_execute(false).expect("execute command");
    assert!(matches!(
        exec_cmd,
        AppCommand::SftpExecuteSyncPlan {
            include_delete: false,
            ..
        }
    ));

    // Cancel keeps deletion disabled.
    assert!(state.cancel_sync_delete());
    assert!(!state.is_sync_delete_confirm_open());
    assert!(!state.sync_ui().unwrap().include_delete);
    assert!(!state.sync_ui().unwrap().delete_confirmed);
    host.incoming.push(SftpEvent::SyncExecuted {
        host_id,
        report: SftpSyncReport {
            dry_run: false,
            include_delete: false,
            added: 0,
            overwritten: 0,
            deleted: 0,
            unchanged: 4,
            bytes_transferred: 0,
        },
    });
    state.ingest(&mut host);

    // Second-step explicit confirmation enables deletion and includes it in execution.
    assert!(state.react_sync_toggle_delete());
    assert!(state.is_sync_delete_confirm_open());
    assert!(state.confirm_sync_delete());
    assert!(!state.is_sync_delete_confirm_open());
    let sync = state.sync_ui().unwrap();
    assert!(sync.include_delete);
    assert!(sync.delete_confirmed);
    assert!(state.effective_sync_include_delete(true));
    let exec_cmd = state.react_sync_execute(false).expect("execute command");
    assert!(matches!(
        exec_cmd,
        AppCommand::SftpExecuteSyncPlan {
            include_delete: true,
            ..
        }
    ));

    // Closing clears transient state.
    assert!(state.close_sync_preview());
    assert!(!state.is_sync_preview_open());
    assert!(!state.effective_sync_include_delete(true));
}

#[test]
fn non_prod_sync_delete_defaults_off_and_toggles_without_prod_confirmation() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    state.derive_focused_pane(Some(&target_ctx(3, "dev-api", "/srv/dev")));
    state.react_pending(&mut host);
    let cmd = state
        .react_open_sync_preview("/srv/dev", "dev-api", false)
        .expect("sync command");
    let AppCommand::SftpComputeSyncPlan { host_id, .. } = cmd else {
        panic!("expected compute command");
    };
    let local_root = state.sync_local_root_for_remote_dir("/srv/dev");
    host.incoming.push(SftpEvent::SyncPlanReady {
        host_id,
        plan: sample_plan(local_root, "/srv/dev"),
    });
    state.ingest(&mut host);

    assert!(!state.sync_ui().unwrap().include_delete);
    assert!(state.react_sync_toggle_delete());
    assert!(!state.is_sync_delete_confirm_open());
    assert!(state.sync_ui().unwrap().include_delete);
    let exec_cmd = state.react_sync_execute(false).expect("execute command");
    assert!(matches!(
        exec_cmd,
        AppCommand::SftpExecuteSyncPlan {
            include_delete: true,
            ..
        }
    ));
    assert!(state.react_sync_toggle_delete());
    assert!(!state.sync_ui().unwrap().include_delete);
}

#[test]
fn quick_preview_tracks_loading_content_error_and_close() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    state.derive_focused_pane(Some(&target_ctx(9, "staging", "/var/log")));
    state.react_pending(&mut host);

    let cmd = state
        .react_quick_preview("/var/log/app.log")
        .expect("preview command");
    assert_eq!(
        cmd,
        AppCommand::SftpQuickPreview {
            host_id: HostId(9),
            remote_path: "/var/log/app.log".to_owned(),
        }
    );
    assert!(state.is_preview_modal_open());
    let preview = state.preview().unwrap();
    assert!(preview.loading);
    assert!(preview.content.is_empty());

    host.incoming.push(SftpEvent::PreviewReady {
        host_id: HostId(9),
        remote_path: "/var/log/app.log".to_owned(),
        content: "line 1\nline 2\n".to_owned(),
        byte_len: 14,
    });
    assert!(state.ingest(&mut host));
    let preview = state.preview().unwrap();
    assert!(!preview.loading);
    assert_eq!(preview.content, "line 1\nline 2\n");
    assert_eq!(preview.byte_len, 14);
    assert!(preview.error.is_none());

    // Error for a too-large / binary file surfaces in the modal without blocking UI.
    state.react_quick_preview("/var/log/huge.log");
    host.incoming.push(SftpEvent::PreviewFailed {
        host_id: HostId(9),
        remote_path: "/var/log/huge.log".to_owned(),
        message: "文件过大（1048576 字节），超过快速预览上限 128 KiB".to_owned(),
    });
    assert!(state.ingest(&mut host));
    let preview = state.preview().unwrap();
    assert!(!preview.loading);
    assert!(
        preview
            .error
            .as_deref()
            .unwrap()
            .contains("超过快速预览上限")
    );
    assert!(state.close_preview());
    assert!(!state.is_preview_modal_open());
    assert!(!state.close_preview());
}

#[test]
fn sync_entry_selection_requests_text_diff_and_skips_delete_or_oversized_entries() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    state.derive_focused_pane(Some(&target_ctx(5, "staging", "/srv/web")));
    state.react_pending(&mut host);
    let cmd = state
        .react_open_sync_preview("/srv/web", "staging", false)
        .expect("sync command");
    let AppCommand::SftpComputeSyncPlan {
        host_id,
        local_root,
        ..
    } = cmd
    else {
        panic!("expected compute command");
    };
    let mut plan = sample_plan(local_root.clone(), "/srv/web");
    // Oversized entry should not request a diff.
    plan.entries.push(SftpSyncEntry {
        relative_path: "huge.bin".to_owned(),
        action: SftpSyncAction::Add,
        local_path: Some(local_root.join("huge.bin")),
        remote_path: "/srv/web/huge.bin".to_owned(),
        local_size: Some(10 * 1024 * 1024),
        remote_size: None,
        local_mtime_epoch_secs: None,
        remote_mtime_epoch_secs: None,
    });
    host.incoming
        .push(SftpEvent::SyncPlanReady { host_id, plan });
    state.ingest(&mut host);

    let cmd = state.select_sync_entry("app.conf").expect("diff command");
    assert!(matches!(
        cmd,
        AppCommand::SftpSyncDiff {
            host_id: HostId(5),
            relative_path: ref rel,
            ..
        } if rel == "app.conf"
    ));
    assert!(
        !state.sync_ui().unwrap().diff_loading,
        "diff_loading must not be mutated before the desktop host accepts SftpSyncDiff"
    );
    state.note_sync_diff_loading(HostId(5), "app.conf");
    assert!(state.sync_ui().unwrap().diff_loading);
    host.incoming.push(SftpEvent::SyncDiffReady {
        host_id: HostId(5),
        relative_path: "app.conf".to_owned(),
        local_content: "port=8080\n".to_owned(),
        remote_content: "port=80\n".to_owned(),
    });
    assert!(state.ingest(&mut host));
    assert!(!state.sync_ui().unwrap().diff_loading);
    assert_eq!(state.sync_diff_relative_path(), Some("app.conf"));
    assert!(
        !state.sync_diff_state().files().is_empty(),
        "DiffView state must be populated for selected text file"
    );

    // Delete extraneous entry never requests a diff.
    assert!(state.select_sync_entry("extra.log").is_none());
    assert!(state.sync_ui().unwrap().diff_error.is_none());
    assert!(state.sync_diff_state().files().is_empty());

    // Oversized entry reports a local error without dispatching a command.
    assert!(state.select_sync_entry("huge.bin").is_none());
    assert!(state.sync_ui().unwrap().diff_error.is_some());
}

#[test]
fn archive_download_tracks_progress_fallback_completion_and_cancellation() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    state.derive_focused_pane(Some(&target_ctx(11, "prod", "/var/log")));
    state.react_pending(&mut host);

    let cmd = state
        .react_download_dir_archive("/var/log/nginx")
        .expect("archive command");
    let AppCommand::SftpDownloadDirArchive {
        host_id,
        remote_path,
        local_archive_path,
    } = cmd
    else {
        panic!("expected SftpDownloadDirArchive");
    };
    assert_eq!(host_id, HostId(11));
    assert_eq!(remote_path, "/var/log/nginx");
    assert_eq!(
        local_archive_path.file_name().and_then(|n| n.to_str()),
        Some("nginx.tar.gz")
    );
    assert!(!state.archive().unwrap().completed);

    host.incoming.push(SftpEvent::ArchiveProgress {
        host_id,
        remote_path: "/var/log/nginx".to_owned(),
        local_path: local_archive_path.clone(),
        bytes_transferred: 4096,
        used_fallback: false,
    });
    assert!(state.ingest(&mut host));
    assert_eq!(state.archive().unwrap().bytes_transferred, 4096);
    let cancel_cmd = state
        .react_cancel_archive_download()
        .expect("cancel command");
    assert_eq!(
        cancel_cmd,
        AppCommand::SftpCancelArchiveDownload {
            host_id,
            remote_path: "/var/log/nginx".to_owned(),
        }
    );

    let fallback_dir = local_archive_path.with_file_name("nginx");
    host.incoming.push(SftpEvent::ArchiveCompleted {
        host_id,
        remote_path: "/var/log/nginx".to_owned(),
        local_path: fallback_dir.clone(),
        used_fallback: true,
        bytes_written: 8192,
        files_completed: 3,
    });
    assert!(state.ingest(&mut host));
    let archive = state.archive().unwrap();
    assert!(archive.completed);
    assert!(archive.used_fallback);
    assert_eq!(archive.local_path, fallback_dir);
    assert_eq!(archive.bytes_transferred, 8192);
    assert!(archive.error.is_none());
    assert!(state.react_cancel_archive_download().is_none());

    // Failure surfaces an error and marks terminal.
    state.react_download_dir_archive("/var/log/nginx");
    host.incoming.push(SftpEvent::ArchiveFailed {
        host_id,
        remote_path: "/var/log/nginx".to_owned(),
        message: "连接已断开".to_owned(),
    });
    assert!(state.ingest(&mut host));
    let archive = state.archive().unwrap();
    assert!(archive.completed);
    assert_eq!(archive.error.as_deref(), Some("连接已断开"));
}

#[test]
fn prod_sync_zero_delete_skips_confirm_and_sync_failed_resets_delete_confirmation() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    state.derive_focused_pane(Some(&target_ctx(21, "prod-web", "/srv/web")));
    state.react_pending(&mut host);

    let cmd = state
        .react_open_sync_preview("/srv/web", "prod-web", true)
        .expect("compute plan command");
    assert!(
        !state.sync_ui().unwrap().scanning,
        "scanning must not be set before host accepts SftpComputeSyncPlan"
    );
    let AppCommand::SftpComputeSyncPlan {
        host_id,
        local_root,
        ..
    } = cmd
    else {
        panic!("expected SftpComputeSyncPlan");
    };
    state.note_sync_scanning(host_id);
    assert!(state.sync_ui().unwrap().scanning);

    // 1. Plan with 0 extraneous delete paths: toggling --delete in prod must NOT open red confirm
    //    or enable include_delete.
    let mut zero_delete_plan = sample_plan(local_root.clone(), "/srv/web");
    zero_delete_plan
        .entries
        .retain(|e| e.action != SftpSyncAction::DeleteExtraneous);
    host.incoming.push(SftpEvent::SyncPlanReady {
        host_id,
        plan: zero_delete_plan,
    });
    assert!(state.ingest(&mut host));
    assert!(state.react_sync_toggle_delete());
    assert!(!state.is_sync_delete_confirm_open());
    assert!(!state.sync_ui().unwrap().include_delete);
    assert!(!state.sync_ui().unwrap().delete_confirmed);

    // 2. Plan with delete candidate -> confirm -> execute -> SyncFailed must reset delete flags
    //    and executing must not be set before note_sync_executing.
    host.incoming.push(SftpEvent::SyncPlanReady {
        host_id,
        plan: sample_plan(local_root, "/srv/web"),
    });
    state.ingest(&mut host);
    assert!(state.react_sync_toggle_delete());
    assert!(state.confirm_sync_delete());
    assert!(state.sync_ui().unwrap().include_delete);
    assert!(state.sync_ui().unwrap().delete_confirmed);

    let _exec = state.react_sync_execute(false).expect("execute cmd");
    assert!(
        !state.sync_ui().unwrap().executing,
        "executing must not be set before host accepts SftpExecuteSyncPlan"
    );
    state.note_sync_executing(host_id, false);
    assert!(state.sync_ui().unwrap().executing);

    host.incoming.push(SftpEvent::SyncFailed {
        host_id,
        message: "已取消同步。".to_owned(),
    });
    assert!(state.ingest(&mut host));
    let sync = state.sync_ui().unwrap();
    assert!(!sync.executing);
    assert!(!sync.include_delete);
    assert!(!sync.delete_confirmed);
    assert!(!sync.show_delete_confirm);
}
