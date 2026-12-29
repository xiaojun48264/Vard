use std::path::PathBuf;

use app_kernel::{
    AppCommand, AppEvent, HostId, PaneId, SftpEditConflict, SftpEditId, SftpEditStatus, SftpEvent,
    SftpHost, SftpTargetContext, TabId,
};
use feature_sftp_browser::SftpBrowserState;
use rune_kit::diff::DiffMode;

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

fn target_ctx(pane: u64, host: u64, label: &str, cwd: &str) -> SftpTargetContext {
    SftpTargetContext {
        pane_id: PaneId(pane),
        host_id: HostId(host),
        host_label: label.to_owned(),
        cwd: Some(cwd.to_owned()),
        connected: true,
    }
}

#[test]
fn local_change_opens_diff_preview_cancel_keeps_remote_untouched_and_confirm_uploads() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 42, "prod-edge", "/etc/nginx");
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    host.commands.clear();
    host.events.clear();

    // 1. Trigger Edit on /etc/nginx/nginx.conf -> emits SftpOpenRemoteEdit.
    assert!(state.react_open_remote_edit("/etc/nginx/nginx.conf", &mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpOpenRemoteEdit {
            host_id: HostId(42),
            remote_path: "/etc/nginx/nginx.conf".to_owned(),
            tab_id: None,
            pane_id: Some(PaneId(1)),
        }]
    );
    host.commands.clear();

    // 2. Ingest EditSessionOpened -> session tracked, DiffView modal still closed.
    let edit_id = SftpEditId(7);
    let local_path = PathBuf::from("/private/vard/session-1/nginx.conf");
    let baseline = "worker_processes 2;\nkeepalive_timeout 65;\n";
    host.incoming.push(SftpEvent::EditSessionOpened {
        edit_id,
        host_id: HostId(42),
        tab_id: Some(TabId(1)),
        pane_id: Some(PaneId(1)),
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
        local_path: local_path.clone(),
        baseline_content: baseline.to_owned(),
        baseline_hash: "aaaa1111".to_owned(),
        baseline_mtime: Some(1_700_000_000),
        baseline_size: baseline.len() as u64,
    });
    assert!(state.ingest(&mut host));
    assert!(!state.is_diff_modal_open());
    assert_eq!(state.active_edit_sessions().len(), 1);
    assert_eq!(
        state.active_edit_sessions()[0].status,
        SftpEditStatus::Editing
    );
    assert!(host.events.contains(&AppEvent::SftpEditOpened {
        edit_id,
        host_id: HostId(42),
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
        local_path,
    }));
    host.events.clear();

    // 3. Ingest EditLocalChanged -> automatically opens DiffView preview with computed hunks.
    let edited = "worker_processes 8;\nkeepalive_timeout 120;\n";
    host.incoming.push(SftpEvent::EditLocalChanged {
        edit_id,
        host_id: HostId(42),
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
        local_content: edited.to_owned(),
        local_hash: "bbbb2222".to_owned(),
    });
    assert!(state.ingest(&mut host));
    assert!(state.is_diff_modal_open());
    let active = state
        .active_diff_session()
        .expect("active diff session must be present");
    assert_eq!(active.edit_id, edit_id);
    assert_eq!(active.status, SftpEditStatus::Modified);
    assert_eq!(state.diff_state().files().len(), 1);
    assert!(state.diff_state().files()[0].additions() > 0);
    assert!(state.diff_state().files()[0].deletions() > 0);
    assert!(host.events.contains(&AppEvent::SftpEditDiffReady {
        edit_id,
        host_id: HostId(42),
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
    }));

    // Toggle Unified <-> Split diff mode.
    assert_eq!(state.diff_mode(), DiffMode::Unified);
    state.set_diff_mode(DiffMode::Split);
    assert_eq!(state.diff_mode(), DiffMode::Split);
    assert_eq!(state.diff_state().mode(), DiffMode::Split);

    // 4. Cancel preview -> modal closes, NO upload command emitted, session remains Modified.
    assert!(state.react_cancel_diff_preview());
    assert!(!state.is_diff_modal_open());
    assert!(
        host.commands.is_empty(),
        "cancelling DiffView must NOT emit any upload command"
    );
    assert_eq!(
        state.active_edit_sessions()[0].status,
        SftpEditStatus::Modified
    );

    // 5. Re-open preview and confirm upload -> emits SftpConfirmEditUpload.
    assert!(state.react_reopen_diff_preview(edit_id));
    assert!(state.is_diff_modal_open());
    assert!(state.react_confirm_edit_upload(edit_id, &mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpConfirmEditUpload { edit_id }]
    );
    assert_eq!(
        state.active_edit_sessions()[0].status,
        SftpEditStatus::Uploading
    );
    host.commands.clear();
    host.events.clear();

    // 6. Upload succeeds -> baseline refreshed, modal closes, status returns to Editing.
    host.incoming.push(SftpEvent::EditUploadCompleted {
        edit_id,
        host_id: HostId(42),
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
        new_baseline_content: edited.to_owned(),
        new_baseline_hash: "bbbb2222".to_owned(),
        new_mtime: Some(1_700_000_050),
        new_size: edited.len() as u64,
    });
    assert!(state.ingest(&mut host));
    assert!(!state.is_diff_modal_open());
    assert_eq!(
        state.active_edit_sessions()[0].status,
        SftpEditStatus::Editing
    );
    assert!(host.events.contains(&AppEvent::SftpEditUploaded {
        edit_id,
        host_id: HostId(42),
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
    }));

    // 7. Close session -> emits SftpCloseEditSession; EditSessionClosed removes it from state.
    assert!(state.react_close_edit_session(edit_id, &mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpCloseEditSession { edit_id }]
    );
    host.incoming.push(SftpEvent::EditSessionClosed {
        edit_id,
        host_id: HostId(42),
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
    });
    assert!(state.ingest(&mut host));
    assert!(state.active_edit_sessions().is_empty());
    assert!(host.events.contains(&AppEvent::SftpEditClosed {
        edit_id,
        host_id: HostId(42),
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
    }));
}

#[test]
fn conflict_event_blocks_normal_confirm_and_routes_reload_vs_force_overwrite() {
    let mut state = SftpBrowserState::new();
    let mut host = FakeSftpHost::default();
    let ctx = target_ctx(1, 99, "prod-db", "/etc/postgresql");
    state.derive_focused_pane(Some(&ctx));
    state.react_pending(&mut host);
    host.commands.clear();
    host.events.clear();

    let edit_id = SftpEditId(11);
    host.incoming.push(SftpEvent::EditSessionOpened {
        edit_id,
        host_id: HostId(99),
        tab_id: Some(TabId(1)),
        pane_id: Some(PaneId(1)),
        remote_path: "/etc/postgresql/pg.conf".to_owned(),
        local_path: PathBuf::from("/private/vard/session-11/pg.conf"),
        baseline_content: "max_connections = 100\n".to_owned(),
        baseline_hash: "base1111".to_owned(),
        baseline_mtime: Some(100),
        baseline_size: 22,
    });
    state.ingest(&mut host);
    host.events.clear();

    // Conflict arrives from sftp-core after remote changed concurrently.
    host.incoming.push(SftpEvent::EditConflictDetected {
        edit_id,
        host_id: HostId(99),
        remote_path: "/etc/postgresql/pg.conf".to_owned(),
        conflict: SftpEditConflict {
            baseline_hash: "base1111".to_owned(),
            baseline_mtime: Some(100),
            baseline_size: 22,
            remote_hash: "rem2222".to_owned(),
            remote_mtime: Some(150),
            remote_size: 24,
            local_content: "max_connections = 250\n".to_owned(),
            remote_content: "max_connections = 150\n# ops\n".to_owned(),
        },
    });
    assert!(state.ingest(&mut host));
    assert!(state.is_diff_modal_open());
    let active = state.active_diff_session().expect("conflict modal open");
    assert_eq!(active.status, SftpEditStatus::Conflict);
    assert!(active.conflict.is_some());
    assert!(host.events.contains(&AppEvent::SftpEditConflict {
        edit_id,
        host_id: HostId(99),
        remote_path: "/etc/postgresql/pg.conf".to_owned(),
    }));

    // Normal confirm MUST be blocked during Conflict state!
    assert!(
        !state.react_confirm_edit_upload(edit_id, &mut host),
        "normal confirm must be blocked while session is in Conflict state"
    );
    assert!(host.commands.is_empty());

    // 1. User chooses Reload Remote -> emits SftpReloadEditFromRemote.
    assert!(state.react_reload_edit_from_remote(edit_id, &mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpReloadEditFromRemote { edit_id }]
    );
    host.commands.clear();

    host.incoming.push(SftpEvent::EditReloadedFromRemote {
        edit_id,
        host_id: HostId(99),
        remote_path: "/etc/postgresql/pg.conf".to_owned(),
        baseline_content: "max_connections = 150\n# ops\n".to_owned(),
        baseline_hash: "rem2222".to_owned(),
        baseline_mtime: Some(150),
        baseline_size: 28,
    });
    assert!(state.ingest(&mut host));
    assert!(!state.is_diff_modal_open());
    assert_eq!(
        state.active_edit_sessions()[0].status,
        SftpEditStatus::Editing
    );
    assert!(state.active_edit_sessions()[0].conflict.is_none());

    // 2. Second conflict -> user chooses explicit Force Overwrite -> emits SftpForceEditUpload.
    host.incoming.push(SftpEvent::EditConflictDetected {
        edit_id,
        host_id: HostId(99),
        remote_path: "/etc/postgresql/pg.conf".to_owned(),
        conflict: SftpEditConflict {
            baseline_hash: "rem2222".to_owned(),
            baseline_mtime: Some(150),
            baseline_size: 28,
            remote_hash: "rem3333".to_owned(),
            remote_mtime: Some(200),
            remote_size: 24,
            local_content: "max_connections = 300\n".to_owned(),
            remote_content: "max_connections = 180\n".to_owned(),
        },
    });
    assert!(state.ingest(&mut host));
    assert_eq!(
        state.active_edit_sessions()[0].status,
        SftpEditStatus::Conflict
    );

    assert!(state.react_force_edit_upload(edit_id, &mut host));
    assert_eq!(
        host.commands,
        vec![AppCommand::SftpForceEditUpload { edit_id }]
    );
    assert_eq!(
        state.active_edit_sessions()[0].status,
        SftpEditStatus::Uploading
    );
}
