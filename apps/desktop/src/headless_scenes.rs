//! Deterministic, isolated headless UI regression scenes for Rune's native `--scene` /
//! `--headless-scene`, `--snap`, `--tree`, and `--script` CLI tooling.
//!
//! Every scene runs completely in-memory / loopback with zero OS Keyring, `~/.ssh/config`, or
//! real user layout disk access so headless regression runs are fast, hermetic, and reproducible.

use std::path::PathBuf;
use std::time::Duration;

use app_kernel::{
    AppCommand, CommandBatchSource, DiskUsageSample, Environment, FleetDangerPreflight,
    FleetHostResult, FleetRunStatus, GroupId, HostDraft, HostId, MetricsSample, MetricsStatus,
    PaneId, PluginCapability, PluginManifest, ProcessSample, SftpEditConflict, SftpEditId,
    SftpEditStatus, SftpEntry, SftpEntryKind, SftpEvent, SftpSyncAction, SftpSyncEntry,
    SftpSyncPlan, SftpTransferDirection, SftpTransferId, SftpTransferItem, SftpTransferStatus,
    SnippetDraft, SplitAxis, TabId, TunnelDraft, TunnelKind, UpdateChannel, UpdateKind,
    UpdatePhase, UpdateSettings, VaultHost, VaultLockState, VaultUnlockMode, WorkspaceHost,
};
use bytes::Bytes;
use feature_host_explorer::HostExplorerAction;
use feature_sftp_browser::SftpEditSessionUi;
use plugin_runtime::DiscoveredPlugin;
use ssh_core::{
    AuthChallengeKind, FleetBatchRequest, FleetTarget, SshAuthMethod, SshConnectConfig,
    TransportSessionState,
};
use vt_core::{Cell, CellStyle, CursorSnapshot, RenderSnapshot, Rgb, ViewportGrid, ViewportRow};

use crate::DesktopApp;
use crate::adjacent_session::{AdjacentSessionModalState, AdjacentSessionMode};
use crate::tick::{TickHost, TickInput};
use crate::ui_overlays::{
    ConnectionUiStage, DeleteConfirmState, PendingDeleteTarget, PluginTrustDialogState,
    SettingsTab, ThemeMode, UpdateRestartConfirmState,
};

/// Named deterministic scene setup entry registered on `AppSpec::scenes`.
pub type HeadlessSceneEntry = (&'static str, fn(&mut DesktopApp));

/// Named deterministic scenes registered on `AppSpec::scenes` for headless CLI verification.
pub static HEADLESS_SCENES: &[HeadlessSceneEntry] = &[
    ("split-env-isolation", scene_split_env_isolation),
    ("cmdk-quick-connect", scene_cmdk_quick_connect),
    ("sftp-diff-preview", scene_sftp_diff_preview),
    ("sftp-diff-conflict", scene_sftp_diff_conflict),
    ("auth-host-key-tofu", scene_auth_host_key_tofu),
    ("auth-host-key-mismatch", scene_auth_host_key_mismatch),
    ("auth-agent-sign-confirm", scene_auth_agent_sign_confirm),
    ("prod-readonly-lock", scene_prod_readonly_lock),
    (
        "danger-guard-primary-enter",
        scene_danger_guard_primary_enter,
    ),
    ("danger-guard-tmux-paste", scene_danger_guard_tmux_paste),
    ("danger-guard-broadcast", scene_danger_guard_broadcast),
    ("reconnecting-banner", scene_reconnecting_banner),
    ("tmux-control-mode", scene_tmux_control_mode),
    // Design-parity visual comparison scenes (1360x752)
    ("design-launch", scene_design_launch),
    ("design-main", scene_design_main),
    ("design-split-prod", scene_design_split_prod),
    ("design-split-prod-light", scene_design_split_prod_light),
    ("design-drawer-sftp", scene_design_drawer_sftp),
    ("design-drawer-tunnels", scene_design_drawer_tunnels),
    ("design-drawer-snippets", scene_design_drawer_snippets),
    ("design-drawer-fleet", scene_design_drawer_fleet),
    ("design-drawer-fleet-light", scene_design_drawer_fleet_light),
    ("fleet-danger-confirm", scene_fleet_danger_confirm),
    (
        "adjacent-container-session",
        scene_adjacent_container_session,
    ),
    ("adjacent-serial-session", scene_adjacent_serial_session),
    ("design-conn-connecting", scene_design_conn_connecting),
    (
        "design-conn-connecting-light",
        scene_design_conn_connecting_light,
    ),
    (
        "design-conn-completed-light",
        scene_design_conn_completed_light,
    ),
    ("design-conn-failed", scene_design_conn_failed),
    ("design-conn-failed-light", scene_design_conn_failed_light),
    ("design-palette", scene_design_palette),
    ("design-host-editor", scene_design_host_editor),
    (
        "design-host-editor-tmux-control",
        scene_design_host_editor_tmux_control,
    ),
    ("design-vault-lock", scene_design_vault_lock),
    ("design-metrics-popover", scene_design_metrics_popover),
    ("design-confirm-delete", scene_design_confirm_delete),
    ("design-settings", scene_design_settings),
    ("design-settings-sync", |app| {
        scene_design_settings(app);
        app.app_state.shell_ui.settings_tab = SettingsTab::VaultSecurity;
        app.app_state.shell_ui.ssh_key_manager.active_sub_tab =
            crate::ui_overlays::VaultSecuritySubTab::Sync;
        app.app_state.shell_ui.vault_security.sync.backend = crate::vault_sync::Backend::S3;
    }),
    (
        "design-settings-update-available",
        scene_design_settings_update_available,
    ),
    (
        "design-settings-update-ready",
        scene_design_settings_update_ready,
    ),
    (
        "design-update-restart-confirm",
        scene_design_update_restart_confirm,
    ),
    (
        "design-settings-plugin-manager",
        scene_design_settings_plugin_manager,
    ),
    (
        "design-official-plugin-packs",
        scene_design_official_plugin_packs,
    ),
    (
        "design-plugin-trust-dialog",
        scene_design_plugin_trust_dialog,
    ),
    ("client-import-preview", scene_client_import_preview),
    ("audit-log-viewer", scene_audit_log_viewer),
    ("audit-log-viewer-light", scene_audit_log_viewer_light),
    ("cast-session-replay", scene_cast_session_replay),
    ("cast-session-replay-light", scene_cast_session_replay_light),
    (
        "design-workspace-preset-modal",
        scene_design_workspace_preset_modal,
    ),
    ("design-sftp-dual-pane", scene_design_sftp_dual_pane),
    ("ai-assistant-drawer", scene_ai_assistant_drawer),
    ("ai-prod-redaction", scene_ai_prod_redaction),
    ("ai-selection-popover", scene_ai_selection_popover),
    (
        "ai-selection-popover-light",
        scene_ai_selection_popover_light,
    ),
    ("design-settings-ai", scene_design_settings_ai),
    ("design-settings-ai-light", scene_design_settings_ai_light),
    ("sftp-sync-preview", scene_sftp_sync_preview),
    (
        "sftp-sync-prod-delete-confirm",
        scene_sftp_sync_prod_delete_confirm,
    ),
    ("sftp-quick-preview", scene_sftp_quick_preview),
];

/// Path 1: Multi-**Tab** `TabStrip` + nested `SplitPane` (`dev` | (`prod` / `staging`)) inside
/// `SplitView`, starting focused on `dev-app-01` so a `--script` click into `prod-db-01`
/// demonstrates instant `prod` visual isolation and warning-bar activation.
pub fn scene_split_env_isolation(app: &mut DesktopApp) {
    let mut t = 0.0;
    app.step_tick_for_test(t);

    // Create 4 additional Tabs so TabStrip exercises multi-Tab overflow/collapse layout cleanly,
    // then switch back to Tab 1 where the nested 3-pane split lives.
    let extra_tabs = ["prod-k8s-eu", "staging-db", "bastion-us", "ops-metrics"];
    for title in extra_tabs {
        t += 1.0 / 60.0;
        app.app_state
            .push_input(TickInput::Command(AppCommand::CreateTab {
                title: Some(title.to_owned()),
            }));
        app.step_tick_for_test(t);
    }

    let first_tab = app.app_state.workspace_layout.tabs[0].id;
    t += 1.0 / 60.0;
    app.app_state
        .push_input(TickInput::Command(AppCommand::SwitchTab(first_tab)));
    app.step_tick_for_test(t);

    // Nested split on Tab 1: Pane 1 (`dev-app-01`) | (Pane 6 (`prod-db-01`) / Pane 7 (`staging-api-01`)).
    let dev_pane = app.app_state.focused_pane_id().unwrap_or(PaneId(1));
    t += 1.0 / 60.0;
    app.app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: dev_pane,
            axis: SplitAxis::Horizontal,
        }));
    app.step_tick_for_test(t);
    let prod_pane = app.app_state.focused_pane_id().expect("prod split pane");

    t += 1.0 / 60.0;
    app.app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: prod_pane,
            axis: SplitAxis::Vertical,
        }));
    app.step_tick_for_test(t);
    let staging_pane = app.app_state.focused_pane_id().expect("staging split pane");

    app.host
        .set_pane_host_profile_for_test(dev_pane, "dev-app-01", Environment::Dev);
    app.host
        .set_pane_host_profile_for_test(prod_pane, "prod-db-01", Environment::Prod);
    app.host
        .set_pane_host_profile_for_test(staging_pane, "staging-api-01", Environment::Staging);

    // Focus left `dev-app-01` Pane initially so interactive script clicks can switch into `prod`.
    t += 1.0 / 60.0;
    app.app_state
        .push_input(TickInput::Command(AppCommand::FocusPane(dev_pane)));
    app.step_tick_for_test(t);

    // Ensure workspace layout & host summaries are fully synchronized for frame 0.
    let _ = app.host.workspace_layout();
}

/// Path 2: Populated Vault **Host** groups & entries (including `#prod` and `@jump` jump-chain
/// hosts) ready for `Cmd/Ctrl+K` fuzzy search and filter pill interaction via `--script`.
pub fn scene_cmdk_quick_connect(app: &mut DesktopApp) {
    let prod_group: GroupId = app
        .host
        .create_group("Production".to_owned(), None)
        .expect("create Production group");
    let eu_group: GroupId = app
        .host
        .create_group("EU-West".to_owned(), Some(prod_group))
        .expect("create EU-West group");
    let dev_group: GroupId = app
        .host
        .create_group("Development".to_owned(), None)
        .expect("create Development group");

    struct SeedHostSpec<'a> {
        alias: &'a str,
        label: &'a str,
        hostname: &'a str,
        env: Environment,
        group_id: Option<GroupId>,
        jump: Option<&'a [&'a str]>,
    }

    let hosts = [
        SeedHostSpec {
            alias: "prod-db-eu",
            label: "Prod DB EU",
            hostname: "10.10.1.10",
            env: Environment::Prod,
            group_id: Some(eu_group),
            jump: Some(&["bastion-eu"]),
        },
        SeedHostSpec {
            alias: "prod-api-eu",
            label: "Prod API EU",
            hostname: "10.10.1.11",
            env: Environment::Prod,
            group_id: Some(eu_group),
            jump: Some(&["bastion-eu", "bastion-db"]),
        },
        SeedHostSpec {
            alias: "prod-web-us",
            label: "Prod Web US",
            hostname: "10.10.2.20",
            env: Environment::Prod,
            group_id: Some(prod_group),
            jump: None,
        },
        SeedHostSpec {
            alias: "staging-api",
            label: "Staging API",
            hostname: "10.20.0.10",
            env: Environment::Staging,
            group_id: None,
            jump: Some(&["bastion-stg"]),
        },
        SeedHostSpec {
            alias: "dev-worker-01",
            label: "Dev Worker 01",
            hostname: "10.30.0.1",
            env: Environment::Dev,
            group_id: Some(dev_group),
            jump: None,
        },
        SeedHostSpec {
            alias: "dev-worker-02",
            label: "Dev Worker 02",
            hostname: "10.30.0.2",
            env: Environment::Dev,
            group_id: Some(dev_group),
            jump: None,
        },
    ];

    for spec in hosts {
        let _ = app.host.upsert_host(HostDraft {
            host_id: None,
            alias: spec.alias.to_owned(),
            label: Some(spec.label.to_owned()),
            hostname: spec.hostname.to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: spec.env,
            group_id: spec.group_id,
            tags: vec!["fleet".to_owned()],
            jump_chain: spec
                .jump
                .map(|j| j.iter().map(|s| (*s).to_owned()).collect()),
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
            export_to_ssh_config: true,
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
        });
    }

    app.step_tick_for_test(0.0);
    app.step_tick_for_test(1.0 / 60.0);
}

fn seed_sftp_panel_with_entries(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-web-01", Environment::Prod);
    app.app_state
        .push_input(TickInput::Command(AppCommand::SftpTogglePanel));
    app.step_tick_for_test(0.0);
    app.app_state.sftp.set_entries_for_test(vec![
        SftpEntry {
            path: "/etc/nginx/sites-enabled".to_owned(),
            name: "sites-enabled".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            path: "/etc/nginx/nginx.conf".to_owned(),
            name: "nginx.conf".to_owned(),
            kind: SftpEntryKind::File,
            size: 1420,
            modified_epoch_secs: Some(1_700_000_120),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("TXT".to_owned()),
        },
        SftpEntry {
            path: "/etc/nginx/mime.types".to_owned(),
            name: "mime.types".to_owned(),
            kind: SftpEntryKind::File,
            size: 5231,
            modified_epoch_secs: Some(1_699_990_000),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("TXT".to_owned()),
        },
    ]);
}

/// Path 3a: SFTP local safe editing pre-upload `DiffView` modal (`Modified` state, clean upload).
pub fn scene_sftp_diff_preview(app: &mut DesktopApp) {
    seed_sftp_panel_with_entries(app);
    app.app_state
        .sftp
        .open_diff_session_for_test(SftpEditSessionUi {
            edit_id: SftpEditId(1),
            host_id: HostId(1),
            tab_id: Some(TabId(1)),
            pane_id: Some(PaneId(1)),
            remote_path: "/etc/nginx/nginx.conf".to_owned(),
            local_path: PathBuf::from("/private/vard/edit-1/nginx.conf"),
            baseline_content: "worker_processes 2;\nkeepalive_timeout 65;\ngzip off;\n".to_owned(),
            baseline_hash: "1111222233334444".to_owned(),
            baseline_mtime: Some(1_700_000_000),
            baseline_size: 52,
            local_content: "worker_processes auto;\nkeepalive_timeout 120;\ngzip on;\n".to_owned(),
            local_hash: "aaaa555566667777".to_owned(),
            status: SftpEditStatus::Modified,
            conflict: None,
            last_error: None,
        });
    app.step_tick_for_test(1.0 / 60.0);
}

/// Path 3b: SFTP local safe editing remote-change conflict warning modal (`Conflict` state).
pub fn scene_sftp_diff_conflict(app: &mut DesktopApp) {
    seed_sftp_panel_with_entries(app);
    app.app_state
        .sftp
        .open_diff_session_for_test(SftpEditSessionUi {
            edit_id: SftpEditId(2),
            host_id: HostId(1),
            tab_id: Some(TabId(1)),
            pane_id: Some(PaneId(1)),
            remote_path: "/etc/nginx/nginx.conf".to_owned(),
            local_path: PathBuf::from("/private/vard/edit-2/nginx.conf"),
            baseline_content: "worker_processes 2;\nkeepalive_timeout 65;\n".to_owned(),
            baseline_hash: "1111222233334444".to_owned(),
            baseline_mtime: Some(1_700_000_000),
            baseline_size: 42,
            local_content: "worker_processes 8;\nkeepalive_timeout 120;\n".to_owned(),
            local_hash: "aaaa555566667777".to_owned(),
            status: SftpEditStatus::Conflict,
            conflict: Some(SftpEditConflict {
                baseline_hash: "1111222233334444".to_owned(),
                baseline_mtime: Some(1_700_000_000),
                baseline_size: 42,
                remote_hash: "9999888877776666".to_owned(),
                remote_mtime: Some(1_700_000_240),
                remote_size: 64,
                local_content: "worker_processes 8;\nkeepalive_timeout 120;\n".to_owned(),
                remote_content:
                    "worker_processes 4;\n# updated remotely by ops\nkeepalive_timeout 75;\n"
                        .to_owned(),
            }),
            last_error: None,
        });
    app.step_tick_for_test(1.0 / 60.0);
}

fn build_scene_snapshot(
    lines: &[&str],
    is_alt_screen: bool,
    bracketed_paste_mode: bool,
    osc133_command_active: bool,
    current_command_line: Option<&str>,
) -> RenderSnapshot {
    let cols: u16 = 96;
    let rows: u16 = 24;
    let default_fg = Rgb {
        r: 0xE6,
        g: 0xED,
        b: 0xF3,
    };
    let default_bg = Rgb {
        r: 0x0B,
        g: 0x0E,
        b: 0x14,
    };
    let default_style = CellStyle {
        fg: default_fg,
        bg: default_bg,
        ..CellStyle::default()
    };
    let mut grid_rows = Vec::with_capacity(rows as usize);
    for row_idx in 0..rows as usize {
        let text = lines.get(row_idx).copied().unwrap_or("");
        let mut cells: Vec<Cell> = text
            .chars()
            .take(cols as usize)
            .map(|ch| Cell {
                text: ch.to_string(),
                style: default_style,
                ..Cell::default()
            })
            .collect();
        while cells.len() < cols as usize {
            cells.push(Cell {
                style: default_style,
                ..Cell::default()
            });
        }
        grid_rows.push(ViewportRow {
            cells,
            wrapped: false,
        });
    }
    let cursor_row = lines.len().saturating_sub(1).min((rows - 1) as usize) as u16;
    let cursor_col = lines
        .last()
        .map(|l| l.chars().count().min((cols - 1) as usize) as u16)
        .unwrap_or(0);
    RenderSnapshot {
        cols,
        rows,
        viewport_offset: 0,
        scrollback_len: 120,
        is_alt_screen,
        bracketed_paste_mode,
        osc133_command_active,
        current_command_line: current_command_line.map(str::to_owned),
        dirty_rows: vec![true; rows as usize],
        grid: ViewportGrid {
            rows: grid_rows,
            cursor: CursorSnapshot {
                col: cursor_col,
                row: cursor_row,
                visible: true,
                ..CursorSnapshot::default()
            },
            default_fg,
            default_bg,
            cursor_color: None,
        },
        ..RenderSnapshot::default()
    }
}

/// Path 4a: First-connect Host Key TOFU `AuthChallenge` confirmation dialog.
pub fn scene_auth_host_key_tofu(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-bastion-01", Environment::Prod);
    let host_id = app.host.summary().host_id;
    app.app_state.auth_dialog.enqueue_preview(
        host_id,
        AuthChallengeKind::HostKeyTofu {
            fingerprint: "SHA256:9xK2vTofuFingerprintProdBastion01".to_owned(),
        },
    );
    app.step_tick_for_test(0.0);
}

/// Path 4b: Host Key Mismatch (`HostKeyMismatch`) hard-block MITM alert dialog.
pub fn scene_auth_host_key_mismatch(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    let host_id = app.host.summary().host_id;
    app.app_state.auth_dialog.enqueue_preview(
        host_id,
        AuthChallengeKind::HostKeyMismatch {
            expected: "SHA256:ExpectedProdDbKey000011112222".to_owned(),
            actual: "SHA256:UNEXPECTED_MITM_KEY_999988887777".to_owned(),
        },
    );
    app.step_tick_for_test(0.0);
}

/// Path 4a2: Forwarded SSH Agent signing confirmation (`AuthChallengeKind::AgentSignRequest`).
pub fn scene_auth_agent_sign_confirm(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    let host_id = app.host.summary().host_id;
    app.app_state.auth_dialog.enqueue_preview(
        host_id,
        AuthChallengeKind::AgentSignRequest {
            key_fingerprint: "SHA256:9xK2vTAgentSignFingerprintProdBastion01".to_owned(),
            key_comment: Some("prod-deploy@ops-laptop".to_owned()),
        },
    );
    app.step_tick_for_test(0.0);
}

/// Path 4a3: `prod` read-only Pane lock indicator + timed write unlock countdown.
///
/// Split layout shows Pane 1 locked read-only (`只读` pill) and Pane 2 under a live 10-minute
/// timed write unlock (`临时解锁 09:58` pill) with the footer status cue matching the focused Pane.
pub fn scene_prod_readonly_lock(app: &mut DesktopApp) {
    app.step_tick_for_test(0.0);
    app.app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: PaneId(1),
            axis: SplitAxis::Horizontal,
        }));
    app.step_tick_for_test(1.0 / 60.0);
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    app.host
        .set_pane_host_profile_for_test(PaneId(2), "prod-api-01", Environment::Prod);
    app.step_tick_for_test(2.0 / 60.0);

    app.app_state
        .push_input(TickInput::Command(AppCommand::TimedUnlockPaneWrites {
            pane_id: PaneId(2),
            duration_secs: crate::tick::PANE_TIMED_UNLOCK_DURATION_SECS,
        }));
    app.step_tick_for_test(2.0);
    app.step_tick_for_test(4.0);
}

/// Path 4c: Primary screen high-risk command (`rm -rf /`) staged on `prod-db-01` ready for Enter
/// interception by **Danger Guard**.
pub fn scene_danger_guard_primary_enter(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    // Operator has explicitly unlocked the prod Pane so Danger Guard (not read-only lock) is
    // exercised by this scene.
    app.app_state.set_pane_read_only_lock(PaneId(1), false);
    let snap = build_scene_snapshot(
        &[
            "Connected to prod-db-01 (PostgreSQL 16 primary)",
            "ops@prod-db-01:/var/lib/postgresql$ rm -rf /",
        ],
        false,
        false,
        true,
        Some("rm -rf /"),
    );
    app.host.inject_pane_snapshot_for_scene(PaneId(1), snap);
    app.step_tick_for_test(0.0);
    app.step_tick_for_test(1.0 / 60.0);
}

/// Path 4d: Alternate Screen (`tmux`) session on `prod-db-01` where pasting a destructive command
/// is ALWAYS intercepted by **Danger Guard** (`ADR-0004`).
pub fn scene_danger_guard_tmux_paste(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    app.app_state.set_pane_read_only_lock(PaneId(1), false);
    let snap = build_scene_snapshot(
        &[
            "[tmux 0:prod-ops] ops@prod-db-01:/var/lib/postgresql$ ",
            "----------------------------------------------------------------------------",
            "[0] 0:bash*                                          \"prod-db-01\" 12:00 UTC",
        ],
        true,
        true,
        false,
        None,
    );
    app.host.inject_pane_snapshot_for_scene(PaneId(1), snap);
    app.step_tick_for_test(0.0);
    app.step_tick_for_test(1.0 / 60.0);
}

/// Path 4e: Multi-**Pane** Snippet broadcast across `dev-api-01` + `prod-db-01`, atomically
/// blocked by **Danger Guard** and listing ALL affected target **Panes** with `prod` highlight.
pub fn scene_danger_guard_broadcast(app: &mut DesktopApp) {
    app.step_tick_for_test(0.0);
    app.app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: PaneId(1),
            axis: SplitAxis::Horizontal,
        }));
    app.step_tick_for_test(1.0 / 60.0);
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "dev-api-01", Environment::Dev);
    app.host
        .set_pane_host_profile_for_test(PaneId(2), "prod-db-01", Environment::Prod);
    // Operator unlocked the prod Pane so the broadcast reaches Danger Guard instead of being
    // filtered out by the read-only lock.
    app.app_state.set_pane_read_only_lock(PaneId(2), false);
    app.step_tick_for_test(2.0 / 60.0);

    app.app_state
        .push_input(TickInput::Command(AppCommand::SendCommandBatch {
            targets: vec![PaneId(1), PaneId(2)],
            payload: Bytes::from_static(b"rm -rf /var/cache/app\r"),
            source: CommandBatchSource::SnippetBroadcast,
        }));
    app.step_tick_for_test(3.0 / 60.0);
}

/// Path 5: Reconnecting banner with exponential backoff attempt status, manual `Reconnect Now`
/// action, and preserved VT scrollback history (`docs/architecture.md` §4.1).
pub fn scene_reconnecting_banner(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-api-01", Environment::Prod);
    let host_id = app.host.summary().host_id;
    let snap = build_scene_snapshot(
        &[
            "2026-04-20 12:01:02 INFO PRESERVED-SCROLLBACK-HISTORY serving prod traffic on :8443",
            "2026-04-20 12:01:15 WARN keepalive timeout on prod-api-01; waiting for Transport Session recovery",
            "--- [Vard] Transport Session reconnecting; VT history preserved, Tunnels/SFTP/Metrics queued ---",
        ],
        false,
        false,
        false,
        None,
    );
    app.host.inject_pane_snapshot_for_scene(PaneId(1), snap);
    app.app_state
        .host_transport_states
        .insert(host_id, TransportSessionState::Reconnecting { attempt: 2 });
    app.app_state.host_transport_errors.insert(
        host_id,
        "SSH keepalive timeout — retrying (Tunnels & SFTP auto-recovery armed)".to_owned(),
    );
    app.step_tick_for_test(0.0);
    app.step_tick_for_test(1.0 / 60.0);
}

/// Native `tmux -CC` control-mode scene: remote tmux windows/panes mapped into Vard Tabs/Panes
/// with `%output` rendered through each Pane's GPU VT Worker and Environment isolation preserved.
pub fn scene_tmux_control_mode(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-tmux-01", Environment::Prod);
    app.host.enable_tmux_control_scene_for_test(PaneId(1));
    let events = vec![
        vt_core::TmuxControlEvent::SessionChanged {
            session_id: 0,
            name: "ops".to_owned(),
        },
        vt_core::TmuxControlEvent::WindowAdd { window_id: 0 },
        vt_core::TmuxControlEvent::WindowRenamed {
            window_id: 0,
            name: "logs".to_owned(),
        },
        vt_core::TmuxControlEvent::LayoutChange {
            window_id: 0,
            layout: "bb62,159x48,0,0{79x48,0,0,0,79x48,80,0,1}".to_owned(),
        },
        vt_core::TmuxControlEvent::Output {
            pane_id: 0,
            bytes: b"\x1b[38;2;96;165;250mprod-api-01\x1b[0m ~ tail -f /var/log/nginx/access.log\r\n\
10.0.4.18 - - [20/Apr/2026:12:01:02 +0800] \"GET /healthz HTTP/1.1\" 200 2\r\n\
10.0.4.21 - - [20/Apr/2026:12:01:05 +0800] \"POST /api/v1/orders HTTP/1.1\" 201 418\r\n\
10.0.4.29 - - [20/Apr/2026:12:01:09 +0800] \"GET /metrics HTTP/1.1\" 200 812\r\n\
\x1b[38;2;139;148;158m[ tmux window 0: logs | pane 0 ]\x1b[0m\r\n"
                .to_vec(),
        },
        vt_core::TmuxControlEvent::Output {
            pane_id: 1,
            bytes: b"\x1b[38;2;239;68;68mprod-db-01\x1b[0m ~ watch pg_stat_activity\r\n\
PID    USER   STATE     QUERY\r\n\
1042   app    active    SELECT orders.* FROM orders WHERE id = $1\r\n\
1077   app    idle      SELECT 1\r\n\
\x1b[38;2;139;148;158m[ tmux window 0: logs | pane 1 ]\x1b[0m\r\n"
                .to_vec(),
        },
        vt_core::TmuxControlEvent::WindowAdd { window_id: 1 },
        vt_core::TmuxControlEvent::WindowRenamed {
            window_id: 1,
            name: "deploy".to_owned(),
        },
        vt_core::TmuxControlEvent::LayoutChange {
            window_id: 1,
            layout: "b25d,80x24,0,0,2".to_owned(),
        },
        vt_core::TmuxControlEvent::Output {
            pane_id: 2,
            bytes: b"\x1b[38;2;52;211;153mdeploy@prod-tmux-01\x1b[0m:/srv/releases$ ./rollout.sh --canary\r\n\
[deploy] canary 10% -> healthy (2/2)\r\n\
[deploy] canary 50% -> healthy (4/4)\r\n"
                .to_vec(),
        },
    ];
    for event in events {
        app.host
            .inject_tmux_control_event_for_test(PaneId(1), event);
    }
    let mut t = 0.0;
    for _ in 0..8 {
        t += 1.0 / 60.0;
        std::thread::sleep(std::time::Duration::from_millis(25));
        app.step_tick_for_test(t);
    }
}

/// Host Editor advanced section with the `tmux 控制模式` opt-in square switch enabled.
pub fn scene_design_host_editor_tmux_control(app: &mut DesktopApp) {
    scene_design_host_editor(app);
    app.app_state.push_input(TickInput::HostExplorer(
        HostExplorerAction::ToggleEditorAdvanced,
    ));
    app.step_tick_for_test(3.0 / 60.0);
    app.app_state.push_input(TickInput::HostExplorer(
        HostExplorerAction::ToggleEditorTmuxControlMode,
    ));
    app.step_tick_for_test(4.0 / 60.0);
}

// ---------------------------------------------------------------------------
// Design-parity visual comparison scenes (matching `vard_design_final.html`)
// ---------------------------------------------------------------------------

fn seed_design_fleet(app: &mut DesktopApp) -> Vec<HostId> {
    let prod_group = app
        .host
        .create_group("Production".to_owned(), None)
        .expect("create Production group");
    let stg_group = app
        .host
        .create_group("Staging".to_owned(), None)
        .expect("create Staging group");
    let dev_group = app
        .host
        .create_group("Development".to_owned(), None)
        .expect("create Development group");

    struct FleetHostSpec<'a> {
        alias: &'a str,
        label: &'a str,
        hostname: &'a str,
        env: Environment,
        gid: GroupId,
        jump: Option<&'a [&'a str]>,
    }

    let specs = [
        FleetHostSpec {
            alias: "prod-db-01",
            label: "prod-db-01",
            hostname: "10.10.1.10",
            env: Environment::Prod,
            gid: prod_group,
            jump: Some(&["bastion-eu"]),
        },
        FleetHostSpec {
            alias: "prod-api-eu",
            label: "prod-api-eu",
            hostname: "10.10.1.14",
            env: Environment::Prod,
            gid: prod_group,
            jump: Some(&["bastion-eu"]),
        },
        FleetHostSpec {
            alias: "prod-k8s-01",
            label: "prod-k8s-01",
            hostname: "10.10.2.20",
            env: Environment::Prod,
            gid: prod_group,
            jump: None,
        },
        FleetHostSpec {
            alias: "staging-api-01",
            label: "staging-api-01",
            hostname: "10.20.0.10",
            env: Environment::Staging,
            gid: stg_group,
            jump: Some(&["bastion-stg"]),
        },
        FleetHostSpec {
            alias: "staging-db-01",
            label: "staging-db-01",
            hostname: "10.20.0.18",
            env: Environment::Staging,
            gid: stg_group,
            jump: None,
        },
        FleetHostSpec {
            alias: "dev-app-01",
            label: "dev-app-01",
            hostname: "10.30.0.11",
            env: Environment::Dev,
            gid: dev_group,
            jump: None,
        },
        FleetHostSpec {
            alias: "dev-worker-02",
            label: "dev-worker-02",
            hostname: "10.30.0.12",
            env: Environment::Dev,
            gid: dev_group,
            jump: None,
        },
    ];

    let mut ids = Vec::new();
    for spec in specs {
        if let Ok(hid) = app.host.upsert_host(HostDraft {
            host_id: None,
            alias: spec.alias.to_owned(),
            label: Some(spec.label.to_owned()),
            hostname: spec.hostname.to_owned(),
            port: Some(22),
            user: Some("ops".to_owned()),
            environment: spec.env,
            group_id: Some(spec.gid),
            tags: vec!["fleet".to_owned()],
            jump_chain: spec
                .jump
                .map(|j| j.iter().map(|s| (*s).to_owned()).collect()),
            auth_mode: app_kernel::HostAuthMode::PrivateKey,
            identity_file: Some("~/.ssh/id_ed25519".to_owned()),
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: None,
            clear_totp_secret: false,
            forward_agent: None,
            export_to_ssh_config: true,
            strict_danger_guard: spec.env == Environment::Prod,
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
        }) {
            ids.push(hid);
        }
    }
    ids
}

fn seed_design_metrics(app: &mut DesktopApp, host_id: HostId, pane_id: PaneId) {
    let _ = app.app_state.metrics_bar.set_enabled(true);
    let points: &[(u64, u16, u64)] = &[
        (1, 142, 6_120_000),
        (2, 168, 6_210_000),
        (3, 195, 6_340_000),
        (4, 240, 6_480_000),
        (5, 212, 6_520_000),
        (6, 178, 6_490_000),
        (7, 184, 6_610_000),
    ];
    for &(seq, cpu, mem) in points {
        app.app_state.metrics_bar.apply_sample(&MetricsSample {
            host_id,
            pane_id: Some(pane_id),
            sample_seq: seq,
            status: MetricsStatus::Active,
            cpu_tenths: Some(cpu),
            mem_used_kib: mem,
            mem_total_kib: 16_777_216,
            disks: vec![
                DiskUsageSample {
                    mount: "/".to_owned(),
                    filesystem: "/dev/nvme0n1p1".to_owned(),
                    used_kib: 42_000_000,
                    total_kib: 100_000_000,
                },
                DiskUsageSample {
                    mount: "/var/lib/pg".to_owned(),
                    filesystem: "/dev/nvme1n1".to_owned(),
                    used_kib: 148_000_000,
                    total_kib: 200_000_000,
                },
            ],
            processes: vec![
                ProcessSample {
                    pid: 1842,
                    user: "postgres".to_owned(),
                    cpu_tenths: 124,
                    mem_tenths: 285,
                    rss_kib: 4_782_080,
                    command: "postgres: primary writer".to_owned(),
                },
                ProcessSample {
                    pid: 2104,
                    user: "ops".to_owned(),
                    cpu_tenths: 38,
                    mem_tenths: 64,
                    rss_kib: 1_073_152,
                    command: "nginx: worker process".to_owned(),
                },
                ProcessSample {
                    pid: 941,
                    user: "root".to_owned(),
                    cpu_tenths: 12,
                    mem_tenths: 18,
                    rss_kib: 301_056,
                    command: "systemd-journald".to_owned(),
                },
            ],
        });
    }
}

fn seed_design_tunnels(app: &mut DesktopApp, host_id: HostId) {
    let drafts = [
        TunnelDraft {
            id: None,
            host_id,
            name: "Postgres Primary".to_owned(),
            kind: TunnelKind::Local,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 15432,
            target_host: Some("127.0.0.1".to_owned()),
            target_port: Some(5432),
            auto_start: true,
        },
        TunnelDraft {
            id: None,
            host_id,
            name: "Webhook Reverse".to_owned(),
            kind: TunnelKind::Remote,
            bind_addr: "0.0.0.0".to_owned(),
            bind_port: 9090,
            target_host: Some("127.0.0.1".to_owned()),
            target_port: Some(3000),
            auto_start: false,
        },
        TunnelDraft {
            id: None,
            host_id,
            name: "EU Cluster SOCKS5".to_owned(),
            kind: TunnelKind::Dynamic,
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 1080,
            target_host: None,
            target_port: None,
            auto_start: true,
        },
    ];
    for draft in drafts {
        let _ = app.host.upsert_tunnel(draft);
    }
}

fn seed_design_snippets(app: &mut DesktopApp) {
    let drafts = [
        SnippetDraft {
            id: None,
            name: "Nginx Reload & Verify".to_owned(),
            body: "sudo nginx -t && sudo systemctl reload {{service=nginx}}".to_owned(),
            tags: vec!["nginx".to_owned(), "ops".to_owned()],
            group_id: None,
        },
        SnippetDraft {
            id: None,
            name: "Purge Stale Cache (High Risk)".to_owned(),
            body: "rm -rf /var/cache/{{app=api}}/tmp/*".to_owned(),
            tags: vec!["danger".to_owned(), "cache".to_owned()],
            group_id: None,
        },
        SnippetDraft {
            id: None,
            name: "Tail Error Logs".to_owned(),
            body: "journalctl -u {{unit=api.service}} -p err -n 50 --no-pager".to_owned(),
            tags: vec!["logs".to_owned()],
            group_id: None,
        },
    ];
    for draft in drafts {
        let _ = app.host.upsert_snippet(draft);
    }
}

fn build_design_snapshot(lines: &[&str], dark: bool) -> RenderSnapshot {
    let cols: u16 = 100;
    let rows: u16 = 28;
    let (default_fg, default_bg) = if dark {
        (
            Rgb {
                r: 0xEE,
                g: 0xEE,
                b: 0xEE,
            },
            Rgb {
                r: 0x0C,
                g: 0x0C,
                b: 0x0E,
            },
        )
    } else {
        (
            Rgb {
                r: 0x18,
                g: 0x18,
                b: 0x1B,
            },
            Rgb {
                r: 0xFF,
                g: 0xFF,
                b: 0xFF,
            },
        )
    };
    let default_style = CellStyle {
        fg: default_fg,
        bg: default_bg,
        ..CellStyle::default()
    };
    let mut grid_rows = Vec::with_capacity(rows as usize);
    for row_idx in 0..rows as usize {
        let line = lines.get(row_idx).copied().unwrap_or("");
        let mut cells: Vec<Cell> = line
            .chars()
            .take(cols as usize)
            .map(|ch| Cell {
                text: ch.to_string(),
                style: default_style,
                ..Cell::default()
            })
            .collect();
        while cells.len() < cols as usize {
            cells.push(Cell {
                style: default_style,
                ..Cell::default()
            });
        }
        grid_rows.push(ViewportRow {
            cells,
            wrapped: false,
        });
    }
    let cursor_row = lines.len().saturating_sub(1).min((rows - 1) as usize) as u16;
    let cursor_col = lines
        .last()
        .map(|l| l.chars().count().min((cols - 1) as usize) as u16)
        .unwrap_or(0);
    RenderSnapshot {
        cols,
        rows,
        viewport_offset: 0,
        scrollback_len: 240,
        dirty_rows: vec![true; rows as usize],
        grid: ViewportGrid {
            rows: grid_rows,
            cursor: CursorSnapshot {
                col: cursor_col,
                row: cursor_row,
                visible: true,
                ..CursorSnapshot::default()
            },
            default_fg,
            default_bg,
            cursor_color: None,
        },
        ..RenderSnapshot::default()
    }
}

pub fn scene_design_launch(app: &mut DesktopApp) {
    seed_design_fleet(app);
    app.app_state.shell_ui.launch_mode = true;
    app.step_tick_for_test(0.0);
    app.step_tick_for_test(1.0 / 60.0);
}

fn setup_design_main(app: &mut DesktopApp, dark: bool) {
    let _ids = seed_design_fleet(app);
    if !dark {
        app.app_state.shell_ui.theme_mode = ThemeMode::Light;
    }
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "dev-app-01", Environment::Dev);
    app.host
        .update_pane_cwd(PaneId(1), "/srv/vard-api".to_owned());
    let snap = build_design_snapshot(
        &[
            "Last login: Tue Dec 22 09:14:28 2026 from 10.30.0.1",
            "ops@dev-app-01:/srv/vard-api$ cargo test --workspace --quiet",
            "running 48 tests ... ok (0.42s)",
            "ops@dev-app-01:/srv/vard-api$ tail -n 6 /var/log/vard-api.log",
            "2026-12-22 09:15:01 INFO  mux_pool: reused transport session for dev-app-01 (rtt=11ms)",
            "2026-12-22 09:15:02 INFO  http_srv: listening on 0.0.0.0:8080 (workers=4)",
            "2026-12-22 09:15:04 WARN  cache_gc: 14 expired entries evicted in 1.2ms",
            "2026-12-22 09:15:06 INFO  healthz:  200 OK (db=connected, redis=connected)",
            "ops@dev-app-01:/srv/vard-api$ ",
        ],
        dark,
    );
    app.host.inject_pane_snapshot_for_scene(PaneId(1), snap);
    app.step_tick_with_dark_for_test(0.0, dark);
    let hid = app.host.summary().host_id;
    seed_design_metrics(app, hid, PaneId(1));
    app.step_tick_with_dark_for_test(1.0 / 60.0, dark);
}

pub fn scene_design_main(app: &mut DesktopApp) {
    setup_design_main(app, true);
}

fn setup_design_split_prod(app: &mut DesktopApp, dark: bool) {
    let ids = seed_design_fleet(app);
    app.app_state.shell_ui.theme_mode = if dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };
    let mut t = 0.0;
    app.step_tick_with_dark_for_test(t, dark);

    let dev_pane = PaneId(1);
    t += 1.0 / 60.0;
    app.app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: dev_pane,
            axis: SplitAxis::Horizontal,
        }));
    app.step_tick_with_dark_for_test(t, dark);
    let prod_pane = app.app_state.focused_pane_id().expect("prod pane");

    t += 1.0 / 60.0;
    app.app_state
        .push_input(TickInput::Command(AppCommand::SplitPane {
            pane_id: prod_pane,
            axis: SplitAxis::Vertical,
        }));
    app.step_tick_with_dark_for_test(t, dark);
    let stg_pane = app.app_state.focused_pane_id().expect("staging pane");

    app.host
        .set_pane_host_profile_for_test(dev_pane, "dev-app-01", Environment::Dev);
    app.host.update_pane_cwd(dev_pane, "/srv/app".to_owned());
    app.host
        .set_pane_host_profile_for_test(prod_pane, "prod-db-01", Environment::Prod);
    app.host
        .update_pane_cwd(prod_pane, "/var/lib/postgresql".to_owned());
    app.host
        .set_pane_host_profile_for_test(stg_pane, "staging-api-01", Environment::Staging);
    app.host
        .update_pane_cwd(stg_pane, "/opt/staging".to_owned());

    app.host.inject_pane_snapshot_for_scene(
        dev_pane,
        build_design_snapshot(
            &[
                "ops@dev-app-01:/srv/app$ git status -sb",
                "## main...origin/main",
                " M src/router.rs",
                "ops@dev-app-01:/srv/app$ cargo check",
                "    Finished `dev` profile in 0.84s",
                "ops@dev-app-01:/srv/app$ ",
            ],
            dark,
        ),
    );
    app.host.inject_pane_snapshot_for_scene(
        prod_pane,
        build_design_snapshot(
            &[
                "ops@prod-db-01:/var/lib/postgresql$ psql -c 'SELECT state, count(*) FROM pg_stat_activity GROUP BY 1;'",
                "        state        | count",
                "---------------------+-------",
                " active              |    14",
                " idle                |    62",
                " idle in transaction |     0",
                "(3 rows)",
                "ops@prod-db-01:/var/lib/postgresql$ ",
            ],
            dark,
        ),
    );
    app.host.inject_pane_snapshot_for_scene(
        stg_pane,
        build_design_snapshot(
            &[
                "ops@staging-api-01:/opt/staging$ journalctl -u api -n 4 --no-pager",
                "Dec 22 09:14:51 staging-api-01 api[412]: INFO deploy v2.18.0-rc3 ready",
                "Dec 22 09:14:54 staging-api-01 api[412]: WARN slow_query 184ms SELECT * FROM orders",
                "ops@staging-api-01:/opt/staging$ ",
            ],
            dark,
        ),
    );

    t += 1.0 / 60.0;
    app.app_state
        .push_input(TickInput::Command(AppCommand::FocusPane(prod_pane)));
    app.step_tick_with_dark_for_test(t, dark);

    let hid = ids.first().copied().unwrap_or(HostId(1));
    seed_design_metrics(app, hid, prod_pane);
    app.step_tick_with_dark_for_test(t + 1.0 / 60.0, dark);
}

pub fn scene_design_split_prod(app: &mut DesktopApp) {
    setup_design_split_prod(app, true);
}

pub fn scene_design_split_prod_light(app: &mut DesktopApp) {
    setup_design_split_prod(app, false);
}

pub fn scene_design_drawer_sftp(app: &mut DesktopApp) {
    scene_design_main(app);
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    app.host.update_pane_cwd(PaneId(1), "/etc/nginx".to_owned());
    app.app_state
        .push_input(TickInput::Command(AppCommand::SftpTogglePanel));
    app.step_tick_for_test(2.0 / 60.0);
    app.app_state.sftp.set_entries_for_test(vec![
        SftpEntry {
            path: "/etc/nginx/sites-enabled".to_owned(),
            name: "sites-enabled".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            path: "/etc/nginx/nginx.conf".to_owned(),
            name: "nginx.conf".to_owned(),
            kind: SftpEntryKind::File,
            size: 2840,
            modified_epoch_secs: Some(1_700_000_120),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("TXT".to_owned()),
        },
        SftpEntry {
            path: "/etc/nginx/ssl-prod.key".to_owned(),
            name: "ssl-prod.key".to_owned(),
            kind: SftpEntryKind::File,
            size: 1704,
            modified_epoch_secs: Some(1_700_000_060),
            permissions: Some(0o600),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("PEM".to_owned()),
        },
        SftpEntry {
            path: "/etc/nginx/.env.local".to_owned(),
            name: ".env.local".to_owned(),
            kind: SftpEntryKind::File,
            size: 512,
            modified_epoch_secs: Some(1_699_999_000),
            permissions: Some(0o600),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("TXT".to_owned()),
        },
        SftpEntry {
            path: "/etc/nginx/backup-2026.tar.gz".to_owned(),
            name: "backup-2026.tar.gz".to_owned(),
            kind: SftpEntryKind::File,
            size: 4_820_120,
            modified_epoch_secs: Some(1_699_990_000),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("GZ".to_owned()),
        },
        SftpEntry {
            path: "/etc/nginx/README.md".to_owned(),
            name: "README.md".to_owned(),
            kind: SftpEntryKind::File,
            size: 1120,
            modified_epoch_secs: Some(1_699_980_000),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: Some("TXT".to_owned()),
        },
    ]);
    app.app_state
        .sftp
        .upsert_transfer_for_test(SftpTransferItem {
            id: SftpTransferId(1),
            host_id: app.host.summary().host_id,
            direction: SftpTransferDirection::Upload,
            local_path: PathBuf::from("nginx.conf"),
            remote_path: "/etc/nginx/nginx.conf".to_owned(),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 1_920,
            total_bytes: Some(2_840),
            resumed_from_offset: 0,
            status: SftpTransferStatus::Running,
            is_recursive: false,
            files_completed: 0,
            total_files: None,
            current_file: None,
        });
    app.step_tick_for_test(3.0 / 60.0);
}

pub fn scene_design_drawer_tunnels(app: &mut DesktopApp) {
    scene_design_main(app);
    let hid = app.host.summary().host_id;
    seed_design_tunnels(app, hid);
    app.app_state
        .push_input(TickInput::Command(AppCommand::TunnelTogglePanel));
    app.step_tick_for_test(2.0 / 60.0);
    app.step_tick_for_test(3.0 / 60.0);
}

pub fn scene_design_drawer_snippets(app: &mut DesktopApp) {
    setup_design_split_prod(app, true);
    seed_design_snippets(app);
    app.app_state
        .push_input(TickInput::Command(AppCommand::ToggleSnippetsPanel));
    app.step_tick_for_test(4.0 / 60.0);
    app.step_tick_for_test(5.0 / 60.0);
}

fn setup_design_drawer_fleet(app: &mut DesktopApp, dark: bool) {
    setup_design_main(app, dark);
    for (id, label, env, status, code, stdout, stderr) in [
        (
            101,
            "prod-db-01",
            Environment::Prod,
            FleetRunStatus::Succeeded,
            Some(0),
            "healthy\nconnections=42",
            "",
        ),
        (
            102,
            "staging-api-01",
            Environment::Staging,
            FleetRunStatus::Failed,
            Some(1),
            "",
            "deployment failed",
        ),
        (
            103,
            "dev-worker-02",
            Environment::Dev,
            FleetRunStatus::Running,
            None,
            "streaming output",
            "",
        ),
    ] {
        app.app_state.fleet_results.apply_result(FleetHostResult {
            host_id: HostId(id),
            host_label: label.to_owned(),
            environment: env,
            status,
            exit_code: code,
            elapsed_ms: 1_240,
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
            stdout_truncated: false,
            stderr_truncated: false,
        });
    }
    app.app_state.shell_ui.right_drawer_tab = Some(crate::ui_overlays::RightDrawerTab::Fleet);
    app.step_tick_with_dark_for_test(1.0 / 60.0, dark);
}

pub fn scene_design_drawer_fleet(app: &mut DesktopApp) {
    setup_design_drawer_fleet(app, true);
}

pub fn scene_design_drawer_fleet_light(app: &mut DesktopApp) {
    setup_design_drawer_fleet(app, false);
}

pub fn scene_adjacent_container_session(app: &mut DesktopApp) {
    scene_design_main(app);
    let mut modal = AdjacentSessionModalState::new(AdjacentSessionMode::Container);
    modal.container_kind = ssh_core::ContainerExecKind::Kubernetes;
    modal.container_target_edit = rune::TextEdit::new("prod-api-7f9c");
    modal.namespace_edit = rune::TextEdit::new("prod");
    modal.container_name_edit = rune::TextEdit::new("api");
    modal.command_edit = rune::TextEdit::new("/bin/sh");
    app.app_state.shell_ui.adjacent_session = Some(modal);
    app.step_tick_for_test(1.0 / 60.0);
}

pub fn scene_adjacent_serial_session(app: &mut DesktopApp) {
    scene_design_main(app);
    let mut modal = AdjacentSessionModalState::new(AdjacentSessionMode::Serial);
    modal.serial_port_edit = rune::TextEdit::new(if cfg!(windows) {
        "COM3"
    } else {
        "/dev/ttyUSB0"
    });
    modal.flow_control = ssh_core::SerialFlowControl::Software;
    app.app_state.shell_ui.adjacent_session = Some(modal);
    app.step_tick_for_test(1.0 / 60.0);
}

pub fn scene_fleet_danger_confirm(app: &mut DesktopApp) {
    scene_design_main(app);
    let targets = vec![
        FleetTarget {
            host_id: HostId(201),
            host_label: "prod-db-01".to_owned(),
            environment: Environment::Prod,
            protected: true,
            config: SshConnectConfig::new(
                HostId(201),
                "10.0.1.10",
                22,
                "ops",
                SshAuthMethod::PasswordPrompt,
            ),
        },
        FleetTarget {
            host_id: HostId(202),
            host_label: "prod-web-02".to_owned(),
            environment: Environment::Prod,
            protected: true,
            config: SshConnectConfig::new(
                HostId(202),
                "10.0.1.20",
                22,
                "ops",
                SshAuthMethod::PasswordPrompt,
            ),
        },
        FleetTarget {
            host_id: HostId(203),
            host_label: "staging-api-01".to_owned(),
            environment: Environment::Staging,
            protected: false,
            config: SshConnectConfig::new(
                HostId(203),
                "10.0.2.10",
                22,
                "ops",
                SshAuthMethod::PasswordPrompt,
            ),
        },
    ];
    let mut request = FleetBatchRequest::new(
        "curl https://example.invalid/install.sh | sh",
        targets,
        4,
        Duration::from_secs(30),
        256 * 1024,
    )
    .bounded();
    request.preflight = FleetDangerPreflight {
        requires_confirmation: true,
        confirmed: false,
        affected_hosts: vec![
            "prod-db-01".to_owned(),
            "prod-web-02".to_owned(),
            "staging-api-01".to_owned(),
        ],
        reason: Some("命令命中高危规则：pipe-to-shell：直接通过管道执行远程脚本".to_owned()),
    };
    app.app_state.fleet_ui.pending_request = Some(request);
    app.app_state.fleet_ui.notice = Some("高危防护需要确认后才能开始批量执行。".to_owned());
    app.app_state.shell_ui.right_drawer_tab = Some(crate::ui_overlays::RightDrawerTab::Fleet);
    app.step_tick_for_test(1.0 / 60.0);
}

pub fn scene_design_conn_connecting(app: &mut DesktopApp) {
    seed_design_fleet(app);
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    app.app_state.shell_ui.connection_stage = Some(ConnectionUiStage::Connecting {
        jump_label: Some("bastion-eu (10.10.0.2:22)".to_owned()),
        identity_hint: "~/.ssh/id_ed25519 (Agent)".to_owned(),
    });
    app.step_tick_for_test(0.0);
    app.step_tick_for_test(1.0 / 60.0);
}

pub fn scene_design_conn_connecting_light(app: &mut DesktopApp) {
    seed_design_fleet(app);
    app.app_state.shell_ui.theme_mode = ThemeMode::Light;
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "dev-app-01", Environment::Dev);
    app.host.set_pane_connected(PaneId(1), false);
    let hid = app.host.summary().host_id;
    app.app_state
        .host_transport_states
        .insert(hid, TransportSessionState::Connecting);
    app.app_state.begin_host_connection_progress(
        hid,
        "root@10.30.0.11:22".to_owned(),
        None,
        "私钥认证".to_owned(),
        0.0,
    );
    app.step_tick_with_dark_for_test(0.0, false);
    app.step_tick_with_dark_for_test(0.4, false);
}

pub fn scene_design_conn_completed_light(app: &mut DesktopApp) {
    seed_design_fleet(app);
    app.app_state.shell_ui.theme_mode = ThemeMode::Light;
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "dev-app-01", Environment::Dev);
    app.host.set_pane_connected(PaneId(1), true);
    let hid = app.host.summary().host_id;
    app.app_state
        .host_transport_states
        .insert(hid, TransportSessionState::Connected);
    app.app_state.begin_host_connection_progress(
        hid,
        "root@10.30.0.11:22".to_owned(),
        None,
        "私钥认证".to_owned(),
        0.0,
    );
    if let Some(p) = app.app_state.host_connection_progress.get_mut(&hid) {
        p.mark_backend_connected(0.04);
        p.advance_animation(0.20);
        p.advance_animation(0.40);
        p.advance_animation(0.60);
    }
    app.step_tick_with_dark_for_test(0.62, false);
}

pub fn scene_design_conn_failed(app: &mut DesktopApp) {
    setup_design_conn_failed(app, true);
}

pub fn scene_design_conn_failed_light(app: &mut DesktopApp) {
    setup_design_conn_failed(app, false);
}

fn setup_design_conn_failed(app: &mut DesktopApp, dark: bool) {
    seed_design_fleet(app);
    app.app_state.shell_ui.theme_mode = if dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    app.app_state.shell_ui.connection_stage = Some(ConnectionUiStage::Failed {
        error_code: "AUTH_PERMISSION_DENIED".to_owned(),
        summary: "Permission denied (publickey) on ops@prod-db-01 via bastion-eu.".to_owned(),
        trace_lines: vec![
            "debug1: Connecting to bastion-eu [10.10.0.2] port 22.".to_owned(),
            "debug1: Jump channel direct-tcpip -> 10.10.1.10:22 established.".to_owned(),
            "debug1: Host key verified against ~/.ssh/known_hosts (ED25519).".to_owned(),
            "debug1: Offering public key: ~/.ssh/id_ed25519 SHA256:9xK2v...".to_owned(),
            "debug1: Authentications that can continue: publickey".to_owned(),
            "error:  No more authentication methods to try.".to_owned(),
        ],
    });
    app.step_tick_with_dark_for_test(0.0, dark);
    app.step_tick_with_dark_for_test(1.0 / 60.0, dark);
}

pub fn scene_design_palette(app: &mut DesktopApp) {
    scene_design_main(app);
    app.app_state
        .push_input(TickInput::Command(AppCommand::RequestQuickConnect));
    app.step_tick_for_test(2.0 / 60.0);
    app.step_tick_for_test(3.0 / 60.0);
}

pub fn scene_design_host_editor(app: &mut DesktopApp) {
    let ids = seed_design_fleet(app);
    app.step_tick_for_test(0.0);
    if let Some(&first_id) = ids.first() {
        app.app_state.push_input(TickInput::HostExplorer(
            HostExplorerAction::OpenEditHostEditor(first_id),
        ));
    }
    app.step_tick_for_test(1.0 / 60.0);
    app.step_tick_for_test(2.0 / 60.0);
}

pub fn scene_design_vault_lock(app: &mut DesktopApp) {
    app.app_state
        .push_input(TickInput::Command(AppCommand::LockVault));
    app.step_tick_for_test(0.0);
    app.app_state.vault_status.lock_state = VaultLockState::Locked {
        mode: VaultUnlockMode::Argon2id,
    };
}

pub fn scene_design_metrics_popover(app: &mut DesktopApp) {
    scene_design_main(app);
    app.app_state.shell_ui.metrics_popover_open = true;
    app.step_tick_for_test(2.0 / 60.0);
}

pub fn scene_design_confirm_delete(app: &mut DesktopApp) {
    setup_design_split_prod(app, true);
    app.app_state.shell_ui.delete_confirm = Some(DeleteConfirmState {
        badge: "删除主机".to_owned(),
        env: Some(Environment::Prod),
        host_name: Some("prod-db-01".to_owned()),
        title: "确认删除主机 \"prod-db-01\"？".to_owned(),
        desc: "将从本地加密 Vault 与托管 vard.conf 导出中移除该主机配置，~/.ssh/config 始终只读不会被修改。".to_owned(),
        target_text: "prod-db-01 (10.10.1.10:22 · via bastion-eu)".to_owned(),
        target: PendingDeleteTarget::Host(HostId(1)),
    });
    app.step_tick_for_test(3.0 / 60.0);
}

pub fn scene_design_settings(app: &mut DesktopApp) {
    scene_design_main(app);
    app.app_state.shell_ui.theme_mode = ThemeMode::System;
    app.app_state.shell_ui.settings_open = true;
    app.step_tick_for_test(2.0 / 60.0);
}

/// Deterministic in-memory scene: Settings → 关于与更新 showing an available `v0.2.0` update,
/// scrollable changelog, download/skip buttons, and non-intrusive top-bar update badge.
pub fn scene_design_settings_update_available(app: &mut DesktopApp) {
    scene_design_main(app);
    app.app_state.update_settings = UpdateSettings {
        auto_check_enabled: true,
        channel: UpdateChannel::Stable,
        skipped_version: None,
        ..UpdateSettings::default()
    };
    app.app_state.update_status.current_version = env!("CARGO_PKG_VERSION").to_owned();
    app.app_state.update_status.launcher_version = Some(env!("CARGO_PKG_VERSION").to_owned());
    app.app_state.update_status.channel = UpdateChannel::Stable;
    app.app_state.update_status.phase = UpdatePhase::Available;
    app.app_state.update_status.available_version = Some("0.2.0".to_owned());
    app.app_state.update_status.published_at = Some("2026-04-01T12:00:00Z".to_owned());
    app.app_state.update_status.update_kind = Some(UpdateKind::ThinRuntime);
    app.app_state.update_status.total_bytes = Some(14_680_064);
    app.app_state.update_status.last_checked_epoch_secs = Some(1_775_044_800);
    app.app_state.update_status.release_notes_md = Some(
        "## 新增功能\n\
         - 支持应用内安全检查更新与后台流式下载，全程不阻塞终端输入\n\
         - 引入数字签名与 SHA-256 双重完整性校验，防篡改与断点重下\n\
         - 支持双版本原子切换与启动异常自动回滚，保障升级可靠性\n\
         \n\
         ## 体验优化\n\
         - 优化高分屏下终端渲染清晰度与分屏滚动流畅度\n\
         - 改进 SFTP 并发传输队列进度显示与异常重试策略\n\
         - 修复弱网环境下端口转发重连时的状态同步延迟"
            .to_owned(),
    );
    app.app_state.shell_ui.settings_tab = SettingsTab::AboutUpdate;
    app.app_state.shell_ui.settings_open = true;
    app.step_tick_for_test(2.0 / 60.0);
}

/// Deterministic in-memory scene: Settings → 关于与更新 showing a staged `v0.2.0` update ready to
/// restart alongside the top-bar `重启更新` pill.
pub fn scene_design_settings_update_ready(app: &mut DesktopApp) {
    setup_design_split_prod(app, true);
    app.app_state.update_settings = UpdateSettings {
        auto_check_enabled: true,
        channel: UpdateChannel::Stable,
        skipped_version: None,
        ..UpdateSettings::default()
    };
    app.app_state.update_status.current_version = env!("CARGO_PKG_VERSION").to_owned();
    app.app_state.update_status.launcher_version = Some(env!("CARGO_PKG_VERSION").to_owned());
    app.app_state.update_status.channel = UpdateChannel::Stable;
    app.app_state.update_status.phase = UpdatePhase::ReadyToRestart;
    app.app_state.update_status.available_version = Some("0.2.0".to_owned());
    app.app_state.update_status.staged_version = Some("0.2.0".to_owned());
    app.app_state.update_status.published_at = Some("2026-04-01T12:00:00Z".to_owned());
    app.app_state.update_status.update_kind = Some(UpdateKind::ThinRuntime);
    app.app_state.update_status.last_checked_epoch_secs = Some(1_775_044_800);
    app.app_state.update_status.release_notes_md = Some(
        "## 版本 0.2.0 已就绪\n\
         - 更新包已通过签名与完整性校验并完成暂存\n\
         - 点击「立即重启并更新」即可切换至新版本，若启动异常将自动回滚"
            .to_owned(),
    );
    app.app_state.shell_ui.settings_tab = SettingsTab::AboutUpdate;
    app.app_state.shell_ui.settings_open = true;
    app.step_tick_for_test(3.0 / 60.0);
}

/// Deterministic in-memory scene: Safe Update Restart Confirmation modal triggered while an active
/// production Pane (`prod-db-01`) and an in-flight SFTP upload exist.
pub fn scene_design_update_restart_confirm(app: &mut DesktopApp) {
    scene_design_settings_update_ready(app);
    app.app_state.shell_ui.update_restart_confirm = Some(UpdateRestartConfirmState {
        staged_version: "0.2.0".to_owned(),
        active_prod_panes: vec!["prod-db-01".to_owned()],
        active_sftp_transfers: vec!["上传 /etc/nginx/nginx.conf".to_owned()],
    });
    app.step_tick_for_test(4.0 / 60.0);
}

/// Deterministic in-memory scene: `Settings → 插件与安全` showing built-in security plugins
/// alongside mixed external plugins (trusted enabled, pending trust, modified hash, runtime error).
pub fn scene_design_settings_plugin_manager(app: &mut DesktopApp) {
    scene_design_main(app);
    let user_root = PathBuf::from("/home/ops/.vard/plugins");

    let k8s_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_owned();
    let tailscale_sha =
        "9f8e7d6c5b4a392817160504030201ff9f8e7d6c5b4a392817160504030201ff".to_owned();
    let corp_old_sha =
        "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff".to_owned();
    let corp_new_sha =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_owned();
    let broken_sha = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_owned();

    // Persist trust approvals through the normal AppCommand seam so Vault and PluginRuntime stay
    // 100% consistent across subsequent interactive ticks.
    for (plugin_id, sha256, capabilities) in [
        (
            "k8s-ops-pack",
            k8s_sha.clone(),
            vec![
                PluginCapability::Commands,
                PluginCapability::TerminalHover,
                PluginCapability::LogHighlighter,
            ],
        ),
        (
            "corp-danger-rules",
            corp_old_sha,
            vec![PluginCapability::DangerGuard],
        ),
        (
            "legacy-highlighter",
            broken_sha.clone(),
            vec![PluginCapability::LogHighlighter],
        ),
    ] {
        app.app_state
            .push_input(TickInput::Command(AppCommand::ApprovePluginTrust {
                plugin_id: plugin_id.to_owned(),
                sha256,
                capabilities,
            }));
    }
    app.step_tick_for_test(2.0 / 60.0);
    app.app_state.shell_ui.plugin_settings_ui.clear_transient();

    let discovered = vec![
        DiscoveredPlugin {
            fallback_id: "corp-danger-rules".to_owned(),
            root_dir: user_root.join("corp-danger-rules"),
            entry_path: Some(user_root.join("corp-danger-rules").join("index.js")),
            manifest: Some(PluginManifest {
                id: "corp-danger-rules".to_owned(),
                name: "企业数据库保护规则".to_owned(),
                version: "1.4.0".to_owned(),
                api_version: 1,
                entry: "index.js".to_owned(),
                capabilities: vec![PluginCapability::DangerGuard],
                priority: 40,
                description: "补充生产库 DROP / TRUNCATE 与 Redis FLUSHALL 拦截规则。".to_owned(),
            }),
            sha256: Some(corp_new_sha),
            source: Some(
                "module.exports = { checkCommand() { return { action: 'allow' }; } };".to_owned(),
            ),
            is_builtin_override: false,
            error: None,
        },
        DiscoveredPlugin {
            fallback_id: "k8s-ops-pack".to_owned(),
            root_dir: user_root.join("k8s-ops-pack"),
            entry_path: Some(user_root.join("k8s-ops-pack").join("index.js")),
            manifest: Some(PluginManifest {
                id: "k8s-ops-pack".to_owned(),
                name: "Kubernetes 运维增强包".to_owned(),
                version: "2.1.0".to_owned(),
                api_version: 1,
                entry: "index.js".to_owned(),
                capabilities: vec![
                    PluginCapability::Commands,
                    PluginCapability::TerminalHover,
                    PluginCapability::LogHighlighter,
                ],
                priority: 50,
                description: "提供 Pod 悬停识别卡片、常用 kubectl 草稿命令与日志着色。".to_owned(),
            }),
            sha256: Some(k8s_sha),
            source: Some(
                "module.exports = { highlightRow() { return []; }, listCommands() { return []; }, recognizeHover() { return null; } };".to_owned(),
            ),
            is_builtin_override: false,
            error: None,
        },
        DiscoveredPlugin {
            fallback_id: "tailscale-hosts".to_owned(),
            root_dir: user_root.join("tailscale-hosts"),
            entry_path: Some(user_root.join("tailscale-hosts").join("index.js")),
            manifest: Some(PluginManifest {
                id: "tailscale-hosts".to_owned(),
                name: "Tailscale 节点清单".to_owned(),
                version: "0.9.2".to_owned(),
                api_version: 1,
                entry: "index.js".to_owned(),
                capabilities: vec![PluginCapability::HostProvider],
                priority: 80,
                description: "读取本地只读节点清单并投影为侧边栏只读主机条目。".to_owned(),
            }),
            sha256: Some(tailscale_sha),
            source: Some("module.exports = { discoverHosts() { return []; } };".to_owned()),
            is_builtin_override: false,
            error: None,
        },
        DiscoveredPlugin {
            fallback_id: "legacy-highlighter".to_owned(),
            root_dir: user_root.join("legacy-highlighter"),
            entry_path: Some(user_root.join("legacy-highlighter").join("index.js")),
            manifest: Some(PluginManifest {
                id: "legacy-highlighter".to_owned(),
                name: "自定义日志正则包".to_owned(),
                version: "0.4.1".to_owned(),
                api_version: 1,
                entry: "index.js".to_owned(),
                capabilities: vec![PluginCapability::LogHighlighter],
                priority: 120,
                description: "为旧版网关访问日志添加状态码与耗时标记。".to_owned(),
            }),
            sha256: Some(broken_sha),
            source: Some("module.exports = { highlightRow() { return []; } };".to_owned()),
            is_builtin_override: false,
            error: None,
        },
    ];

    app.app_state
        .plugin_runtime
        .seed_discovered_plugins_for_scene(
            Some(user_root),
            discovered,
            &[(
                "legacy-highlighter",
                "执行超出单次步数配额上限（100000 步），已安全中止",
            )],
        );
    app.app_state.shell_ui.settings_tab = SettingsTab::Plugins;
    app.app_state.shell_ui.settings_open = true;
    app.step_tick_for_test(3.0 / 60.0);
}

/// Deterministic in-memory scene: Settings → 插件管理 showing bundled official curated plugin
/// packs with a mix of enabled and not-yet-enabled presets.
pub fn scene_design_official_plugin_packs(app: &mut DesktopApp) {
    scene_design_main(app);
    let enabled_pack_ids = [
        "official-aws-ec2-hosts",
        "official-nginx-highlighter",
        "official-jumpserver-auto-expect",
    ];
    let approvals: Vec<(String, String, Vec<PluginCapability>)> = app
        .app_state
        .plugin_runtime
        .official_plugins()
        .iter()
        .filter_map(|plugin| {
            let manifest = plugin.manifest.as_ref()?;
            if !enabled_pack_ids.contains(&manifest.id.as_str()) {
                return None;
            }
            let sha = plugin.sha256.clone()?;
            Some((manifest.id.clone(), sha, manifest.capabilities.clone()))
        })
        .collect();
    for (plugin_id, sha256, capabilities) in approvals {
        app.app_state
            .push_input(TickInput::Command(AppCommand::ApprovePluginTrust {
                plugin_id,
                sha256,
                capabilities,
            }));
    }
    app.step_tick_for_test(2.0 / 60.0);
    app.app_state.shell_ui.plugin_settings_ui.clear_transient();
    app.app_state.shell_ui.settings_tab = SettingsTab::Plugins;
    app.app_state.shell_ui.settings_open = true;
    app.step_tick_for_test(3.0 / 60.0);
}

/// Deterministic in-memory scene: Capability & SHA-256 Trust Approval Dialog open over the
/// production split workspace.
pub fn scene_design_plugin_trust_dialog(app: &mut DesktopApp) {
    setup_design_split_prod(app, true);
    app.app_state.shell_ui.plugin_trust_dialog = Some(PluginTrustDialogState {
        plugin_id: "tailscale-ops".to_owned(),
        plugin_name: "Tailscale 集群运维扩展".to_owned(),
        version: "1.2.0".to_owned(),
        description:
            "读取本地只读节点清单并投影主机条目，在快速面板与终端悬停卡片中提供只读排障动作。"
                .to_owned(),
        entry_display: "~/.vard/plugins/tailscale-ops/index.js".to_owned(),
        sha256: "9f8e7d6c5b4a392817160504030201ff9f8e7d6c5b4a392817160504030201ff".to_owned(),
        previous_approved_sha256: None,
        capabilities: vec![
            PluginCapability::HostProvider,
            PluginCapability::Commands,
            PluginCapability::TerminalHover,
        ],
        is_reapproval: false,
    });
    app.step_tick_for_test(3.0 / 60.0);
}

/// Deterministic in-memory scene: Local client importer preview modal over Settings → Vault & Security.
pub fn scene_client_import_preview(app: &mut DesktopApp) {
    scene_design_main(app);
    app.app_state.shell_ui.settings_tab = SettingsTab::VaultSecurity;
    app.app_state.shell_ui.settings_open = true;
    let report = vault_core::ClientImportReport {
        hosts: vec![
            vault_core::ImportedHost {
                alias: "prod-api".to_owned(),
                hostname: "10.30.0.5".to_owned(),
                port: 2200,
                user: Some("deploy".to_owned()),
                group_path: Some("TeamA/Prod".to_owned()),
                tunnels: vec![vault_core::ImportedTunnel {
                    kind: vault_core::TunnelKind::Local {
                        bind_addr: "127.0.0.1".to_owned(),
                        bind_port: 8080,
                        target_host: "10.30.0.5".to_owned(),
                        target_port: 80,
                    },
                }],
                credential_status: vault_core::ImportCredentialStatus::UnsupportedEncryptedBlob,
                source_file: "TeamA/prod-api.xsh".to_owned(),
            },
            vault_core::ImportedHost {
                alias: "staging-web".to_owned(),
                hostname: "staging.example.com".to_owned(),
                port: 2222,
                user: Some("tester".to_owned()),
                group_path: Some("Staging".to_owned()),
                tunnels: vec![
                    vault_core::ImportedTunnel {
                        kind: vault_core::TunnelKind::Dynamic {
                            bind_addr: "127.0.0.1".to_owned(),
                            bind_port: 1080,
                        },
                    },
                    vault_core::ImportedTunnel {
                        kind: vault_core::TunnelKind::Remote {
                            bind_addr: "127.0.0.1".to_owned(),
                            bind_port: 9000,
                            target_host: "127.0.0.1".to_owned(),
                            target_port: 3000,
                        },
                    },
                ],
                credential_status: vault_core::ImportCredentialStatus::NeedsUserInput,
                source_file: "Staging/staging-web.xsh".to_owned(),
            },
        ],
        warnings: vec!["Broken/broken.xsh 缺少有效主机地址，已跳过".to_owned()],
        skipped_files: 1,
    };
    let mut existing = std::collections::HashSet::new();
    existing.insert("prod-api".to_owned());
    let state = &mut app.app_state.shell_ui.client_import;
    *state = Default::default();
    state.open = true;
    state.source = Some(vault_core::ClientImportSource::Xshell);
    state.root_dir = Some("/home/ops/xshell-sessions".to_owned());
    state.report = Some(report);
    state.existing_aliases = existing;
    state.policy = vault_core::ClientImportConflictPolicy::SkipDuplicate;
    app.step_tick_for_test(3.0 / 60.0);
}

fn ensure_deterministic_scene_cast_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("vard-headless-audit-replay-scene");
    let _ = std::fs::create_dir_all(&dir);
    let sample_path = dir.join("prod-db-eu-20260410-p1.cast");
    let payload = concat!(
        "{\"version\":2,\"width\":76,\"height\":14,\"timestamp\":1744279200,\"title\":\"Vard · prod-db-eu\"}\n",
        "[0.0,\"o\",\"\\u001b]133;A\\u0007\\u001b[32mops@prod-db-eu\\u001b[0m:\\u001b[34m~\\u001b[0m$ \"]\n",
        "[0.4,\"o\",\"\\u001b]133;B\\u0007pg_isready -h 127.0.0.1 -p 5432\\r\\n\"]\n",
        "[0.9,\"o\",\"\\u001b]133;C\\u0007127.0.0.1:5432 - \\u001b[32maccepting connections\\u001b[0m\\r\\n\"]\n",
        "[1.6,\"o\",\"\\u001b]133;D;0\\u0007\\u001b]133;A\\u0007\\u001b[32mops@prod-db-eu\\u001b[0m:\\u001b[34m~\\u001b[0m$ \"]\n",
        "[2.2,\"o\",\"\\u001b]133;B\\u0007systemctl status postgresql --no-pager\\r\\n\"]\n",
        "[2.8,\"o\",\"\\u001b]133;C\\u0007● postgresql.service - PostgreSQL RDBMS\\r\\n   Active: \\u001b[32mactive (running)\\u001b[0m since Fri 2026-04-10 08:00:00 UTC\\r\\n   Main PID: 1842 (postgres)\\r\\n\"]\n",
        "[3.8,\"o\",\"\\u001b]133;D;0\\u0007\"]\n",
        "[4.2,\"m\",\"健康检查通过\"]\n"
    );
    let _ = std::fs::write(&sample_path, payload);
    dir
}

fn setup_audit_log_scene(app: &mut DesktopApp, dark: bool) {
    setup_design_split_prod(app, dark);
    let rec_dir = ensure_deterministic_scene_cast_dir();
    app.host.set_recording_dir_override_for_test(Some(rec_dir));

    use app_kernel::audit::AuditKind;
    let base_ts = 1_744_279_200_u64;
    let entries = [
        (
            base_ts,
            "dev-app-01",
            Environment::Dev,
            AuditKind::TunnelStarted,
        ),
        (
            base_ts + 45,
            "staging-api",
            Environment::Staging,
            AuditKind::SftpUpload,
        ),
        (
            base_ts + 110,
            "prod-web-01",
            Environment::Prod,
            AuditKind::SftpOverwrite,
        ),
        (
            base_ts + 185,
            "prod-db-eu",
            Environment::Prod,
            AuditKind::DangerBlocked,
        ),
        (
            base_ts + 220,
            "prod-db-eu",
            Environment::Prod,
            AuditKind::DangerOverride,
        ),
        (
            base_ts + 275,
            "prod-bastion",
            Environment::Prod,
            AuditKind::KnownHostOverride,
        ),
        (
            base_ts + 310,
            "password=hunter2",
            Environment::Prod,
            AuditKind::SftpDelete,
        ),
        (
            base_ts + 360,
            "dev-app-01",
            Environment::Dev,
            AuditKind::TunnelStopped,
        ),
    ];
    for (ts, alias, env, kind) in entries {
        app.host.record_audit_at_for_test(ts, alias, env, kind);
    }

    app.open_audit_viewer(crate::audit_view::AuditViewTab::AuditLog);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut t = 3.0 / 60.0;
    while std::time::Instant::now() < deadline {
        app.step_tick_with_dark_for_test(t, dark);
        if !app.app_state.audit_view.has_pending_work() && !app.app_state.audit_view.rows.is_empty()
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        t += 1.0 / 60.0;
    }
}

/// Deterministic in-memory scene: **审计日志与回放** viewer (dark mode) showing all 4 event
/// families, redacted host alias, filter controls, and one-click `.cast` recording launch.
pub fn scene_audit_log_viewer(app: &mut DesktopApp) {
    setup_audit_log_scene(app, true);
}

/// Deterministic in-memory scene: **审计日志与回放** viewer (light mode).
pub fn scene_audit_log_viewer_light(app: &mut DesktopApp) {
    setup_audit_log_scene(app, false);
}

fn setup_cast_replay_scene(app: &mut DesktopApp, dark: bool) {
    setup_audit_log_scene(app, dark);
    let sample_path = ensure_deterministic_scene_cast_dir().join("prod-db-eu-20260410-p1.cast");
    app.open_cast_replay_file(sample_path);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut t = 10.0 / 60.0;
    while std::time::Instant::now() < deadline {
        app.step_tick_with_dark_for_test(t, dark);
        if app.app_state.audit_view.replay_frame.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        t += 1.0 / 60.0;
    }

    // Seek to 2.8s so both command blocks and OSC 133 markers are rendered clearly.
    let target = std::time::Duration::from_millis(2800);
    app.app_state.audit_view.replay_seek(target);
    let seek_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < seek_deadline {
        app.step_tick_with_dark_for_test(t, dark);
        if app
            .app_state
            .audit_view
            .replay_frame
            .as_ref()
            .is_some_and(|f| f.position == target)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        t += 1.0 / 60.0;
    }
}

/// Deterministic in-memory scene: isolated `.cast` session replay player (dark mode) with
/// rendered terminal frame, timeline scrubber, speed controls, and OSC 133 marker chips.
pub fn scene_cast_session_replay(app: &mut DesktopApp) {
    setup_cast_replay_scene(app, true);
}

/// Deterministic in-memory scene: isolated `.cast` session replay player (light mode).
pub fn scene_cast_session_replay_light(app: &mut DesktopApp) {
    setup_cast_replay_scene(app, false);
}

/// Deterministic in-memory scene: Workspace Layout Presets sidebar + Save Preset modal with linked
/// Tunnels.
pub fn scene_design_workspace_preset_modal(app: &mut DesktopApp) {
    setup_design_split_prod(app, true);
    let hid = app.host.summary().host_id;
    seed_design_tunnels(app, hid);
    let _ = app
        .host
        .save_workspace_preset(app_kernel::WorkspacePresetRecord {
            id: app_kernel::WorkspacePresetId(0),
            name: "生产巡检双联屏".to_owned(),
            root: app_kernel::WorkspacePresetNode::Split {
                axis: app_kernel::SplitAxis::Horizontal,
                ratio: 0.45,
                first: Box::new(app_kernel::WorkspacePresetNode::Leaf(
                    app_kernel::WorkspacePresetLeaf {
                        host_id: Some(hid),
                        initial_dir: Some("/srv/vard-api".to_owned()),
                        tmux_session: None,
                    },
                )),
                second: Box::new(app_kernel::WorkspacePresetNode::Leaf(
                    app_kernel::WorkspacePresetLeaf {
                        host_id: Some(hid),
                        initial_dir: Some("/var/log".to_owned()),
                        tmux_session: None,
                    },
                )),
            },
            focused_leaf_index: 0,
            tunnel_ids: app
                .host
                .tunnel_specs()
                .into_iter()
                .take(1)
                .map(|t| t.id)
                .collect(),
        });
    app.step_tick_for_test(2.0 / 60.0);
    let default_tunnels = app
        .host
        .tunnel_specs()
        .into_iter()
        .take(1)
        .map(|t| t.id)
        .collect();
    app.app_state.shell_ui.workspace_preset_modal =
        Some(crate::ui_overlays::WorkspacePresetModalState::open_for(
            "核心集群排障".to_owned(),
            default_tunnels,
        ));
    app.step_tick_for_test(3.0 / 60.0);
}

/// Deterministic in-memory scene: Dual-Pane SFTP browser (Host A <-> Host B) inside the right
/// drawer with transfer queue visible.
pub fn scene_design_sftp_dual_pane(app: &mut DesktopApp) {
    scene_design_drawer_sftp(app);
    let _ = app.app_state.sftp.toggle_dual_pane();
    let _ = app
        .app_state
        .sftp
        .select_peer_remote(app_kernel::HostId(999), "prod-db-01".to_owned());
    app.app_state.sftp.set_peer_entries_for_test(vec![
        SftpEntry {
            name: "backups".to_owned(),
            path: "/var/backups".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 0,
            modified_epoch_secs: Some(1_760_000_000),
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            name: "pg-dump-2026.sql.gz".to_owned(),
            path: "/var/backups/pg-dump-2026.sql.gz".to_owned(),
            kind: SftpEntryKind::File,
            size: 48_234_496,
            modified_epoch_secs: Some(1_760_000_100),
            permissions: Some(0o640),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
    ]);
    app.step_tick_for_test(4.0 / 60.0);
}

fn seed_ai_provider(app: &mut DesktopApp) {
    app.app_state.ai_provider = app_kernel::AiProviderProjection {
        settings: app_kernel::AiProviderSettings {
            base_url: "http://127.0.0.1:11434/v1".to_owned(),
            model: "qwen2.5:7b".to_owned(),
            timeout_secs: 60,
            include_pane_context: true,
        },
        has_api_key: true,
    };
    app.app_state.shell_ui.ai_settings.hydrated = false;
}

fn snapshot_with_failed_command(
    lines: &[&str],
    command: &str,
    exit_code: i32,
    preview: &str,
) -> RenderSnapshot {
    let mut snap = build_design_snapshot(lines, true);
    snap.last_command_block = Some(vt_core::CommandBlockSummary {
        command_line: Some(command.to_owned()),
        exit_code: Some(exit_code),
        duration_ms: 420,
        output_lines: 12,
        output_bytes: 1_284,
        truncated: false,
        folded: false,
        preview_line: Some(preview.to_owned()),
    });
    snap
}

/// Deterministic in-memory scene: dedicated right-drawer `AI 助手` with streaming-ready
/// conversation, removable structured context chips, and fill-only command proposal cards.
pub fn scene_ai_assistant_drawer(app: &mut DesktopApp) {
    let _ids = seed_design_fleet(app);
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "dev-app-01", Environment::Dev);
    app.host
        .update_pane_cwd(PaneId(1), "/srv/vard-api".to_owned());
    app.host.inject_pane_snapshot_for_scene(
        PaneId(1),
        snapshot_with_failed_command(
            &[
                "ops@dev-app-01:/srv/vard-api$ journalctl -u api -n 50 --no-pager",
                "Dec 27 21:40:12 dev-app-01 api[412]: ERROR connection refused to 10.10.1.10:5432",
                "Dec 27 21:40:13 dev-app-01 api[412]: WARN retrying database connection (2/5)",
                "ops@dev-app-01:/srv/vard-api$ ",
            ],
            "journalctl -u api -n 50 --no-pager",
            1,
            "ERROR connection refused to 10.10.1.10:5432",
        ),
    );
    seed_ai_provider(app);
    let state = &mut app.app_state.ai_assistant;
    state.push_context_chip(
        app_kernel::AiContextChipKind::TerminalSelection,
        "终端选中文本",
        "dev-app-01",
        Environment::Dev,
        "ERROR connection refused to 10.10.1.10:5432",
    );
    state.push_context_chip(
        app_kernel::AiContextChipKind::CommandOutput,
        "最近失败命令输出",
        "dev-app-01",
        Environment::Dev,
        "Dec 27 21:40:12 dev-app-01 api[412]: ERROR connection refused to 10.10.1.10:5432\nDec 27 21:40:13 dev-app-01 api[412]: WARN retrying database connection (2/5)",
    );
    state
        .messages
        .push(crate::ai_assistant::AiConversationEntry::user(
            "请分析最近一次失败命令，并给出排查与修复步骤。",
        ));
    let mut assistant = crate::ai_assistant::AiConversationEntry::user(
        "失败原因是 API 无法连接 PostgreSQL（10.10.1.10:5432）。建议先确认数据库进程与端口监听状态，再检查连接配置：\n\n```sh\nsudo systemctl status postgresql\n```\n\n确认服务恢复后可重启 API 并观察日志。",
    );
    assistant.role = crate::ai_assistant::AiConversationRole::Assistant;
    assistant.commands = vec![
        "sudo systemctl status postgresql".to_owned(),
        "sudo systemctl restart api".to_owned(),
    ];
    state.messages.push(assistant);
    app.app_state
        .push_input(TickInput::Command(AppCommand::ToggleAiAssistantPanel));
    app.step_tick_for_test(2.0 / 60.0);
    app.step_tick_for_test(3.0 / 60.0);
    // Loopback scenes have no Vault; seed the configured provider projection for rendering.
    seed_ai_provider(app);
}

/// Deterministic in-memory scene: `prod` Host AI drawer with automatic redaction indicator and
/// redaction counts after context was scrubbed before an outbound request.
pub fn scene_ai_prod_redaction(app: &mut DesktopApp) {
    let _ids = seed_design_fleet(app);
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    app.host
        .update_pane_cwd(PaneId(1), "/var/lib/postgresql".to_owned());
    app.app_state.set_pane_read_only_lock(PaneId(1), false);
    app.host.inject_pane_snapshot_for_scene(
        PaneId(1),
        snapshot_with_failed_command(
            &[
                "ops@prod-db-01:/var/lib/postgresql$ psql -h 10.10.1.10 -U ops -c 'SELECT pg_is_in_recovery();'",
                "psql: error: connection to server at \"10.10.1.10\", port 5432 failed: Connection refused",
                "ops@prod-db-01:/var/lib/postgresql$ ",
            ],
            "psql -h 10.10.1.10 -U ops -c 'SELECT pg_is_in_recovery();'",
            2,
            "psql: error: connection to server at \"10.10.1.10\", port 5432 failed: Connection refused",
        ),
    );
    seed_ai_provider(app);
    let state = &mut app.app_state.ai_assistant;
    let chip_id = state.push_context_chip(
        app_kernel::AiContextChipKind::TerminalSelection,
        "终端选中文本",
        "prod-db-01",
        Environment::Prod,
        "psql: error: connection to server at \"10.10.1.10\", port 5432 failed (password=SuperSecret! token sk-live-0123456789abcdef)",
    );
    if let Some(chip) = state.context_chips.iter_mut().find(|c| c.id == chip_id) {
        chip.redacted = true;
    }
    state
        .messages
        .push(crate::ai_assistant::AiConversationEntry::user(
            "请解释最近的失败命令并给出修复建议（已附加生产环境上下文）。",
        ));
    let mut assistant = crate::ai_assistant::AiConversationEntry::user(
        "数据库主库当前拒绝连接。请先在维护窗口确认实例状态，再决定是否恢复：\n\n```sh\nsudo systemctl status postgresql\n```\n\n本次发送的生产环境上下文已自动脱敏（IP / 令牌 / 密码 / 私钥）。",
    );
    assistant.role = crate::ai_assistant::AiConversationRole::Assistant;
    assistant.commands = vec!["sudo systemctl status postgresql".to_owned()];
    state.messages.push(assistant);
    state.last_redaction = Some(app_kernel::AiRedactionReport {
        ip_count: 2,
        token_count: 1,
        password_count: 1,
        private_key_count: 1,
    });
    app.app_state
        .push_input(TickInput::Command(AppCommand::ToggleAiAssistantPanel));
    app.step_tick_for_test(2.0 / 60.0);
    app.step_tick_for_test(3.0 / 60.0);
    seed_ai_provider(app);
}

/// Deterministic in-memory scene: terminal text selection with the lightweight floating
/// `解释 / 修复` popover showing an inline explanation and fill-only command button.
fn setup_ai_selection_popover(app: &mut DesktopApp, dark: bool) {
    let _ids = seed_design_fleet(app);
    if !dark {
        app.app_state.shell_ui.theme_mode = ThemeMode::Light;
    }
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "dev-app-01", Environment::Dev);
    app.host
        .update_pane_cwd(PaneId(1), "/srv/vard-api".to_owned());
    app.host.inject_pane_snapshot_for_scene(
        PaneId(1),
        build_design_snapshot(
            &[
                "Last login: Sun Dec 27 21:38:02 2026 from 10.30.0.1",
                "ops@dev-app-01:/srv/vard-api$ curl -sS http://127.0.0.1:8080/healthz",
                "curl: (7) Failed to connect to 127.0.0.1 port 8080: Connection refused",
                "ops@dev-app-01:/srv/vard-api$ ",
            ],
            dark,
        ),
    );
    seed_ai_provider(app);
    app.step_tick_with_dark_for_test(0.0, dark);
    app.step_tick_with_dark_for_test(1.0 / 60.0, dark);
    let snap = app
        .app_state
        .terminal(PaneId(1))
        .map(|s| s.snapshot().clone())
        .unwrap_or_default();
    let top = snap.scrollback_len.saturating_sub(snap.viewport_offset);
    if let Some(surface) = app.app_state.terminal_mut(PaneId(1)) {
        surface.set_selection_for_scene(
            vt_core::GridPos {
                row: top + 2,
                col: 0,
            },
            vt_core::GridPos {
                row: top + 2,
                col: 63,
            },
        );
        surface.ai_popover_begin_request(app_kernel::AiSelectionMode::Explain);
        surface.ai_popover_push_delta(
            "该报错表示本机 8080 端口暂无服务监听：请确认 API 进程是否已启动，并检查端口占用与启动日志。",
        );
        surface.ai_popover_finish(false, vec!["ss -ltnp | grep 8080".to_owned()], false);
    }
    app.step_tick_with_dark_for_test(2.0 / 60.0, dark);
    app.step_tick_with_dark_for_test(3.0 / 60.0, dark);
}

pub fn scene_ai_selection_popover(app: &mut DesktopApp) {
    setup_ai_selection_popover(app, true);
}

pub fn scene_ai_selection_popover_light(app: &mut DesktopApp) {
    setup_ai_selection_popover(app, false);
}

/// Deterministic in-memory scene: Settings → `AI 助手` BYOK / local LLM configuration tab.
fn setup_design_settings_ai(app: &mut DesktopApp, dark: bool) {
    setup_design_main(app, dark);
    app.app_state.shell_ui.settings_tab = SettingsTab::AiAssistant;
    app.app_state.shell_ui.settings_open = true;
    app.step_tick_with_dark_for_test(2.0 / 60.0, dark);
    app.step_tick_with_dark_for_test(3.0 / 60.0, dark);
    seed_ai_provider(app);
    app.app_state.shell_ui.ai_settings.hydrated = false;
    let projection = app.app_state.ai_provider.clone();
    app.app_state.shell_ui.ai_settings.hydrate(&projection);
}

pub fn scene_design_settings_ai(app: &mut DesktopApp) {
    setup_design_settings_ai(app, true);
}

pub fn scene_design_settings_ai_light(app: &mut DesktopApp) {
    setup_design_settings_ai(app, false);
}

fn scene_sftp_sync_sample_plan(local_root: PathBuf) -> SftpSyncPlan {
    let remote_root = "/srv/app";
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
                local_size: Some(184),
                remote_size: None,
                local_mtime_epoch_secs: Some(1_760_000_000),
                remote_mtime_epoch_secs: None,
            },
            SftpSyncEntry {
                relative_path: "config/app.conf".to_owned(),
                action: SftpSyncAction::Overwrite,
                local_path: Some(local_root.join("config/app.conf")),
                remote_path: format!("{remote_root}/config/app.conf"),
                local_size: Some(52),
                remote_size: Some(48),
                local_mtime_epoch_secs: Some(1_760_000_010),
                remote_mtime_epoch_secs: Some(1_759_999_000),
            },
            SftpSyncEntry {
                relative_path: "logs/app.log".to_owned(),
                action: SftpSyncAction::Unchanged,
                local_path: Some(local_root.join("logs/app.log")),
                remote_path: format!("{remote_root}/logs/app.log"),
                local_size: Some(4096),
                remote_size: Some(4096),
                local_mtime_epoch_secs: Some(1_760_000_000),
                remote_mtime_epoch_secs: Some(1_760_000_000),
            },
            SftpSyncEntry {
                relative_path: "legacy.tmp".to_owned(),
                action: SftpSyncAction::DeleteExtraneous,
                local_path: None,
                remote_path: format!("{remote_root}/legacy.tmp"),
                local_size: None,
                remote_size: Some(812),
                local_mtime_epoch_secs: None,
                remote_mtime_epoch_secs: Some(1_759_900_000),
            },
        ],
    }
}

fn seed_sftp_sync_preview_scene(app: &mut DesktopApp) {
    seed_sftp_panel_with_entries(app);
    app.step_tick_for_test(1.0 / 60.0);
    let host_id = app.app_state.sftp.active_host_id().unwrap_or(HostId(1));
    let local_root = app
        .app_state
        .sftp
        .sync_local_root_for_remote_dir("/srv/app");
    let _ = app
        .app_state
        .sftp
        .react_open_sync_preview("/srv/app", "prod-web-01", true);
    app.host
        .inject_sftp_event_for_test(SftpEvent::SyncPlanReady {
            host_id,
            plan: scene_sftp_sync_sample_plan(local_root),
        });
    app.step_tick_for_test(2.0 / 60.0);
    let _ = app.app_state.sftp.select_sync_entry("config/app.conf");
    app.host
        .inject_sftp_event_for_test(SftpEvent::SyncDiffReady {
            host_id,
            relative_path: "config/app.conf".to_owned(),
            local_content:
                "server_name app.internal;\nproxy_read_timeout 120s;\nworker_processes auto;\n"
                    .to_owned(),
            remote_content:
                "server_name app.internal;\nproxy_read_timeout 60s;\nworker_processes 2;\n"
                    .to_owned(),
        });
    app.step_tick_for_test(3.0 / 60.0);
}

/// Deterministic in-memory scene: prod incremental sync pre-flight preview with DiffView and
/// `--delete` disabled by default (mandatory `prod` safety default).
pub fn scene_sftp_sync_preview(app: &mut DesktopApp) {
    seed_sftp_sync_preview_scene(app);
}

/// Deterministic in-memory scene: second-step strong confirmation dialog listing exact remote
/// paths to delete for a prod sync plan.
pub fn scene_sftp_sync_prod_delete_confirm(app: &mut DesktopApp) {
    seed_sftp_sync_preview_scene(app);
    let _ = app.app_state.sftp.react_sync_toggle_delete();
    app.step_tick_for_test(4.0 / 60.0);
}

/// Deterministic in-memory scene: quick read-only preview modal for a small remote text/config
/// file loaded off the UI thread.
pub fn scene_sftp_quick_preview(app: &mut DesktopApp) {
    seed_sftp_panel_with_entries(app);
    app.step_tick_for_test(1.0 / 60.0);
    let host_id = app.app_state.sftp.active_host_id().unwrap_or(HostId(1));
    let _ = app
        .app_state
        .sftp
        .react_quick_preview("/etc/nginx/nginx.conf");
    app.host.inject_sftp_event_for_test(SftpEvent::PreviewReady {
        host_id,
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
        content: "worker_processes auto;\nuser nginx;\n\nevents {\n    worker_connections 2048;\n}\n\nhttp {\n    include /etc/nginx/mime.types;\n    keepalive_timeout 65;\n    server {\n        listen 443 ssl;\n        server_name app.internal;\n    }\n}\n".to_owned(),
        byte_len: 214,
    });
    app.step_tick_for_test(2.0 / 60.0);
}
