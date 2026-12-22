//! Deterministic, isolated headless UI regression scenes for Rune's native `--scene` /
//! `--headless-scene`, `--snap`, `--tree`, and `--script` CLI tooling.
//!
//! Every scene runs completely in-memory / loopback with zero OS Keyring, `~/.ssh/config`, or
//! real user layout disk access so headless regression runs are fast, hermetic, and reproducible.

use std::path::PathBuf;

use app_kernel::{
    AppCommand, ChallengeId, CommandBatchSource, Environment, GroupId, HostDraft, HostId, PaneId,
    SftpEditConflict, SftpEditId, SftpEditStatus, SftpEntry, SftpEntryKind, SplitAxis, TabId,
    VaultHost, WorkspaceHost,
};
use bytes::Bytes;
use feature_sftp_browser::SftpEditSessionUi;
use ssh_core::{AuthChallenge, AuthChallengeKind, TransportSessionState};
use tokio::sync::oneshot;
use vt_core::{Cell, CellStyle, CursorSnapshot, RenderSnapshot, Rgb, ViewportGrid, ViewportRow};

use crate::DesktopApp;
use crate::tick::TickInput;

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
    (
        "danger-guard-primary-enter",
        scene_danger_guard_primary_enter,
    ),
    ("danger-guard-tmux-paste", scene_danger_guard_tmux_paste),
    ("danger-guard-broadcast", scene_danger_guard_broadcast),
    ("reconnecting-banner", scene_reconnecting_banner),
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
            identity_file: None,
            password: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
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
        },
        SftpEntry {
            path: "/etc/nginx/nginx.conf".to_owned(),
            name: "nginx.conf".to_owned(),
            kind: SftpEntryKind::File,
            size: 1420,
            modified_epoch_secs: Some(1_700_000_120),
            permissions: Some(0o644),
        },
        SftpEntry {
            path: "/etc/nginx/mime.types".to_owned(),
            name: "mime.types".to_owned(),
            kind: SftpEntryKind::File,
            size: 5231,
            modified_epoch_secs: Some(1_699_990_000),
            permissions: Some(0o644),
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
    let (tx_reply, _rx_reply) = oneshot::channel();
    app.app_state.auth_dialog.enqueue(AuthChallenge {
        id: ChallengeId(41),
        host_id,
        kind: AuthChallengeKind::HostKeyTofu {
            fingerprint: "SHA256:9xK2vTofuFingerprintProdBastion01".to_owned(),
        },
        reply: tx_reply,
    });
    app.step_tick_for_test(0.0);
}

/// Path 4b: Host Key Mismatch (`HostKeyMismatch`) hard-block MITM alert dialog.
pub fn scene_auth_host_key_mismatch(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    let host_id = app.host.summary().host_id;
    let (tx_reply, _rx_reply) = oneshot::channel();
    app.app_state.auth_dialog.enqueue(AuthChallenge {
        id: ChallengeId(42),
        host_id,
        kind: AuthChallengeKind::HostKeyMismatch {
            expected: "SHA256:ExpectedProdDbKey000011112222".to_owned(),
            actual: "SHA256:UNEXPECTED_MITM_KEY_999988887777".to_owned(),
        },
        reply: tx_reply,
    });
    app.step_tick_for_test(0.0);
}

/// Path 4c: Primary screen high-risk command (`rm -rf /`) staged on `prod-db-01` ready for Enter
/// interception by **Danger Guard**.
pub fn scene_danger_guard_primary_enter(app: &mut DesktopApp) {
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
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
