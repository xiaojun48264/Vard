use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const WIN_W: f64 = 1120.0;
const WIN_H: f64 = 700.0;
const PNG_MAGIC: &[u8; 8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("apps/desktop is two levels below workspace root")
        .to_path_buf()
}

fn snaps_dir() -> PathBuf {
    let dir = workspace_root().join("target").join("headless-snaps");
    fs::create_dir_all(&dir).expect("create target/headless-snaps directory");
    dir
}

fn script_path(name: &str) -> PathBuf {
    let path = workspace_root()
        .join("tests")
        .join("headless-scripts")
        .join(name);
    assert!(
        path.is_file(),
        "expected headless script file at `{}`",
        path.display()
    );
    path
}

struct HeadlessRunResult {
    snap_path: PathBuf,
    tree: Value,
    trees_at: Vec<Value>,
}

fn run_headless_scene(
    scene: &str,
    script_name: &str,
    snap_filename: &str,
    capture_at: &str,
    tree_at: &[&str],
) -> HeadlessRunResult {
    let desktop_bin = PathBuf::from(env!("CARGO_BIN_EXE_vard-desktop"));
    let out_dir = snaps_dir();
    let snap_path = out_dir.join(snap_filename);
    let tree_base = out_dir.join(format!("{scene}.tree.json"));
    let script = script_path(script_name);

    let mut cmd = Command::new(&desktop_bin);
    cmd.args([
        "--headless-scene",
        scene,
        "--size",
        &format!("{}x{}", WIN_W as u32, WIN_H as u32),
        "--scale",
        "1",
        "--settle",
        "--script",
    ])
    .arg(&script)
    .args(["--at", capture_at, "--snap"])
    .arg(&snap_path)
    .arg("--tree")
    .arg(&tree_base);

    if !tree_at.is_empty() {
        cmd.arg("--tree-at").arg(tree_at.join(","));
    }

    let out = cmd.output().expect("spawn vard-desktop headless run");
    assert!(
        out.status.success(),
        "headless scene `{scene}` failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let png_bytes = fs::read(&snap_path)
        .unwrap_or_else(|e| panic!("expected PNG screenshot at `{}`: {e}", snap_path.display()));
    assert!(
        png_bytes.len() > 2_048 && png_bytes.starts_with(PNG_MAGIC),
        "PNG screenshot `{}` is missing valid PNG header or suspiciously small ({} bytes)",
        snap_path.display(),
        png_bytes.len()
    );

    let tree_str = fs::read_to_string(&tree_base)
        .unwrap_or_else(|e| panic!("failed to read `{}`: {e}", tree_base.display()));
    let tree: Value = serde_json::from_str(&tree_str).expect("parse --tree JSON");

    let mut trees_at = Vec::with_capacity(tree_at.len());
    for idx in 0..tree_at.len() {
        let stem = tree_base
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("tree file stem");
        let p = tree_base.with_file_name(format!("{stem}.{idx}.json"));
        let s = fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("failed to read --tree-at file `{}`: {e}", p.display()));
        let parsed: Value = serde_json::from_str(&s).expect("parse --tree-at JSON");
        trees_at.push(parsed);
    }

    HeadlessRunResult {
        snap_path,
        tree,
        trees_at,
    }
}

fn find_el<'a>(tree: &'a Value, key: &str) -> Option<&'a Value> {
    tree["elements"]
        .as_array()?
        .iter()
        .find(|el| el["key"].as_str() == Some(key))
}

fn find_el_prefix<'a>(tree: &'a Value, prefix: &str) -> Vec<&'a Value> {
    tree["elements"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|el| el["key"].as_str().is_some_and(|k| k.starts_with(prefix)))
                .collect()
        })
        .unwrap_or_default()
}

fn rect_of(el: &Value) -> [f64; 4] {
    let arr = el["rect"].as_array().expect("element must have rect array");
    [
        arr[0].as_f64().expect("rect.x"),
        arr[1].as_f64().expect("rect.y"),
        arr[2].as_f64().expect("rect.w"),
        arr[3].as_f64().expect("rect.h"),
    ]
}

fn assert_within_window(tree: &Value, key: &str) -> [f64; 4] {
    let el = find_el(tree, key)
        .unwrap_or_else(|| panic!("expected element key `{key}` in headless --tree JSON"));
    let rect = rect_of(el);
    let [x, y, w, h] = rect;
    assert!(
        w > 0.0 && h > 0.0,
        "element `{key}` had non-positive size: rect={rect:?}"
    );
    assert!(
        x >= -1.0 && y >= -1.0 && x + w <= WIN_W + 1.0 && y + h <= WIN_H + 1.0,
        "element `{key}` overflowed window ({WIN_W}x{WIN_H}): rect={rect:?}"
    );
    rect
}

fn tree_contains_text(tree: &Value, needle: &str) -> bool {
    tree["elements"].as_array().is_some_and(|arr| {
        arr.iter().any(|el| {
            el["text"].as_str().is_some_and(|t| t.contains(needle))
                || el["label"].as_str().is_some_and(|l| l.contains(needle))
        })
    })
}

#[test]
fn v1_headless_path1_multi_tab_nested_split_and_dev_prod_focus_isolation() {
    let res = run_headless_scene(
        "split-env-isolation",
        "01-split-env-isolation.script",
        "01-split-env-isolation.png",
        "mark:focused_prod",
        &["mark:initial_dev", "mark:focused_prod", "mark:returned_dev"],
    );
    assert!(res.snap_path.is_file());

    let t_dev = &res.trees_at[0];
    let t_prod = &res.trees_at[1];
    let t_back_dev = &res.trees_at[2];

    // 1. Initial dev focus: multi-Tab TabStrip + nested SplitPane (`dev` | (`prod` / `staging`))
    //    within bounds, zero overflow, NO top prod warning bar.
    assert_within_window(t_dev, "vard-root");
    assert_within_window(t_dev, "vard-workspace-bar");
    assert_within_window(t_dev, "vard-tab-strip");
    assert_within_window(t_dev, "split-node-1");
    assert_within_window(t_dev, "split-node-2");
    assert!(
        find_el(t_dev, "vard-env-warning-bar").is_none(),
        "top warning bar must NOT appear while dev Pane is focused"
    );
    let r_dev = assert_within_window(t_dev, "pane-1-frame");
    let r_prod = assert_within_window(t_dev, "pane-6-frame");
    let r_staging = assert_within_window(t_dev, "pane-7-frame");
    assert!(
        r_dev[0] + r_dev[2] <= r_prod[0] + 1.0,
        "dev Pane must sit left of prod Pane: dev={r_dev:?}, prod={r_prod:?}"
    );
    assert!(
        r_prod[1] + r_prod[3] <= r_staging[1] + 1.0,
        "prod Pane must sit above staging Pane: prod={r_prod:?}, staging={r_staging:?}"
    );
    assert!(find_el(t_dev, "t-tab-1").is_some() && find_el(t_dev, "t-tab-5").is_some());

    // 2. After `--script` clicks into `prod-db-01`: red top warning bar & stripe appear ABOVE
    //    workspace bar, cue switches to PROD, all 3 panes remain inside bounds.
    let warn_bar = assert_within_window(t_prod, "vard-env-warning-bar");
    let stripe = assert_within_window(t_prod, "vard-env-warning-stripe");
    let ws_bar = assert_within_window(t_prod, "vard-workspace-bar");
    assert!(
        stripe[1] + stripe[3] <= ws_bar[1] + 1.0,
        "prod stripe must render above workspace bar: stripe={stripe:?}, ws={ws_bar:?}"
    );
    assert!(
        warn_bar[1] >= ws_bar[1] + ws_bar[3] - 1.0,
        "warning caution strip must render immediately below workspace bar: warn={warn_bar:?}, ws={ws_bar:?}"
    );
    assert!(
        stripe[3] >= 2.0,
        "prod stripe should be ~2.5pt tall, got {stripe:?}"
    );
    assert!(
        tree_contains_text(t_prod, "生产环境聚焦中") && tree_contains_text(t_prod, "prod-db-01"),
        "prod warning bar must display 生产环境聚焦中 and prod-db-01"
    );
    assert_within_window(t_prod, "pane-1-frame");
    assert_within_window(t_prod, "pane-6-frame");
    assert_within_window(t_prod, "pane-7-frame");

    // Captured PNG frame (`res.tree`) matches `mark:focused_prod`.
    assert!(find_el(&res.tree, "vard-env-warning-bar").is_some());

    // 3. After `--script` clicks back to `dev-app-01`: warning bar clears immediately!
    assert!(
        find_el(t_back_dev, "vard-env-warning-bar").is_none(),
        "returning focus to dev Pane must clear prod warning bar"
    );
    assert_within_window(t_back_dev, "pane-1-frame");
}

#[test]
fn v1_headless_path2_cmdk_quick_connect_fuzzy_search_and_pill_filtering() {
    let res = run_headless_scene(
        "cmdk-quick-connect",
        "02-cmdk-quick-connect.script",
        "02-cmdk-quick-connect.png",
        "mark:filtered_prod_jump",
        &[
            "mark:before_cmdk",
            "mark:cmdk_open",
            "mark:filtered_prod_jump",
            "mark:closed",
        ],
    );
    assert!(res.snap_path.is_file());

    let t_before = &res.trees_at[0];
    let t_open = &res.trees_at[1];
    let t_filtered = &res.trees_at[2];
    let t_closed = &res.trees_at[3];

    // Before Cmd/Ctrl+K: Quick Connect closed, Sidebar rendered within bounds.
    assert!(find_el(t_before, "quick-connect-panel").is_none());
    assert_within_window(t_before, "host-explorer-sidebar");

    // After Cmd/Ctrl+K: panel, query input, `#prod` & `@jump` pills, and PopupList items mount within bounds.
    assert_within_window(t_open, "quick-connect-panel");
    assert_within_window(t_open, "quick-connect-query");
    assert_within_window(t_open, "quick-connect-pill-prod");
    assert_within_window(t_open, "quick-connect-pill-jump");
    let open_options = find_el_prefix(t_open, "quick-connect-list-option-");
    assert_eq!(
        open_options.len(),
        6,
        "expected all 6 seeded Vault hosts in unfiltered Cmd/Ctrl+K list, got {}",
        open_options.len()
    );

    // After clicking `#prod` and `@jump`: panel remains strictly within bounds and narrows
    // PopupList options to ONLY the 2 `#prod` + `@jump` hosts!
    assert_within_window(t_filtered, "quick-connect-panel");
    assert_within_window(t_filtered, "quick-connect-pill-prod");
    assert_within_window(t_filtered, "quick-connect-pill-jump");
    let filtered_options = find_el_prefix(t_filtered, "quick-connect-list-option-");
    assert_eq!(
        filtered_options.len(),
        2,
        "expected #prod + @jump pills to narrow Quick Connect options to 2 hosts, got {}",
        filtered_options.len()
    );
    let filtered_labels: Vec<&str> = filtered_options
        .iter()
        .filter_map(|el| el["label"].as_str())
        .collect();
    assert!(
        filtered_labels.contains(&"prod-db-eu") && filtered_labels.contains(&"prod-api-eu"),
        "expected prod-db-eu and prod-api-eu in filtered Quick Connect options, got {filtered_labels:?}"
    );
    assert!(
        !filtered_labels.contains(&"prod-web-us"),
        "non-jump prod host must be excluded from filtered Quick Connect options"
    );

    // After Escape: Quick Connect closes cleanly.
    assert!(
        find_el(t_closed, "quick-connect-panel").is_none(),
        "Escape must close Quick Connect panel"
    );
}

#[test]
fn v1_headless_path3_sftp_safe_edit_diff_preview_and_conflict_dialog() {
    // 3a. Normal pre-upload DiffView modal (Unified -> Split toggle -> Cancel).
    let preview = run_headless_scene(
        "sftp-diff-preview",
        "03a-sftp-diff-preview.script",
        "03a-sftp-diff-preview.png",
        "mark:diff_split",
        &["mark:diff_unified", "mark:diff_split", "mark:diff_closed"],
    );
    assert!(preview.snap_path.is_file());

    let t_unified = &preview.trees_at[0];
    let t_split = &preview.trees_at[1];
    let t_closed = &preview.trees_at[2];

    for tree in [t_unified, t_split] {
        assert_within_window(tree, "vard-sftp-panel");
        assert_within_window(tree, "vard-sftp-edit-banner");
        assert_within_window(tree, "vard-sftp-diff-dialog");
        assert_within_window(tree, "vard-sftp-diff-view");
        assert_within_window(tree, "vard-sftp-diff-mode-btn");
        assert_within_window(tree, "vard-sftp-diff-confirm-btn");
        assert_within_window(tree, "vard-sftp-diff-cancel-btn");
        assert_within_window(tree, "vard-sftp-diff-close-session-btn");
        assert!(
            find_el(tree, "vard-sftp-diff-conflict-banner").is_none(),
            "normal DiffView preview must NOT show conflict banner"
        );
    }
    assert!(
        find_el(t_closed, "vard-sftp-diff-dialog").is_none(),
        "clicking Cancel must dismiss pre-upload DiffView modal"
    );

    // 3b. Remote conflict warning dialog (Conflict banner + Reload Remote + Force Overwrite, no Confirm Upload).
    let conflict = run_headless_scene(
        "sftp-diff-conflict",
        "03b-sftp-diff-conflict.script",
        "03b-sftp-diff-conflict.png",
        "mark:conflict_split",
        &[
            "mark:conflict_open",
            "mark:conflict_split",
            "mark:conflict_closed",
        ],
    );
    assert!(conflict.snap_path.is_file());

    let c_open = &conflict.trees_at[0];
    let c_split = &conflict.trees_at[1];
    let c_closed = &conflict.trees_at[2];

    for tree in [c_open, c_split] {
        assert_within_window(tree, "vard-sftp-panel");
        assert_within_window(tree, "vard-sftp-diff-dialog");
        assert_within_window(tree, "vard-sftp-diff-conflict-banner");
        assert_within_window(tree, "vard-sftp-diff-view");
        assert_within_window(tree, "vard-sftp-diff-reload-btn");
        assert_within_window(tree, "vard-sftp-diff-force-btn");
        assert_within_window(tree, "vard-sftp-diff-cancel-btn");
        assert_within_window(tree, "vard-sftp-diff-close-session-btn");
        assert!(
            find_el(tree, "vard-sftp-diff-confirm-btn").is_none(),
            "conflict modal must replace normal Confirm Upload with Reload Remote / Force Overwrite"
        );
    }
    assert!(
        find_el(c_closed, "vard-sftp-diff-dialog").is_none(),
        "clicking Cancel must dismiss conflict DiffView modal"
    );
}

#[test]
fn v1_headless_path4a_auth_challenge_tofu_and_host_key_mismatch_dialogs() {
    // 4a. Host Key TOFU prompt renders within bounds and closes on Escape.
    let tofu = run_headless_scene(
        "auth-host-key-tofu",
        "04a-auth-host-key-tofu.script",
        "04a-auth-host-key-tofu.png",
        "mark:tofu_open",
        &["mark:tofu_open", "mark:tofu_closed"],
    );
    assert!(tofu.snap_path.is_file());
    let t_open = &tofu.trees_at[0];
    let t_closed = &tofu.trees_at[1];
    assert_within_window(t_open, "auth-challenge-dialog");
    assert!(
        tree_contains_text(t_open, "SHA256:9xK2vTofuFingerprintProdBastion01"),
        "TOFU dialog must render the host SHA-256 fingerprint"
    );
    assert!(
        find_el(t_closed, "auth-challenge-dialog").is_none(),
        "Escape must safely reject and close TOFU dialog"
    );

    // 4b. HostKeyMismatch hard-block alert renders crisp red mismatch banner within bounds at
    //     full opacity, and Enter triggers the safe Disconnect (Reject) default rather than override.
    let mismatch = run_headless_scene(
        "auth-host-key-mismatch",
        "04b-auth-host-key-mismatch.script",
        "04b-auth-host-key-mismatch.png",
        "mark:mismatch_open",
        &["mark:mismatch_open", "mark:mismatch_closed"],
    );
    assert!(mismatch.snap_path.is_file());
    let m_open = &mismatch.trees_at[0];
    let m_closed = &mismatch.trees_at[1];
    assert_within_window(m_open, "auth-challenge-dialog");
    assert_within_window(m_open, "auth-mismatch-banner");
    let dialog_el = find_el(m_open, "auth-challenge-dialog").expect("auth dialog element");
    assert_eq!(
        dialog_el["inert"].as_bool(),
        Some(false),
        "HostKeyMismatch dialog must be active (not inert) when captured"
    );
    assert!(
        tree_contains_text(m_open, "远端主机指纹已发生变化") && tree_contains_text(m_open, "MITM"),
        "HostKeyMismatch dialog must display prominent MITM warning banner"
    );
    assert!(
        find_el(m_closed, "auth-challenge-dialog").is_none(),
        "Enter on HostKeyMismatch must safely disconnect and close dialog (never override)"
    );
}

#[test]
fn v1_headless_path4b_danger_guard_primary_tmux_paste_and_broadcast_blocking() {
    // 4c. Primary screen high-risk command (`rm -rf /`): Enter triggers Danger Guard modal,
    //     double-Enter does NOT auto-confirm, Cancel closes cleanly.
    let primary = run_headless_scene(
        "danger-guard-primary-enter",
        "04c-danger-guard-primary-enter.script",
        "04c-danger-guard-primary-enter.png",
        "mark:still_blocked_after_double_enter",
        &[
            "mark:before_enter",
            "mark:blocked_primary",
            "mark:still_blocked_after_double_enter",
            "mark:cancelled",
        ],
    );
    assert!(primary.snap_path.is_file());
    assert!(find_el(&primary.trees_at[0], "danger-guard-dialog").is_none());
    for tree in [&primary.trees_at[1], &primary.trees_at[2]] {
        assert_within_window(tree, "danger-guard-dialog");
        assert_within_window(tree, "danger-guard-command-preview");
        assert_within_window(tree, "danger-guard-targets");
        assert_within_window(tree, "danger-guard-cancel-btn");
        assert_within_window(tree, "danger-guard-confirm-btn");
        assert!(tree_contains_text(tree, "rm -rf /"));
    }
    assert!(
        find_el(&primary.trees_at[3], "danger-guard-dialog").is_none(),
        "clicking Cancel must dismiss primary-screen Danger Guard dialog"
    );

    // 4d. Alternate Screen (`tmux`) paste of high-risk command is ALWAYS blocked by Danger Guard.
    let tmux_paste = run_headless_scene(
        "danger-guard-tmux-paste",
        "04d-danger-guard-tmux-paste.script",
        "04d-danger-guard-tmux-paste.png",
        "mark:blocked_tmux_paste",
        &[
            "mark:before_paste",
            "mark:blocked_tmux_paste",
            "mark:cancelled",
        ],
    );
    assert!(tmux_paste.snap_path.is_file());
    assert!(find_el(&tmux_paste.trees_at[0], "danger-guard-dialog").is_none());
    let p_blocked = &tmux_paste.trees_at[1];
    assert_within_window(p_blocked, "danger-guard-dialog");
    assert_within_window(p_blocked, "danger-guard-command-preview");
    assert_within_window(p_blocked, "danger-guard-cancel-btn");
    assert_within_window(p_blocked, "danger-guard-confirm-btn");
    assert!(
        tree_contains_text(p_blocked, "rm -rf /var/lib/postgresql"),
        "tmux paste Danger Guard dialog must preview the pasted destructive command"
    );
    assert!(
        find_el(&tmux_paste.trees_at[2], "danger-guard-dialog").is_none(),
        "Escape must cancel tmux paste Danger Guard dialog"
    );

    // 4e. Multi-Pane Snippet broadcast across `dev` + `prod` atomically blocks and lists BOTH
    //     affected Panes (highlighting `prod`), traps Enter, and cancels safely.
    let broadcast = run_headless_scene(
        "danger-guard-broadcast",
        "04e-danger-guard-broadcast.script",
        "04e-danger-guard-broadcast.png",
        "mark:still_blocked_after_enter",
        &[
            "mark:blocked_broadcast",
            "mark:still_blocked_after_enter",
            "mark:cancelled",
        ],
    );
    assert!(broadcast.snap_path.is_file());
    for tree in [&broadcast.trees_at[0], &broadcast.trees_at[1]] {
        assert_within_window(tree, "danger-guard-dialog");
        assert_within_window(tree, "danger-guard-command-preview");
        assert_within_window(tree, "danger-guard-targets");
        assert_within_window(tree, "danger-guard-target-1");
        assert_within_window(tree, "danger-guard-target-2");
        assert_within_window(tree, "danger-guard-cancel-btn");
        assert_within_window(tree, "danger-guard-confirm-btn");
        assert!(tree_contains_text(tree, "dev-api-01"));
        assert!(tree_contains_text(tree, "prod-db-01"));
    }
    assert!(
        find_el(&broadcast.trees_at[2], "danger-guard-dialog").is_none(),
        "clicking Cancel must dismiss multi-pane broadcast Danger Guard dialog"
    );
}

#[test]
fn v1_headless_path5_reconnecting_banner_and_recovery_status() {
    let res = run_headless_scene(
        "reconnecting-banner",
        "05-reconnecting-banner.script",
        "05-reconnecting-banner.png",
        "mark:reconnecting_banner",
        &["mark:reconnecting_banner", "mark:after_manual_retry"],
    );
    assert!(res.snap_path.is_file());

    for tree in [&res.trees_at[0], &res.trees_at[1]] {
        let banner = assert_within_window(tree, "pane-status-banner");
        let retry_btn = assert_within_window(tree, "vard-reconnect-now-btn");
        let ws_bar = assert_within_window(tree, "vard-workspace-bar");
        assert!(
            banner[1] >= ws_bar[1] + ws_bar[3] - 1.0,
            "reconnecting banner must sit cleanly below workspace bar: banner={banner:?}, ws={ws_bar:?}"
        );
        assert!(
            retry_btn[0] >= banner[0] - 1.0
                && retry_btn[0] + retry_btn[2] <= banner[0] + banner[2] + 1.0,
            "Reconnect Now button must sit inside status banner: btn={retry_btn:?}, banner={banner:?}"
        );
        assert!(
            tree_contains_text(tree, "正在自动重连（第 2 次尝试）"),
            "reconnecting banner must show reconnect attempt counter"
        );
        assert!(
            tree_contains_text(tree, "立即重连"),
            "reconnecting banner must expose manual 立即重连 button"
        );
        assert!(
            tree_contains_text(tree, "PRESERVED-SCROLLBACK-HISTORY"),
            "reconnecting pane must preserve prior VT scrollback content"
        );
        assert_within_window(tree, "pane-1-frame");
    }
}
