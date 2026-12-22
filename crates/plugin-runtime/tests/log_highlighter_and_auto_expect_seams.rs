use std::time::{Duration, Instant};

use app_kernel::{Environment, HostId, PaneId};
use plugin_runtime::{
    AutoExpectContext, AutoExpectDecision, AutoExpectRateLimitConfig, AutoExpectStage,
    PaneHighlightCache, PluginError, PluginRuntime, PluginRuntimeConfig,
};
use vt_core::{Cell, CellWidth, RenderSnapshot, ViewportGrid, ViewportRow};

fn make_row(text: &str, cols: usize) -> ViewportRow {
    let mut cells = Vec::with_capacity(cols);
    for ch in text.chars() {
        let is_wide = !ch.is_ascii() && (ch as u32) >= 0x2E80;
        if is_wide {
            if cells.len() + 2 > cols {
                break;
            }
            cells.push(Cell {
                text: ch.to_string(),
                width: CellWidth::Wide,
                ..Cell::default()
            });
            cells.push(Cell {
                text: String::new(),
                width: CellWidth::WideTail,
                ..Cell::default()
            });
        } else {
            if cells.len() >= cols {
                break;
            }
            cells.push(Cell {
                text: ch.to_string(),
                width: CellWidth::Narrow,
                ..Cell::default()
            });
        }
    }
    while cells.len() < cols {
        cells.push(Cell::default());
    }
    ViewportRow {
        cells,
        wrapped: false,
    }
}

fn make_snapshot(
    cols: u16,
    rows: &[&str],
    dirty_rows: Vec<bool>,
    viewport_offset: usize,
    scrollback_len: usize,
) -> RenderSnapshot {
    let grid_rows = rows
        .iter()
        .map(|line| make_row(line, usize::from(cols)))
        .collect();
    RenderSnapshot {
        cols,
        rows: rows.len() as u16,
        viewport_offset,
        scrollback_len,
        dirty_rows,
        grid: ViewportGrid {
            rows: grid_rows,
            ..ViewportGrid::default()
        },
        ..RenderSnapshot::default()
    }
}

fn expect_ctx(stage: AutoExpectStage, line: &str) -> AutoExpectContext {
    AutoExpectContext {
        pane_id: PaneId(1),
        host_id: HostId(42),
        host_label: "bastion-prod-01".to_owned(),
        environment: Environment::Prod,
        stage,
        line: line.to_owned(),
        totp_code: None,
    }
}

#[test]
fn default_log_highlighter_matches_severities_ipv4_http_status_and_exceptions_with_exact_columns() {
    let mut rt = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot default runtime");

    // 1. ERROR + IPv4 + HTTP 503 status code
    let row0 = make_row(
        "2026-01-01 ERROR 10.24.0.15 HTTP/1.1 503 Service Unavailable",
        80,
    );
    let spans0 = rt
        .highlight_viewport_row(&row0)
        .expect("highlight error row");
    assert!(
        spans0
            .iter()
            .any(|s| s.kind == "error" && s.start_col == 11 && s.end_col == 16 && s.bold),
        "expected ERROR span [11..16), got {spans0:?}"
    );
    assert!(
        spans0
            .iter()
            .any(|s| s.kind == "ipv4" && s.start_col == 17 && s.end_col == 27),
        "expected IPv4 span [17..27), got {spans0:?}"
    );
    assert!(
        spans0
            .iter()
            .any(|s| s.kind == "http_5xx" && s.start_col == 37 && s.end_col == 40),
        "expected HTTP 503 span [37..40), got {spans0:?}"
    );

    // 2. WARN + HTTP 404 + Exception keyword
    let row1 = make_row(
        "WARN status=404 NullPointerException at handler.java:42",
        80,
    );
    let spans1 = rt
        .highlight_viewport_row(&row1)
        .expect("highlight warn/exception row");
    assert!(
        spans1
            .iter()
            .any(|s| s.kind == "warn" && s.start_col == 0 && s.end_col == 4),
        "expected WARN span [0..4), got {spans1:?}"
    );
    assert!(
        spans1
            .iter()
            .any(|s| s.kind == "http_4xx" && s.start_col == 12 && s.end_col == 15),
        "expected HTTP 404 span [12..15), got {spans1:?}"
    );
    assert!(
        spans1
            .iter()
            .any(|s| s.kind == "exception" && s.start_col == 16 && s.end_col == 36),
        "expected NullPointerException span [16..36), got {spans1:?}"
    );

    // 3. INFO + FATAL + PANIC
    let row2 = make_row("INFO worker ready; FATAL PANIC", 60);
    let spans2 = rt
        .highlight_viewport_row(&row2)
        .expect("highlight info/fatal");
    assert!(
        spans2
            .iter()
            .any(|s| s.kind == "info" && s.start_col == 0 && s.end_col == 4)
    );
    assert!(
        spans2
            .iter()
            .any(|s| s.kind == "error" && s.start_col == 19 && s.end_col == 24)
    );
    assert!(
        spans2
            .iter()
            .any(|s| s.kind == "error" && s.start_col == 25 && s.end_col == 30)
    );

    // 4. CJK wide characters preceding ERROR must map to exact viewport cell columns ("日志 " = 5 cols).
    let cjk_row = make_row("日志 ERROR 192.168.1.1", 40);
    let cjk_spans = rt
        .highlight_viewport_row(&cjk_row)
        .expect("highlight cjk row");
    assert!(
        cjk_spans
            .iter()
            .any(|s| s.kind == "error" && s.start_col == 5 && s.end_col == 10),
        "CJK prefix (2 wide chars = 4 cols + 1 space = col 5) must align ERROR to [5..10), got {cjk_spans:?}"
    );
    assert!(
        cjk_spans
            .iter()
            .any(|s| s.kind == "ipv4" && s.start_col == 11 && s.end_col == 22),
        "expected IPv4 aligned to [11..22), got {cjk_spans:?}"
    );

    // 5. Plain benign row returns empty spans.
    let plain_row = make_row("hello world 12345", 40);
    assert!(
        rt.highlight_viewport_row(&plain_row)
            .expect("plain row")
            .is_empty()
    );
}

#[test]
fn log_highlighter_aborts_infinite_loop_within_bounded_steps_and_hot_reloads_off_ui_thread() {
    let temp = tempfile::tempdir().expect("temp plugins dir");
    let hl_dir = temp.path().join("log-highlighter");
    std::fs::create_dir_all(&hl_dir).expect("create log-highlighter dir");
    let entry = hl_dir.join("index.js");

    std::fs::write(
        &entry,
        r#"
module.exports = {
  highlightRow(ctx) {
    const idx = ctx.text.indexOf("ALPHA");
    if (idx >= 0) {
      return [{ startCol: idx, endCol: idx + 5, fg: [255, 0, 0], bold: true, kind: "alpha" }];
    }
    return [];
  },
};
"#,
    )
    .expect("write initial highlighter");

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: true,
        hot_reload_poll_interval: Duration::from_millis(20),
        max_steps: 25_000,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot hot runtime");

    let row = make_row("msg ALPHA BETA", 40);
    let spans = rt.highlight_viewport_row(&row).expect("initial highlight");
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].kind, "alpha");

    // Infinite loop inside highlightRow must abort cleanly within bounded steps.
    rt.reload_log_highlighter_source("module.exports = { highlightRow() { while (true) {} } };")
        .expect("load syntax-valid runaway highlighter");
    let started = Instant::now();
    let err = rt
        .highlight_viewport_row(&row)
        .expect_err("infinite loop must abort on step budget");
    assert!(matches!(err, PluginError::ExecutionBudgetExceeded(_)));
    assert!(started.elapsed() < Duration::from_millis(500));

    // Hot-reload on disk replaces runaway script with BETA rule off UI thread!
    std::fs::write(
        &entry,
        r#"
module.exports = {
  highlightRow(ctx) {
    const idx = ctx.text.indexOf("BETA");
    if (idx >= 0) {
      return [{ startCol: idx, endCol: idx + 4, fg: [0, 255, 128], bold: true, kind: "beta" }];
    }
    return [];
  },
};
"#,
    )
    .expect("write hot-reloaded highlighter");

    let prev_gen = rt.log_highlighter_generation();
    let deadline = Instant::now() + Duration::from_secs(3);
    while rt.log_highlighter_generation() == prev_gen {
        let _ = rt.ingest_hot_reloads();
        assert!(
            Instant::now() < deadline,
            "timed out waiting for log-highlighter hot reload"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let spans_after = rt
        .highlight_viewport_row(&row)
        .expect("post-reload highlight");
    assert_eq!(spans_after.len(), 1);
    assert_eq!(spans_after[0].kind, "beta");
    assert_eq!(spans_after[0].start_col, 10);
    assert_eq!(spans_after[0].end_col, 14);
}

#[test]
fn pane_highlight_cache_hits_100_percent_on_clean_frames_evaluates_only_dirty_rows_and_invalidates_on_scroll_resize_and_hot_reload()
 {
    let mut rt = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot default runtime");
    let mut cache = PaneHighlightCache::default();

    // 1. Initial frame (3 rows): cache cold -> 1 invalidation, 3 evals.
    let snap1 = make_snapshot(
        60,
        &[
            "ERROR initial failure 10.0.0.1",
            "INFO system ok",
            "plain line",
        ],
        vec![true, true, true],
        0,
        10,
    );
    assert!(cache.update(&mut rt, &snap1));
    assert_eq!(cache.stats().invalidations, 1);
    assert_eq!(cache.stats().eval_count, 3);
    assert_eq!(cache.stats().cache_hits, 0);
    assert!(!cache.row_spans(0).is_empty());
    assert!(!cache.row_spans(1).is_empty());
    assert!(cache.row_spans(2).is_empty());

    // 2. Clean frame (zero dirty rows, same geometry & plugin generation): 100% cache hit, ZERO evals!
    let snap2 = make_snapshot(
        60,
        &[
            "ERROR initial failure 10.0.0.1",
            "INFO system ok",
            "plain line",
        ],
        vec![false, false, false],
        0,
        10,
    );
    assert!(!cache.update(&mut rt, &snap2));
    assert_eq!(
        cache.stats().eval_count,
        3,
        "clean frame must perform ZERO re-evaluations"
    );
    assert_eq!(
        cache.stats().cache_hits,
        3,
        "clean frame must record 100% cache hits"
    );
    assert_eq!(cache.stats().invalidations, 1);

    // 3. Single dirty row (only row 2 changed): strictly 1 eval, rows 0 & 1 served from cache!
    let snap3 = make_snapshot(
        60,
        &[
            "ERROR initial failure 10.0.0.1",
            "INFO system ok",
            "WARN timeout from 10.0.0.9",
        ],
        vec![false, false, true],
        0,
        10,
    );
    assert!(cache.update(&mut rt, &snap3));
    assert_eq!(
        cache.stats().eval_count,
        4,
        "only 1 dirty row must be evaluated"
    );
    assert_eq!(
        cache.stats().cache_hits,
        5,
        "2 untouched rows must be cache hits"
    );
    assert_eq!(cache.stats().invalidations, 1);
    assert!(cache.row_spans(2).iter().any(|s| s.kind == "warn"));
    assert!(cache.row_spans(2).iter().any(|s| s.kind == "ipv4"));

    // 4. Scroll (viewport_offset changes) -> full cache invalidation even if dirty_rows are false!
    let snap_scroll = make_snapshot(
        60,
        &["FATAL disk full", "INFO scrolled", "plain scrolled"],
        vec![false, false, false],
        4,
        10,
    );
    assert!(cache.update(&mut rt, &snap_scroll));
    assert_eq!(cache.stats().invalidations, 2);
    assert_eq!(cache.stats().eval_count, 7);
    assert!(cache.row_spans(0).iter().any(|s| s.kind == "error"));

    // 5. Resize (cols changes 60 -> 80) -> full cache invalidation!
    let snap_resize = make_snapshot(
        80,
        &["FATAL disk full", "INFO scrolled", "plain scrolled"],
        vec![false, false, false],
        4,
        10,
    );
    assert!(cache.update(&mut rt, &snap_resize));
    assert_eq!(cache.stats().invalidations, 3);
    assert_eq!(cache.stats().eval_count, 10);

    // 6. Hot-reload log-highlighter -> plugin generation increments -> full cache invalidation!
    rt.reload_log_highlighter_source(
        r#"
module.exports = {
  highlightRow(ctx) {
    const i = ctx.text.indexOf("scrolled");
    return i >= 0 ? [{ startCol: i, endCol: i + 8, fg: [100, 200, 255], bold: true, kind: "custom_hot" }] : [];
  },
};
"#,
    )
    .expect("reload log-highlighter");
    assert!(cache.update(&mut rt, &snap_resize));
    assert_eq!(cache.stats().invalidations, 4);
    assert_eq!(cache.stats().eval_count, 13);
    assert!(cache.row_spans(1).iter().any(|s| s.kind == "custom_hot"));
}

#[test]
fn auto_expect_matches_bastion_prompts_stays_inactive_by_default_rate_limits_loops_and_aborts_infinite_loop()
 {
    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        max_steps: 25_000,
        auto_expect_rate_limit: AutoExpectRateLimitConfig {
            rule_cooldown_secs: 1.0,
            window_secs: 10.0,
            max_fires_per_window: 2,
            max_pane_fires_per_window: 4,
        },
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    // 1. Inactive stage (normal logged-in shell without explicit host binding) MUST NEVER fire!
    let inactive = rt
        .evaluate_auto_expect(
            &expect_ctx(AutoExpectStage::Inactive, "Select bastion host [1-3]:"),
            1.0,
        )
        .expect("inactive eval");
    assert_eq!(inactive, AutoExpectDecision::NoMatch);

    // 2. Bastion interaction stage matches bastion host menu prompt.
    let first = rt
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BastionInteraction,
                "Select bastion host [1-3]:",
            ),
            1.0,
        )
        .expect("bastion prompt eval");
    match first {
        AutoExpectDecision::Send {
            rule_id,
            response,
            summary,
        } => {
            assert_eq!(rule_id, "bastion-host-menu");
            assert_eq!(response, "1\r");
            assert!(!summary.is_empty());
        }
        other => panic!("expected AutoExpectDecision::Send, got {other:?}"),
    }

    // 3. Rapid repeated identical prompt (e.g. remote echo loop at t=1.1s < 1.0s cooldown) -> RateLimited!
    let rapid = rt
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BastionInteraction,
                "Select bastion host [1-3]:",
            ),
            1.1,
        )
        .expect("rapid repeat eval");
    assert!(
        matches!(rapid, AutoExpectDecision::RateLimited { ref rule_id, .. } if rule_id == "bastion-host-menu"),
        "rapid repeated prompt must be rate-limited, got {rapid:?}"
    );

    // 4. After cooldown (t=2.5s), 2nd fire succeeds; 3rd fire inside 10s window exceeds max_fires_per_window (2) -> RateLimited!
    let second = rt
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BastionInteraction,
                "Select bastion host [1-3]:",
            ),
            2.5,
        )
        .expect("second fire after cooldown");
    assert!(matches!(second, AutoExpectDecision::Send { .. }));

    let third = rt
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BastionInteraction,
                "Select bastion host [1-3]:",
            ),
            4.0,
        )
        .expect("third fire exceeds sliding window");
    assert!(
        matches!(third, AutoExpectDecision::RateLimited { .. }),
        "exceeding sliding window max fires must rate-limit, got {third:?}"
    );

    // 5. Security Red Line #7/#6: Unknown OpenSSH host key prompt MUST NEVER be auto-accepted!
    let host_key_prompt = rt
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BoundHost,
                "Are you sure you want to continue connecting (yes/no/[fingerprint])?",
            ),
            5.0,
        )
        .expect("host key prompt eval");
    assert_eq!(
        host_key_prompt,
        AutoExpectDecision::NoMatch,
        "default auto-expect MUST NEVER auto-answer yes to unknown OpenSSH host key prompts"
    );

    // Safe bastion prompts (press-enter, 2FA method, and TOTP verification code) match cleanly.
    let press_enter = rt
        .evaluate_auto_expect(
            &expect_ctx(AutoExpectStage::BoundHost, "Press Enter to continue"),
            5.0,
        )
        .expect("press enter eval");
    assert!(matches!(
        press_enter,
        AutoExpectDecision::Send { ref rule_id, ref response, .. }
            if rule_id == "bastion-press-enter" && response == "\r"
    ));

    let method = rt
        .evaluate_auto_expect(
            &expect_ctx(AutoExpectStage::BastionInteraction, "Choose a 2FA method:"),
            5.05,
        )
        .expect("2fa method eval");
    assert!(matches!(
        method,
        AutoExpectDecision::Send { ref rule_id, ref response, .. }
            if rule_id == "bastion-2fa-method" && response == "1\r"
    ));

    let mut totp_ctx = expect_ctx(
        AutoExpectStage::BastionInteraction,
        "Enter verification code:",
    );
    totp_ctx.totp_code = Some("123456".to_owned());
    let totp = rt
        .evaluate_auto_expect(&totp_ctx, 15.1)
        .expect("verification code eval");
    assert!(matches!(
        totp,
        AutoExpectDecision::Send { ref response, .. } if response == "123456\r"
    ));

    // 6. Infinite loop inside auto-expect script aborts cleanly within bounded steps!
    rt.reload_auto_expect_source("module.exports = { matchOutputLine() { while (true) {} } };")
        .expect("load syntax-valid runaway auto-expect");
    let started = Instant::now();
    let err = rt
        .evaluate_auto_expect(
            &expect_ctx(AutoExpectStage::BastionInteraction, "Select bastion host:"),
            20.0,
        )
        .expect_err("infinite loop must abort on step budget");
    assert!(matches!(err, PluginError::ExecutionBudgetExceeded(_)));
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[test]
fn auto_expect_hot_reloads_off_ui_thread_with_failsafe_retention() {
    let temp = tempfile::tempdir().expect("temp plugins dir");
    let ae_dir = temp.path().join("auto-expect");
    std::fs::create_dir_all(&ae_dir).expect("create auto-expect dir");
    let entry = ae_dir.join("index.js");

    std::fs::write(
        &entry,
        r#"
module.exports = {
  matchOutputLine(ctx) {
    if (ctx.line.includes("Pick region:")) {
      return { action: "send", ruleId: "region-v1", response: "us-east\r", summary: "Selected us-east" };
    }
    return { action: "none" };
  },
};
"#,
    )
    .expect("write initial auto-expect");

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: true,
        hot_reload_poll_interval: Duration::from_millis(20),
        ..PluginRuntimeConfig::default()
    })
    .expect("boot hot runtime");

    let d1 = rt
        .evaluate_auto_expect(&expect_ctx(AutoExpectStage::BoundHost, "Pick region:"), 1.0)
        .expect("initial eval");
    assert!(matches!(
        d1,
        AutoExpectDecision::Send { ref rule_id, ref response, .. }
            if rule_id == "region-v1" && response == "us-east\r"
    ));

    // Hot-reload to v2 on disk.
    std::fs::write(
        &entry,
        r#"
module.exports = {
  matchOutputLine(ctx) {
    if (ctx.line.includes("Pick region:")) {
      return { action: "send", ruleId: "region-v2", response: "eu-west\r", summary: "Selected eu-west" };
    }
    return { action: "none" };
  },
};
"#,
    )
    .expect("write updated auto-expect");

    let deadline = Instant::now() + Duration::from_secs(3);
    while rt.auto_expect_generation() == 0 {
        let _ = rt.ingest_hot_reloads();
        assert!(
            Instant::now() < deadline,
            "timed out waiting for auto-expect hot reload"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let d2 = rt
        .evaluate_auto_expect(&expect_ctx(AutoExpectStage::BoundHost, "Pick region:"), 3.0)
        .expect("post-reload eval");
    assert!(matches!(
        d2,
        AutoExpectDecision::Send { ref rule_id, ref response, .. }
            if rule_id == "region-v2" && response == "eu-west\r"
    ));

    // Broken JS syntax -> fail-safe records error and retains working v2 VM!
    std::fs::write(&entry, "module.exports = {{{").expect("write broken auto-expect");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let _ = rt.ingest_hot_reloads();
        if rt.last_reload_error().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for broken auto-expect error"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(rt.auto_expect_generation(), 1);
    let d3 = rt
        .evaluate_auto_expect(&expect_ctx(AutoExpectStage::BoundHost, "Pick region:"), 6.0)
        .expect("failsafe eval");
    assert!(matches!(
        d3,
        AutoExpectDecision::Send { ref rule_id, .. } if rule_id == "region-v2"
    ));
}
