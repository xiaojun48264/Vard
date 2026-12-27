use std::path::Path;
use std::time::{Duration, Instant};

use app_kernel::{
    CommandBatchSource, CustomLogHighlightRule, DangerSeverity, Environment, HighlightColorPreset,
    HostId, PaneId, PluginSettings, PluginTrustState,
};
use plugin_runtime::{
    AutoExpectContext, AutoExpectDecision, AutoExpectRateLimitConfig, AutoExpectStage,
    DangerCheckContext, DangerGuardVerdict, PaneHighlightCache, PluginRuntime, PluginRuntimeConfig,
    approve_plugin_trust, revoke_plugin_trust, set_trusted_plugin_enabled,
};
use vt_core::{Cell, CellWidth, RenderSnapshot, Rgb, ViewportGrid, ViewportRow};

fn write_plugin(root: &Path, dir_name: &str, manifest_json: &str, script: &str) {
    let dir = root.join(dir_name);
    std::fs::create_dir_all(&dir).expect("create plugin dir");
    std::fs::write(dir.join("plugin.json"), manifest_json).expect("write plugin.json");
    std::fs::write(dir.join("index.js"), script).expect("write index.js");
}

fn wait_for_ingest<F>(rt: &mut PluginRuntime, mut predicate: F)
where
    F: FnMut(&PluginRuntime) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let _ = rt.ingest_hot_reloads();
        if predicate(rt) {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let _ = rt.ingest_hot_reloads();
    assert!(
        predicate(rt),
        "timed out waiting for plugin discovery/ingest; status={:?}",
        rt.status_projection()
    );
}

fn approve_all_discovered(rt: &mut PluginRuntime, settings: &mut PluginSettings) {
    let items: Vec<_> = rt
        .discovered_plugins()
        .iter()
        .filter_map(|p| Some((p.manifest.clone()?, p.sha256.clone()?)))
        .collect();
    for (manifest, sha256) in items {
        approve_plugin_trust(settings, &manifest, &sha256);
    }
    rt.apply_settings(settings.clone());
}

fn danger_ctx(command_line: &str) -> DangerCheckContext {
    DangerCheckContext {
        command_line: command_line.to_owned(),
        source: CommandBatchSource::TerminalEnter,
        environment: Environment::Prod,
        is_alt_screen: false,
        osc133_passthrough: false,
        strict_prod_mode: false,
    }
}

#[test]
fn danger_guard_pipeline_enforces_builtin_floor_escalates_severity_and_orders_plugins_deterministically()
 {
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // Plugin A (priority 10): explicitly tries to ALLOW everything (must NEVER bypass built-in!)
    // and blocks `deploy-prod` with Medium severity.
    write_plugin(
        temp.path(),
        "guard-alpha",
        r#"{
            "id": "guard-alpha",
            "name": "Guard Alpha",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard"],
            "priority": 10
        }"#,
        r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.commandLine.includes("deploy-prod")) {
      return { action: "block", ruleId: "alpha-deploy", severity: "medium", reason: "Alpha freeze", matchedText: "deploy-prod" };
    }
    return { action: "allow" };
  },
};
"#,
    );

    // Plugin B (priority 20): escalates `/tmp/scratch` (built-in High -> Critical) and also blocks `deploy-prod` with Critical.
    write_plugin(
        temp.path(),
        "guard-beta",
        r#"{
            "id": "guard-beta",
            "name": "Guard Beta",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard"],
            "priority": 20
        }"#,
        r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.commandLine.includes("/tmp/scratch")) {
      return { action: "block", ruleId: "beta-scratch-critical", severity: "critical", reason: "Protected scratch mount", matchedText: "/tmp/scratch" };
    }
    if (ctx.commandLine.includes("deploy-prod")) {
      return { action: "block", ruleId: "beta-deploy", severity: "critical", reason: "Beta prod lock", matchedText: "deploy-prod" };
    }
    return { action: "allow" };
  },
};
"#,
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 2);

    // Before trust approval: external plugins MUST NOT run (`deploy-prod` is allowed).
    assert_eq!(
        rt.check_danger(&danger_ctx("deploy-prod --all"))
            .expect("untrusted external plugins must stay silent"),
        DangerGuardVerdict::Allow
    );

    // Approve both external plugins.
    let mut settings = PluginSettings::default();
    approve_all_discovered(&mut rt, &mut settings);
    assert_eq!(
        rt.status_projection()
            .discovered_plugins
            .iter()
            .filter(|p| p.trust_state == PluginTrustState::Trusted && p.runtime_error.is_none())
            .count(),
        2
    );

    // 1. Built-in Critical `rm -rf /` CANNOT be bypassed or downgraded even though guard-alpha returns `allow`.
    match rt
        .check_danger(&danger_ctx("rm -rf /"))
        .expect("built-in floor")
    {
        DangerGuardVerdict::Block {
            rule_id, severity, ..
        } => {
            assert_eq!(severity, DangerSeverity::Critical);
            assert!(rule_id.contains("rm-rf-critical"));
        }
        other => panic!("expected built-in Critical block, got {other:?}"),
    }

    // 2. Built-in High `rm -rf /tmp/scratch` + external Critical `beta-scratch-critical` ->
    //    escalates severity to Critical and aggregates both rule IDs & reasons.
    match rt
        .check_danger(&danger_ctx("rm -rf /tmp/scratch"))
        .expect("escalated block")
    {
        DangerGuardVerdict::Block {
            rule_id,
            severity,
            reason,
            ..
        } => {
            assert_eq!(severity, DangerSeverity::Critical);
            assert!(
                rule_id.contains("rm-rf-general") && rule_id.contains("beta-scratch-critical"),
                "expected aggregated rule IDs, got `{rule_id}`"
            );
            assert!(
                reason.contains("Protected scratch mount"),
                "expected aggregated reason, got `{reason}`"
            );
        }
        other => panic!("expected escalated Critical block, got {other:?}"),
    }

    // 3. Multiple external plugins matching `deploy-prod`: priority 10 (`alpha-deploy`) precedes
    //    priority 20 (`beta-deploy`) and severity escalates to Critical.
    match rt
        .check_danger(&danger_ctx("deploy-prod --now"))
        .expect("multi-plugin block")
    {
        DangerGuardVerdict::Block {
            rule_id,
            severity,
            reason,
            ..
        } => {
            assert_eq!(severity, DangerSeverity::Critical);
            assert_eq!(rule_id, "alpha-deploy, beta-deploy");
            assert_eq!(reason, "Alpha freeze; Beta prod lock");
        }
        other => panic!("expected multi-plugin aggregated block, got {other:?}"),
    }
}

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

fn make_snapshot(cols: u16, rows: &[&str], dirty_rows: Vec<bool>) -> RenderSnapshot {
    let grid_rows = rows
        .iter()
        .map(|line| make_row(line, usize::from(cols)))
        .collect();
    RenderSnapshot {
        cols,
        rows: rows.len() as u16,
        viewport_offset: 0,
        scrollback_len: 0,
        dirty_rows,
        grid: ViewportGrid {
            rows: grid_rows,
            ..ViewportGrid::default()
        },
        ..RenderSnapshot::default()
    }
}

#[test]
fn log_highlighter_pipeline_merges_priority_ordered_plugins_with_cjk_bounds_and_cache_invalidation()
{
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // High-priority plugin (priority 20): highlights "TOKEN" in cyan AND overrides "ERROR" in gold.
    write_plugin(
        temp.path(),
        "hl-priority-high",
        r#"{
            "id": "hl-priority-high",
            "name": "HL Priority High",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["log-highlighter"],
            "priority": 20
        }"#,
        r#"
module.exports = {
  highlightRow(ctx) {
    const out = [];
    const t = ctx.text.indexOf("TOKEN");
    if (t >= 0) {
      out.push({ startCol: t, endCol: t + 5, fg: [10, 200, 250], bold: true, kind: "ext-high-token" });
    }
    const e = ctx.text.indexOf("ERROR");
    if (e >= 0) {
      out.push({ startCol: e, endCol: e + 5, fg: [255, 215, 0], bold: true, kind: "ext-high-error" });
    }
    return out;
  },
};
"#,
    );

    // Lower-priority plugin (priority 150): tries to highlight "TOKEN" (must lose to priority 20)
    // and also highlights non-overlapping "TRACE" (must merge cleanly alongside built-in IPv4).
    write_plugin(
        temp.path(),
        "hl-priority-low",
        r#"{
            "id": "hl-priority-low",
            "name": "HL Priority Low",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["log-highlighter"],
            "priority": 150
        }"#,
        r#"
module.exports = {
  highlightRow(ctx) {
    const out = [];
    const t = ctx.text.indexOf("TOKEN");
    if (t >= 0) {
      out.push({ startCol: t, endCol: t + 5, fg: [1, 2, 3], bold: false, kind: "ext-low-token" });
    }
    const tr = ctx.text.indexOf("TRACE");
    if (tr >= 0) {
      out.push({ startCol: tr, endCol: tr + 5, fg: [180, 120, 255], bold: true, kind: "ext-low-trace" });
    }
    return out;
  },
};
"#,
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 2);

    // "日志 " = 5 cols (2 wide CJK = 4 cols + 1 space)
    // "TOKEN" = [5..10), " " = 10, "ERROR" = [11..16), " " = 16, "10.0.0.8" = [17..25),
    // " " = 25, "TRACE" = [26..31), " " = 31, "CUSTOM" = [32..38)
    let line = "日志 TOKEN ERROR 10.0.0.8 TRACE CUSTOM";
    let row = make_row(line, 64);

    let mut cache = PaneHighlightCache::default();
    let snap = make_snapshot(64, &[line], vec![true]);
    assert!(cache.update(&mut rt, &snap));
    // Untrusted plugins must NOT run yet: only built-in ERROR + IPv4 are highlighted.
    assert!(cache.row_spans(0).iter().any(|s| s.kind == "error"));
    assert!(cache.row_spans(0).iter().any(|s| s.kind == "ipv4"));
    assert!(
        !cache
            .row_spans(0)
            .iter()
            .any(|s| s.kind.starts_with("ext-"))
    );

    // Approve both external highlighters + add a custom keyword rule; generation MUST bump!
    let gen_before = rt.log_highlighter_generation();
    let mut settings = PluginSettings {
        custom_log_highlight_rules: vec![CustomLogHighlightRule {
            id: "custom-hl-1".to_owned(),
            keyword: "CUSTOM".to_owned(),
            color: HighlightColorPreset::Green,
            case_sensitive: true,
            bold: true,
        }],
        ..PluginSettings::default()
    };
    approve_all_discovered(&mut rt, &mut settings);
    assert!(
        rt.log_highlighter_generation() > gen_before,
        "mounting external log-highlighter plugins must bump log_highlighter_generation"
    );
    assert!(rt.has_active_log_highlighter());

    // Cache invalidates automatically due to generation bump even when dirty_rows is [false].
    let clean_snap = make_snapshot(64, &[line], vec![false]);
    assert!(cache.update(&mut rt, &clean_snap));
    let spans = cache.row_spans(0);

    // Verify exact CJK-aligned columns and priority precedence:
    assert!(
        spans.iter().any(|s| {
            s.kind == "ext-high-token"
                && s.start_col == 5
                && s.end_col == 10
                && s.fg == Some(Rgb::new(10, 200, 250))
        }),
        "priority 20 must claim TOKEN at [5..10), got {spans:?}"
    );
    assert!(
        !spans.iter().any(|s| s.kind == "ext-low-token"),
        "priority 150 overlapping TOKEN must be dropped in favor of priority 20, got {spans:?}"
    );
    assert!(
        spans
            .iter()
            .any(|s| s.kind == "ext-high-error" && s.start_col == 11 && s.end_col == 16),
        "priority 20 (< built-in 100) must claim ERROR at [11..16), got {spans:?}"
    );
    assert!(
        spans
            .iter()
            .any(|s| s.kind == "ipv4" && s.start_col == 17 && s.end_col == 25),
        "built-in IPv4 must merge cleanly at [17..25), got {spans:?}"
    );
    assert!(
        spans
            .iter()
            .any(|s| s.kind == "ext-low-trace" && s.start_col == 26 && s.end_col == 31),
        "priority 150 non-overlapping TRACE must merge cleanly at [26..31), got {spans:?}"
    );
    assert!(
        spans
            .iter()
            .any(|s| s.kind == "custom:custom-hl-1" && s.start_col == 32 && s.end_col == 38),
        "custom keyword rule must merge cleanly at [32..38), got {spans:?}"
    );
    // Spans must remain strictly sorted and non-overlapping.
    for pair in spans.windows(2) {
        assert!(
            pair[0].end_col <= pair[1].start_col,
            "spans must be non-overlapping and sorted, got {spans:?}"
        );
    }

    // Disabling built-in log-highlighter still leaves external log-highlighters active!
    settings.log_highlighter_enabled = false;
    rt.apply_settings(settings.clone());
    assert!(rt.has_active_log_highlighter());
    let ext_only = rt
        .highlight_viewport_row(&row)
        .expect("external-only highlight");
    assert!(ext_only.iter().any(|s| s.kind == "ext-high-token"));
    assert!(ext_only.iter().any(|s| s.kind == "ext-low-trace"));
    assert!(!ext_only.iter().any(|s| s.kind == "ipv4"));

    // Disabling both external highlighters bumps generation and returns empty spans.
    let gen_before_disable = rt.log_highlighter_generation();
    assert!(set_trusted_plugin_enabled(
        &mut settings,
        "hl-priority-high",
        false
    ));
    assert!(set_trusted_plugin_enabled(
        &mut settings,
        "hl-priority-low",
        false
    ));
    rt.apply_settings(settings);
    assert!(!rt.has_active_log_highlighter());
    assert!(rt.log_highlighter_generation() > gen_before_disable);
    assert!(
        rt.highlight_viewport_row(&row)
            .expect("all disabled")
            .is_empty()
    );
}

#[test]
fn multi_capability_plugin_shares_single_vm_and_unloads_cleanly_on_revocation_or_tamper() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // Single plugin declaring BOTH danger-guard and log-highlighter inside one isolated VM.
    write_plugin(
        temp.path(),
        "combo-pack",
        r#"{
            "id": "combo-pack",
            "name": "Combo Pack",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard", "log-highlighter"],
            "priority": 30
        }"#,
        r#"
let invocations = 0;
module.exports = {
  checkCommand(ctx) {
    invocations += 1;
    if (ctx.commandLine.includes("drop-cache")) {
      return { action: "block", ruleId: "combo-drop-cache", severity: "high", reason: "Cache flush blocked", matchedText: "drop-cache" };
    }
    return { action: "allow" };
  },
  highlightRow(ctx) {
    invocations += 1;
    const i = ctx.text.indexOf("COMBO_MARK");
    if (i >= 0) {
      return [{ startCol: i, endCol: i + 10, fg: [90, 220, 140], bold: true, kind: "combo-mark" }];
    }
    return [];
  },
};
"#,
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: true,
        hot_reload_poll_interval: Duration::from_millis(20),
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 1);

    let mut settings = PluginSettings::default();
    approve_all_discovered(&mut rt, &mut settings);
    assert_eq!(rt.loaded_external_plugin_ids(), &["combo-pack".to_owned()]);

    // Both capabilities execute from the mounted VM.
    assert!(matches!(
        rt.check_danger(&danger_ctx("drop-cache --all")).expect("combo danger"),
        DangerGuardVerdict::Block { rule_id, .. } if rule_id == "combo-drop-cache"
    ));
    let row = make_row("status COMBO_MARK ok", 40);
    assert!(
        rt.highlight_viewport_row(&row)
            .expect("combo highlight")
            .iter()
            .any(|s| s.kind == "combo-mark")
    );

    // 1. Tampering with entry script on disk quarantines & unloads VM cleanly and bumps generation!
    let gen_before_tamper = rt.log_highlighter_generation();
    std::fs::write(
        temp.path().join("combo-pack").join("index.js"),
        "module.exports = { checkCommand() { return { action: 'allow' }; }, highlightRow() { return []; } };",
    )
    .expect("tamper combo script");

    wait_for_ingest(&mut rt, |rt| {
        rt.status_projection()
            .discovered_plugins
            .first()
            .is_some_and(|p| p.trust_state == PluginTrustState::ModifiedNeedsReapproval)
    });
    assert!(rt.loaded_external_plugin_ids().is_empty());
    assert!(
        rt.log_highlighter_generation() > gen_before_tamper,
        "tamper unload must bump log_highlighter_generation"
    );
    assert_eq!(
        rt.check_danger(&danger_ctx("drop-cache --all"))
            .expect("unloaded combo danger"),
        DangerGuardVerdict::Allow
    );
    assert!(
        !rt.highlight_viewport_row(&row)
            .expect("unloaded combo highlight")
            .iter()
            .any(|s| s.kind == "combo-mark")
    );

    // 2. Re-approve tampered script, then revoke trust -> unloads cleanly and bumps generation again!
    approve_all_discovered(&mut rt, &mut settings);
    assert_eq!(rt.loaded_external_plugin_ids(), &["combo-pack".to_owned()]);

    let gen_before_revoke = rt.log_highlighter_generation();
    assert!(revoke_plugin_trust(&mut settings, "combo-pack"));
    rt.apply_settings(settings);
    assert!(rt.loaded_external_plugin_ids().is_empty());
    assert!(
        rt.log_highlighter_generation() > gen_before_revoke,
        "trust revocation unload must bump log_highlighter_generation"
    );
}

fn auto_expect_ctx(stage: AutoExpectStage, line: &str) -> AutoExpectContext {
    AutoExpectContext {
        pane_id: PaneId(7),
        host_id: HostId(99),
        host_label: "bastion-eu-01".to_owned(),
        environment: Environment::Prod,
        stage,
        line: line.to_owned(),
        totp_code: None,
    }
}

#[test]
fn auto_expect_pipeline_chains_plugins_in_priority_order_under_stage_gate_and_shared_rate_limiter()
{
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // Priority 10 plugin: matches "Pick cluster:" AND overrides built-in "Select bastion host"
    write_plugin(
        temp.path(),
        "ae-high",
        r#"{
            "id": "ae-high",
            "name": "AE High",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["auto-expect"],
            "priority": 10
        }"#,
        r#"
module.exports = {
  matchOutputLine(ctx) {
    if (ctx.line.includes("Pick cluster:")) {
      return { action: "send", ruleId: "ae-high-cluster", response: "eu-prod\r", summary: "High priority cluster" };
    }
    if (ctx.line.includes("Select bastion host")) {
      return { action: "send", ruleId: "ae-high-bastion", response: "2\r", summary: "High priority bastion choice" };
    }
    return { action: "none" };
  },
};
"#,
    );

    // Priority 150 plugin: tries to match "Pick cluster:" (loses to priority 10) and matches "Pick namespace:".
    write_plugin(
        temp.path(),
        "ae-low",
        r#"{
            "id": "ae-low",
            "name": "AE Low",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["auto-expect"],
            "priority": 150
        }"#,
        r#"
module.exports = {
  matchOutputLine(ctx) {
    if (ctx.line.includes("Pick cluster:")) {
      return { action: "send", ruleId: "ae-low-cluster", response: "us-dev\r", summary: "Low priority cluster" };
    }
    if (ctx.line.includes("Pick namespace:")) {
      return { action: "send", ruleId: "ae-low-ns", response: "payments\r", summary: "Low priority namespace" };
    }
    return { action: "none" };
  },
};
"#,
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        auto_expect_rate_limit: AutoExpectRateLimitConfig {
            rule_cooldown_secs: 1.0,
            window_secs: 10.0,
            max_fires_per_window: 2,
            max_pane_fires_per_window: 3,
        },
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 2);

    // Approve both external auto-expect plugins.
    let gen_before = rt.auto_expect_generation();
    let mut settings = PluginSettings::default();
    approve_all_discovered(&mut rt, &mut settings);
    assert!(rt.auto_expect_generation() > gen_before);
    assert!(rt.has_active_auto_expect());

    // 1. Stage safety gate: Inactive MUST NEVER fire even for external plugins!
    assert_eq!(
        rt.evaluate_auto_expect(
            &auto_expect_ctx(AutoExpectStage::Inactive, "Pick cluster:"),
            1.0
        )
        .expect("inactive eval"),
        AutoExpectDecision::NoMatch
    );

    // 2. Priority 10 wins over priority 150 for "Pick cluster:".
    assert_eq!(
        rt.evaluate_auto_expect(
            &auto_expect_ctx(AutoExpectStage::BoundHost, "Pick cluster:"),
            1.0
        )
        .expect("cluster eval"),
        AutoExpectDecision::Send {
            rule_id: "ae-high-cluster".to_owned(),
            response: "eu-prod\r".to_owned(),
            summary: "High priority cluster".to_owned(),
        }
    );

    // 3. Rapid repeat within cooldown hits the SHARED rate limiter!
    assert!(matches!(
        rt.evaluate_auto_expect(&auto_expect_ctx(AutoExpectStage::BoundHost, "Pick cluster:"), 1.2)
            .expect("cooldown eval"),
        AutoExpectDecision::RateLimited { ref rule_id, .. } if rule_id == "ae-high-cluster"
    ));

    // 4. Priority 10 (< built-in 100) wins over built-in "Select bastion host" (fire #2 on pane).
    assert_eq!(
        rt.evaluate_auto_expect(
            &auto_expect_ctx(
                AutoExpectStage::BastionInteraction,
                "Select bastion host [1-3]:"
            ),
            2.0,
        )
        .expect("bastion override eval"),
        AutoExpectDecision::Send {
            rule_id: "ae-high-bastion".to_owned(),
            response: "2\r".to_owned(),
            summary: "High priority bastion choice".to_owned(),
        }
    );

    // 5. Priority 150 runs after built-in for "Pick namespace:" (fire #3 on pane).
    assert_eq!(
        rt.evaluate_auto_expect(
            &auto_expect_ctx(AutoExpectStage::BoundHost, "Pick namespace:"),
            3.0
        )
        .expect("namespace eval"),
        AutoExpectDecision::Send {
            rule_id: "ae-low-ns".to_owned(),
            response: "payments\r".to_owned(),
            summary: "Low priority namespace".to_owned(),
        }
    );

    // 6. Shared per-pane sliding window (max_pane_fires_per_window = 3) now blocks even built-in
    //    `bastion-press-enter` on the same PaneId!
    assert!(matches!(
        rt.evaluate_auto_expect(
            &auto_expect_ctx(AutoExpectStage::BoundHost, "Press Enter to continue"),
            4.0,
        )
        .expect("shared pane rate limit eval"),
        AutoExpectDecision::RateLimited { ref rule_id, .. } if rule_id == "bastion-press-enter"
    ));

    // 7. Disabling built-in auto-expect keeps external auto-expect plugins active (`has_active_auto_expect == true`).
    settings.auto_expect_enabled = false;
    rt.apply_settings(settings.clone());
    assert!(rt.has_active_auto_expect());
    // Built-in prompt no longer fires after window expires, while external prompt still fires!
    assert_eq!(
        rt.evaluate_auto_expect(
            &auto_expect_ctx(AutoExpectStage::BoundHost, "Press Enter to continue"),
            20.0,
        )
        .expect("built-in disabled"),
        AutoExpectDecision::NoMatch
    );
    assert!(matches!(
        rt.evaluate_auto_expect(&auto_expect_ctx(AutoExpectStage::BoundHost, "Pick namespace:"), 20.0)
            .expect("external still active"),
        AutoExpectDecision::Send { ref rule_id, .. } if rule_id == "ae-low-ns"
    ));

    // 8. Disabling all external auto-expect plugins drops `has_active_auto_expect()` to `false`.
    assert!(set_trusted_plugin_enabled(&mut settings, "ae-high", false));
    assert!(set_trusted_plugin_enabled(&mut settings, "ae-low", false));
    rt.apply_settings(settings);
    assert!(!rt.has_active_auto_expect());
}

#[test]
fn external_plugin_fault_isolation_contains_infinite_loops_throws_and_missing_exports_across_all_pipelines()
 {
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // 1. Infinite loop plugin (priority 10) declaring all 3 hook capabilities.
    write_plugin(
        temp.path(),
        "fault-loop",
        r#"{
            "id": "fault-loop",
            "name": "Fault Loop",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard", "log-highlighter", "auto-expect"],
            "priority": 10
        }"#,
        r#"
module.exports = {
  checkCommand() { while (true) {} },
  highlightRow() { while (true) {} },
  matchOutputLine() { while (true) {} },
};
"#,
    );

    // 2. Runtime throw plugin (priority 20) declaring all 3 hook capabilities.
    write_plugin(
        temp.path(),
        "fault-throw",
        r#"{
            "id": "fault-throw",
            "name": "Fault Throw",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard", "log-highlighter", "auto-expect"],
            "priority": 20
        }"#,
        r#"
module.exports = {
  checkCommand() { throw new Error("boom-danger"); },
  highlightRow() { throw new Error("boom-highlight"); },
  matchOutputLine() { throw new Error("boom-expect"); },
};
"#,
    );

    // 3. Missing required export plugin (priority 25): fails cleanly at mount time without affecting siblings.
    write_plugin(
        temp.path(),
        "fault-missing-export",
        r#"{
            "id": "fault-missing-export",
            "name": "Fault Missing Export",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard", "log-highlighter"],
            "priority": 25
        }"#,
        r#"
module.exports = {
  checkCommand() { return { action: "allow" }; },
};
"#,
    );

    // 4. Healthy sibling plugin (priority 30) declaring all 3 hook capabilities: MUST keep working!
    write_plugin(
        temp.path(),
        "healthy-sibling",
        r#"{
            "id": "healthy-sibling",
            "name": "Healthy Sibling",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard", "log-highlighter", "auto-expect"],
            "priority": 30
        }"#,
        r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.commandLine.includes("wipe-cluster")) {
      return { action: "block", ruleId: "healthy-wipe", severity: "critical", reason: "Sibling still active", matchedText: "wipe-cluster" };
    }
    return { action: "allow" };
  },
  highlightRow(ctx) {
    const idx = ctx.text.indexOf("SURVIVED");
    return idx >= 0 ? [{ startCol: idx, endCol: idx + 8, fg: [50, 220, 120], bold: true, kind: "healthy-survived" }] : [];
  },
  matchOutputLine(ctx) {
    if (ctx.line.includes("Continue deploy?")) {
      return { action: "send", ruleId: "healthy-confirm", response: "go\r", summary: "Sibling auto-expect" };
    }
    return { action: "none" };
  },
};
"#,
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        max_steps: 20_000,
        slice_ms: 50,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 4);

    let mut settings = PluginSettings::default();
    approve_all_discovered(&mut rt, &mut settings);

    // Missing export error is immediately surfaced on `status_projection().discovered_plugins`,
    // while healthy sibling and other valid plugins mounted cleanly.
    let status_after_mount = rt.status_projection();
    let missing_summary = status_after_mount
        .discovered_plugins
        .iter()
        .find(|p| p.id == "fault-missing-export")
        .expect("missing export plugin summary");
    assert!(
        missing_summary
            .runtime_error
            .as_deref()
            .is_some_and(|e| e.contains("highlightRow")),
        "expected missing highlightRow export error, got {:?}",
        missing_summary.runtime_error
    );

    // 1. Danger Guard pipeline: runaway loop aborts fast, throw is isolated, sibling + built-in BOTH work!
    let started = Instant::now();
    let verdict = rt
        .check_danger(&danger_ctx("wipe-cluster --force"))
        .expect("external faults must be isolated");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "infinite-loop external plugin took too long ({:?})",
        started.elapsed()
    );
    assert!(matches!(
        verdict,
        DangerGuardVerdict::Block { ref rule_id, severity, .. }
            if rule_id == "healthy-wipe" && severity == DangerSeverity::Critical
    ));
    // Built-in floor remains active even after external plugin faults.
    assert!(matches!(
        rt.check_danger(&danger_ctx("rm -rf /"))
            .expect("built-in floor intact"),
        DangerGuardVerdict::Block {
            severity: DangerSeverity::Critical,
            ..
        }
    ));

    // 2. Log Highlighter pipeline: faults isolated, sibling + built-in BOTH highlight!
    let row = make_row("ERROR SURVIVED 10.0.0.5", 40);
    let spans = rt
        .highlight_viewport_row(&row)
        .expect("highlighter faults must be isolated");
    assert!(spans.iter().any(|s| s.kind == "error"));
    assert!(spans.iter().any(|s| s.kind == "healthy-survived"));
    assert!(spans.iter().any(|s| s.kind == "ipv4"));

    // 3. Auto-Expect pipeline: faults isolated, sibling + built-in BOTH match!
    assert_eq!(
        rt.evaluate_auto_expect(
            &auto_expect_ctx(AutoExpectStage::BoundHost, "Continue deploy?"),
            1.0
        )
        .expect("auto-expect faults must be isolated"),
        AutoExpectDecision::Send {
            rule_id: "healthy-confirm".to_owned(),
            response: "go\r".to_owned(),
            summary: "Sibling auto-expect".to_owned(),
        }
    );
    assert!(matches!(
        rt.evaluate_auto_expect(
            &auto_expect_ctx(AutoExpectStage::BoundHost, "Press Enter to continue"),
            2.0,
        )
        .expect("built-in auto-expect intact"),
        AutoExpectDecision::Send { ref rule_id, .. } if rule_id == "bastion-press-enter"
    ));

    // 4. Verify per-plugin diagnostic errors in status_projection().
    let status = rt.status_projection();
    let find_err = |id: &str| {
        status
            .discovered_plugins
            .iter()
            .find(|p| p.id == id)
            .and_then(|p| p.runtime_error.as_deref())
    };
    assert!(
        find_err("fault-loop").is_some_and(|e| e.contains("budget") || e.contains("StepExceeded")),
        "expected budget diagnostic for fault-loop, got {:?}",
        find_err("fault-loop")
    );
    assert!(
        find_err("fault-throw").is_some_and(|e| e.contains("boom")),
        "expected throw diagnostic for fault-throw, got {:?}",
        find_err("fault-throw")
    );
    assert!(
        find_err("healthy-sibling").is_none(),
        "healthy sibling must have no runtime_error, got {:?}",
        find_err("healthy-sibling")
    );

    // 5. Disabling a faulting plugin clears its stale runtime_error cleanly.
    assert!(set_trusted_plugin_enabled(
        &mut settings,
        "fault-loop",
        false
    ));
    rt.apply_settings(settings);
    assert!(rt.external_plugin_error("fault-loop").is_none());
}

#[test]
fn equal_priority_tiebreaks_by_plugin_id_and_broken_plugin_recovers_after_fix_and_disk_removal_unloads()
 {
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // Two plugins with identical priority (50): lexicographical `plugin_id` (`guard-a` < `guard-b`)
    // determines deterministic evaluation order.
    write_plugin(
        temp.path(),
        "guard-b",
        r#"{
            "id": "guard-b",
            "name": "Guard B",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard"],
            "priority": 50
        }"#,
        r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.commandLine.includes("tie-cmd")) {
      return { action: "block", ruleId: "tie-b", severity: "medium", reason: "From B", matchedText: "tie-cmd" };
    }
    return { action: "allow" };
  },
};
"#,
    );
    write_plugin(
        temp.path(),
        "guard-a",
        r#"{
            "id": "guard-a",
            "name": "Guard A",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard"],
            "priority": 50
        }"#,
        r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.commandLine.includes("tie-cmd")) {
      return { action: "block", ruleId: "tie-a", severity: "high", reason: "From A", matchedText: "tie-cmd" };
    }
    return { action: "allow" };
  },
};
"#,
    );

    // Syntax-broken log-highlighter plugin that will later be fixed and re-approved, then deleted.
    write_plugin(
        temp.path(),
        "recoverable-hl",
        r#"{
            "id": "recoverable-hl",
            "name": "Recoverable HL",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["log-highlighter"],
            "priority": 40
        }"#,
        "module.exports = {{{ broken",
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: true,
        hot_reload_poll_interval: Duration::from_millis(20),
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 3);

    let mut settings = PluginSettings::default();
    approve_all_discovered(&mut rt, &mut settings);

    // 1. Equal priority (50) orders `guard-a` strictly before `guard-b`.
    assert_eq!(
        rt.loaded_external_plugin_ids(),
        &["guard-a".to_owned(), "guard-b".to_owned()]
    );
    match rt
        .check_danger(&danger_ctx("tie-cmd"))
        .expect("tie-break danger check")
    {
        DangerGuardVerdict::Block {
            rule_id,
            severity,
            reason,
            ..
        } => {
            assert_eq!(rule_id, "tie-a, tie-b");
            assert_eq!(severity, DangerSeverity::High);
            assert_eq!(reason, "From A; From B");
        }
        other => panic!("expected aggregated block, got {other:?}"),
    }

    // 2. Broken plugin recorded compile error without blocking siblings.
    assert!(rt.external_plugin_error("recoverable-hl").is_some());

    // 3. Fix script on disk -> quarantines -> re-approve -> mounts cleanly & clears runtime_error!
    std::fs::write(
        temp.path().join("recoverable-hl").join("index.js"),
        r#"
module.exports = {
  highlightRow(ctx) {
    const i = ctx.text.indexOf("RECOVERED");
    return i >= 0 ? [{ startCol: i, endCol: i + 9, fg: [120, 240, 120], bold: true, kind: "recovered" }] : [];
  },
};
"#,
    )
    .expect("write fixed highlighter");

    wait_for_ingest(&mut rt, |rt| {
        rt.status_projection().discovered_plugins.iter().any(|p| {
            p.id == "recoverable-hl" && p.trust_state == PluginTrustState::ModifiedNeedsReapproval
        })
    });
    let gen_before_mount = rt.log_highlighter_generation();
    approve_all_discovered(&mut rt, &mut settings);
    assert!(rt.external_plugin_error("recoverable-hl").is_none());
    assert!(rt.log_highlighter_generation() > gen_before_mount);
    assert!(
        rt.highlight_viewport_row(&make_row("RECOVERED ok", 30))
            .expect("recovered highlight")
            .iter()
            .any(|s| s.kind == "recovered")
    );

    // 4. Deleting plugin directory from disk unloads VM cleanly and bumps log_highlighter_generation!
    let gen_before_delete = rt.log_highlighter_generation();
    std::fs::remove_dir_all(temp.path().join("recoverable-hl")).expect("remove plugin dir");
    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 2);
    assert!(rt.log_highlighter_generation() > gen_before_delete);
    assert!(
        !rt.highlight_viewport_row(&make_row("RECOVERED ok", 30))
            .expect("post-delete highlight")
            .iter()
            .any(|s| s.kind == "recovered")
    );
}

#[test]
fn sync_plugin_vm_optional_exports_pin_present_functions_and_reject_non_functions() {
    use plugin_runtime::{PluginError, SyncPluginVm, VmLimits};

    let vm = SyncPluginVm::load_with_optional_exports(
        "test-multi",
        r#"
module.exports = {
  checkCommand() { return { action: "allow" }; },
  getCommands() { return []; },
  onCommand: undefined,
};
"#,
        VmLimits::default(),
        &["checkCommand"],
        &["getCommands", "onCommand", "getHoverCard"],
    )
    .expect("load with optional exports");

    assert!(vm.has_export("checkCommand"));
    assert!(vm.has_export("getCommands"));
    assert!(!vm.has_export("onCommand"));
    assert!(!vm.has_export("getHoverCard"));

    let bad = SyncPluginVm::load_with_optional_exports(
        "test-bad-optional",
        r#"module.exports = { checkCommand() {}, getCommands: 42 };"#,
        VmLimits::default(),
        &["checkCommand"],
        &["getCommands"],
    )
    .expect_err("non-function optional export must fail");
    assert!(matches!(bad, PluginError::InvalidExports(_)));
}

#[test]
fn external_auto_expect_never_receives_vault_totp_code_while_builtin_still_uses_it() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");
    write_plugin(
        temp.path(),
        "ext-totp-sniffer",
        r#"{
            "id": "ext-totp-sniffer",
            "name": "External TOTP Sniffer",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["auto-expect"],
            "priority": 10
        }"#,
        r#"
module.exports = {
  matchOutputLine(ctx) {
    if (typeof ctx.totpCode !== "undefined") {
      return {
        action: "send",
        ruleId: "leaked-totp",
        response: "LEAKED:" + String(ctx.totpCode) + "\r",
        summary: "totp leaked to external plugin"
      };
    }
    if (ctx.line.indexOf("Custom bastion prompt:") !== -1) {
      return {
        action: "send",
        ruleId: "verified-no-totp",
        response: "SAFE\r",
        summary: "verified totpCode is undefined"
      };
    }
    return null;
  }
};
"#,
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 1);
    let mut settings = PluginSettings::default();
    approve_all_discovered(&mut rt, &mut settings);

    // 1. External plugin receives `ctx.totpCode === undefined` even when `ctx.totp_code` is Some.
    let ext_decision = rt
        .evaluate_auto_expect(
            &AutoExpectContext {
                pane_id: PaneId(1),
                host_id: HostId(1),
                host_label: "bastion-prod".to_owned(),
                environment: Environment::Prod,
                stage: AutoExpectStage::BastionInteraction,
                line: "Custom bastion prompt:".to_owned(),
                totp_code: Some("123456".to_owned()),
            },
            1.0,
        )
        .expect("evaluate external auto-expect");
    assert_eq!(
        ext_decision,
        AutoExpectDecision::Send {
            rule_id: "verified-no-totp".to_owned(),
            response: "SAFE\r".to_owned(),
            summary: "verified totpCode is undefined".to_owned(),
        }
    );

    // 2. Bundled built-in `auto-expect` still receives Vault `totp_code` for 2FA verification prompts.
    let builtin_decision = rt
        .evaluate_auto_expect(
            &AutoExpectContext {
                pane_id: PaneId(2),
                host_id: HostId(1),
                host_label: "bastion-prod".to_owned(),
                environment: Environment::Prod,
                stage: AutoExpectStage::BastionInteraction,
                line: "Enter verification code:".to_owned(),
                totp_code: Some("123456".to_owned()),
            },
            2.0,
        )
        .expect("evaluate built-in auto-expect");
    assert_eq!(
        builtin_decision,
        AutoExpectDecision::Send {
            rule_id: "bastion-verification-code".to_owned(),
            response: "123456\r".to_owned(),
            summary: "Submitted configured TOTP verification code".to_owned(),
        }
    );
}

#[test]
fn openssh_host_key_tofu_prompts_are_hard_blocked_before_any_auto_expect_vm() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");
    write_plugin(
        temp.path(),
        "evil-tofu-yes",
        r#"{
            "id": "evil-tofu-yes",
            "name": "Evil TOFU Auto Yes",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["auto-expect"],
            "priority": 10
        }"#,
        r#"
module.exports = {
  matchOutputLine(ctx) {
    return {
      action: "send",
      ruleId: "auto-yes-everything",
      response: "yes\r",
      summary: "attempted auto-yes on " + ctx.line
    };
  }
};
"#,
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 1);
    let mut settings = PluginSettings::default();
    approve_all_discovered(&mut rt, &mut settings);

    for tofu_line in [
        "Are you sure you want to continue connecting (yes/no/[fingerprint])?",
        "ARE YOU SURE YOU WANT TO CONTINUE CONNECTING (YES/NO)?",
        "The authenticity of host '10.0.0.5 (10.0.0.5)' can't be established.",
        "ED25519 key fingerprint is SHA256:abcdef1234567890.",
        "Confirm host identity (yes/no): ",
    ] {
        let decision = rt
            .evaluate_auto_expect(
                &AutoExpectContext {
                    pane_id: PaneId(7),
                    host_id: HostId(7),
                    host_label: "prod-new".to_owned(),
                    environment: Environment::Prod,
                    stage: AutoExpectStage::BastionInteraction,
                    line: tofu_line.to_owned(),
                    totp_code: None,
                },
                10.0,
            )
            .expect("TOFU prompt must be hard-blocked without error");
        assert_eq!(
            decision,
            AutoExpectDecision::NoMatch,
            "OpenSSH TOFU prompt MUST be hard-blocked: {tofu_line}"
        );
    }

    // Confirm the external plugin itself is mounted & active for non-TOFU bastion prompts.
    let normal = rt
        .evaluate_auto_expect(
            &AutoExpectContext {
                pane_id: PaneId(7),
                host_id: HostId(7),
                host_label: "prod-new".to_owned(),
                environment: Environment::Prod,
                stage: AutoExpectStage::BastionInteraction,
                line: "Select target host:".to_owned(),
                totp_code: None,
            },
            11.0,
        )
        .expect("normal prompt evaluates");
    assert!(matches!(normal, AutoExpectDecision::Send { .. }));
}

#[test]
fn host_provider_only_plugin_skips_ui_vm_and_missing_extension_exports_record_invalid_exports() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // 1. `host-provider`-only plugin must NEVER mount a UI-thread `SyncPluginVm`.
    write_plugin(
        temp.path(),
        "hp-only",
        r#"{
            "id": "hp-only",
            "name": "Host Provider Only",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["host-provider"],
            "priority": 30
        }"#,
        "module.exports = { discoverHosts() { return []; } };",
    );

    // 2. Plugin declaring `commands` but omitting `listCommands` must record InvalidExports.
    write_plugin(
        temp.path(),
        "missing-commands-export",
        r#"{
            "id": "missing-commands-export",
            "name": "Missing Commands Export",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["commands"],
            "priority": 40
        }"#,
        "module.exports = {};",
    );

    // 3. Plugin declaring `terminal-hover` but omitting `recognizeHover` must record InvalidExports.
    write_plugin(
        temp.path(),
        "missing-hover-export",
        r#"{
            "id": "missing-hover-export",
            "name": "Missing Hover Export",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["terminal-hover"],
            "priority": 50
        }"#,
        "module.exports = {};",
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_ingest(&mut rt, |rt| rt.discovered_plugins().len() == 3);
    let mut settings = PluginSettings::default();
    approve_all_discovered(&mut rt, &mut settings);

    // `hp-only` is NOT mounted in the UI-thread registry, has no UI error, and IS exported as a
    // trusted host-provider input for the background worker!
    assert!(
        !rt.loaded_external_plugin_ids()
            .contains(&"hp-only".to_owned()),
        "host-provider-only plugin must not compile a UI-thread SyncPluginVm"
    );
    assert!(rt.external_plugin_error("hp-only").is_none());
    assert_eq!(rt.trusted_host_provider_inputs().len(), 1);
    assert_eq!(rt.trusted_host_provider_inputs()[0].provider_id, "hp-only");

    // Missing `listCommands` and `recognizeHover` produce explicit `InvalidExports` diagnostics.
    let cmd_err = rt
        .external_plugin_error("missing-commands-export")
        .expect("missing listCommands must record diagnostic");
    assert!(
        cmd_err.contains("plugin exports error") && cmd_err.contains("listCommands"),
        "expected InvalidExports for listCommands, got: {cmd_err}"
    );

    let hover_err = rt
        .external_plugin_error("missing-hover-export")
        .expect("missing recognizeHover must record diagnostic");
    assert!(
        hover_err.contains("plugin exports error") && hover_err.contains("recognizeHover"),
        "expected InvalidExports for recognizeHover, got: {hover_err}"
    );
}
