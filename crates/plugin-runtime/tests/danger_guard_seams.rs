use std::time::{Duration, Instant};

use app_kernel::{CommandBatchSource, Environment};
use plugin_runtime::{
    DangerCheckContext, DangerGuardVerdict, DangerSeverity, PluginError, PluginRuntime,
    PluginRuntimeConfig,
};

fn ctx(command_line: &str, source: CommandBatchSource) -> DangerCheckContext {
    DangerCheckContext {
        command_line: command_line.to_owned(),
        source,
        environment: Environment::Prod,
        is_alt_screen: false,
        osc133_passthrough: false,
        strict_prod_mode: false,
    }
}

#[test]
fn default_danger_guard_blocks_high_risk_patterns_and_allows_safe_commands() {
    let mut rt = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot default runtime");

    let dangerous_cases = [
        ("rm -rf /", DangerSeverity::Critical),
        ("rm -rf /*", DangerSeverity::Critical),
        ("rm -rf *", DangerSeverity::Critical),
        ("sudo rm -fr /var/lib/app", DangerSeverity::Critical),
        ("rm -rf /tmp/scratch", DangerSeverity::High),
        ("reboot", DangerSeverity::Critical),
        ("sudo shutdown -h now", DangerSeverity::Critical),
        ("poweroff", DangerSeverity::Critical),
        ("mkfs.ext4 /dev/nvme0n1p1", DangerSeverity::Critical),
        (
            "dd if=/dev/zero of=/dev/sda bs=1M",
            DangerSeverity::Critical,
        ),
        ("DROP TABLE users;", DangerSeverity::Critical),
        ("drop database production;", DangerSeverity::Critical),
        ("TRUNCATE TABLE audit_logs;", DangerSeverity::Critical),
        ("kubectl delete namespace prod", DangerSeverity::Critical),
        ("chmod -R 777 /", DangerSeverity::Critical),
    ];

    for (cmd, expected_severity) in dangerous_cases {
        let verdict = rt
            .check_danger(&ctx(cmd, CommandBatchSource::TerminalEnter))
            .expect("danger check should succeed");
        match verdict {
            DangerGuardVerdict::Block {
                rule_id,
                severity,
                reason,
                matched_text,
            } => {
                assert!(
                    !rule_id.is_empty(),
                    "cmd `{cmd}` must return non-empty rule_id"
                );
                assert_eq!(
                    severity, expected_severity,
                    "unexpected severity for `{cmd}` (rule={rule_id})"
                );
                assert!(!reason.is_empty(), "cmd `{cmd}` must return reason");
                assert!(
                    !matched_text.is_empty(),
                    "cmd `{cmd}` must return matched_text"
                );
            }
            DangerGuardVerdict::Allow => panic!("expected Danger Guard to block `{cmd}`"),
        }
    }

    let safe_cases = [
        "ls -la /var/log",
        "echo hello world",
        "git status",
        "journalctl -u nginx -n 50",
        "ops@reboot-box:~$ ls -la",
        "rm single_file.txt",
        "chmod 644 /tmp/config.toml",
        "kubectl get pods -n prod",
        "",
    ];
    for cmd in safe_cases {
        let verdict = rt
            .check_danger(&ctx(cmd, CommandBatchSource::TerminalEnter))
            .expect("safe check should succeed");
        assert_eq!(
            verdict,
            DangerGuardVerdict::Allow,
            "safe command `{cmd}` must not trigger false positive"
        );
    }
}

#[test]
fn danger_guard_enforces_adr0004_alternate_screen_layering() {
    let mut rt = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot default runtime");

    // 1. Alternate screen (vim/htop) Enter without OSC 133 or strict prod mode: zero false positives.
    let mut alt_enter = ctx("rm -rf /", CommandBatchSource::TerminalEnter);
    alt_enter.is_alt_screen = true;
    assert_eq!(
        rt.check_danger(&alt_enter).expect("alt enter check"),
        DangerGuardVerdict::Allow
    );

    // 2. Alternate screen Enter WITH OSC 133 passthrough (tmux forwarding OSC 133): BLOCKED.
    let mut alt_osc133 = alt_enter.clone();
    alt_osc133.osc133_passthrough = true;
    assert!(matches!(
        rt.check_danger(&alt_osc133).expect("alt osc133 check"),
        DangerGuardVerdict::Block { .. }
    ));

    // 3. Alternate screen Enter WITH per-Host strict prod mode: BLOCKED.
    let mut alt_strict = alt_enter.clone();
    alt_strict.strict_prod_mode = true;
    assert!(matches!(
        rt.check_danger(&alt_strict).expect("alt strict check"),
        DangerGuardVerdict::Block { .. }
    ));

    // 4. Alternate screen Paste & Snippet broadcast (tmux) are ALWAYS scanned and BLOCKED.
    for source in [
        CommandBatchSource::TerminalPaste,
        CommandBatchSource::SnippetSingle,
        CommandBatchSource::SnippetBroadcast,
    ] {
        let mut alt_payload = ctx("\x1b[200~echo ok\nrm -rf /\x1b[201~", source);
        alt_payload.is_alt_screen = true;
        assert!(
            matches!(
                rt.check_danger(&alt_payload).expect("alt payload check"),
                DangerGuardVerdict::Block { .. }
            ),
            "source {source:?} must always block dangerous payload in Alternate Screen"
        );
    }
}

#[test]
fn bounded_step_budget_aborts_infinite_loop_fast_without_starving_repeated_normal_calls() {
    // 1. Tight per-entry step budget must NOT cumulatively exhaust across 150 healthy calls.
    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        max_steps: 25_000,
        slice_ms: 50,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime with tight step budget");

    for i in 0..150 {
        let cmd = if i % 2 == 0 { "rm -rf /" } else { "ls -la" };
        let verdict = rt
            .check_danger(&ctx(cmd, CommandBatchSource::TerminalEnter))
            .expect("repeated healthy calls must not exhaust per-call step budget");
        if i % 2 == 0 {
            assert!(matches!(verdict, DangerGuardVerdict::Block { .. }));
        } else {
            assert_eq!(verdict, DangerGuardVerdict::Allow);
        }
    }

    // 2. Infinite loop inside checkCommand must abort cleanly within milliseconds (bounded steps).
    let infinite_js = r#"
module.exports = {
  checkCommand(ctx) {
    while (true) {}
  },
};
"#;
    rt.reload_danger_guard_source(infinite_js)
        .expect("loading syntax-valid infinite checkCommand module succeeds");

    let started = Instant::now();
    let err = rt
        .check_danger(&ctx("ls", CommandBatchSource::TerminalEnter))
        .expect_err("infinite loop must abort on step budget");
    let elapsed = started.elapsed();

    assert!(
        matches!(err, PluginError::ExecutionBudgetExceeded(_)),
        "expected ExecutionBudgetExceeded, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "infinite loop took too long ({elapsed:?}), would freeze Rune UI thread"
    );

    // 3. Reloading a clean script recovers cleanly after a runaway abort.
    let clean_js = r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.commandLine.includes("nuke-db")) {
      return { action: "block", ruleId: "custom-nuke", severity: "critical", reason: "blocked", matchedText: "nuke-db" };
    }
    return { action: "allow" };
  },
};
"#;
    rt.reload_danger_guard_source(clean_js)
        .expect("reload clean plugin after runaway abort");
    assert!(matches!(
        rt.check_danger(&ctx("nuke-db --all", CommandBatchSource::TerminalEnter))
            .expect("recovered check"),
        DangerGuardVerdict::Block { rule_id, .. } if rule_id == "custom-nuke"
    ));
}

#[test]
fn plugin_hot_reload_watches_off_ui_thread_and_applies_in_ingest_with_failsafe() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let temp = tempfile::tempdir().expect("temp plugins dir");
    let dg_dir = temp.path().join("danger-guard");
    std::fs::create_dir_all(&dg_dir).expect("create danger-guard dir");
    let entry_path = dg_dir.join("index.js");

    let initial_js = r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.commandLine.includes("rm -rf /")) {
      return { action: "block", ruleId: "init-rm", severity: "critical", reason: "init rm", matchedText: "rm -rf /" };
    }
    return { action: "allow" };
  },
};
"#;
    std::fs::write(&entry_path, initial_js).expect("write initial plugin");

    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_cb = Arc::clone(&wakes);
    let mut rt = PluginRuntime::new_with_waker(
        PluginRuntimeConfig {
            plugins_dir: Some(temp.path().to_path_buf()),
            hot_reload: true,
            hot_reload_poll_interval: Duration::from_millis(20),
            max_steps: 25_000,
            ..PluginRuntimeConfig::default()
        },
        move || {
            wakes_cb.fetch_add(1, Ordering::AcqRel);
        },
    )
    .expect("boot hot-reloading runtime");

    assert_eq!(rt.reload_generation(), 0);
    assert_eq!(
        rt.check_danger(&ctx(
            "deploy-canary --force",
            CommandBatchSource::TerminalEnter
        ))
        .expect("initial check"),
        DangerGuardVerdict::Allow
    );

    // 1. Modify plugin file on disk -> background watcher detects and queues update off UI thread.
    let updated_js = r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.commandLine.includes("deploy-canary")) {
      return { action: "block", ruleId: "block-canary", severity: "high", reason: "canary frozen", matchedText: "deploy-canary" };
    }
    return { action: "allow" };
  },
};
"#;
    std::fs::write(&entry_path, updated_js).expect("write updated plugin");

    let deadline = Instant::now() + Duration::from_secs(3);
    while !rt.ingest_hot_reloads() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for hot-reload update to arrive via non-blocking ingest"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        wakes.load(Ordering::Acquire) >= 1,
        "expected background hot-reloader to invoke wake"
    );
    assert_eq!(rt.reload_generation(), 1);
    assert!(rt.last_reload_error().is_none());

    assert!(matches!(
        rt.check_danger(&ctx("deploy-canary --force", CommandBatchSource::TerminalEnter))
            .expect("post-reload check"),
        DangerGuardVerdict::Block { rule_id, .. } if rule_id == "block-canary"
    ));

    // 2. Write broken JS syntax -> hot-reload fails safely, records error, and RETAINS working VM.
    let prev_wakes = wakes.load(Ordering::Acquire);
    std::fs::write(&entry_path, "module.exports = {{{ broken syntax").expect("write broken plugin");

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let _ = rt.ingest_hot_reloads();
        if rt.last_reload_error().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for broken plugin hot-reload error"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(wakes.load(Ordering::Acquire) > prev_wakes);
    assert_eq!(
        rt.reload_generation(),
        1,
        "failed reload must not increment reload generation"
    );
    assert!(
        matches!(
            rt.check_danger(&ctx("deploy-canary --force", CommandBatchSource::TerminalEnter))
                .expect("failsafe check"),
            DangerGuardVerdict::Block { rule_id, .. } if rule_id == "block-canary"
        ),
        "broken hot-reload must retain prior working Danger Guard VM"
    );

    // 3. Top-level infinite loop on hot-reload aborts cleanly on step budget and retains working VM.
    std::fs::write(&entry_path, "while (true) {}").expect("write infinite top-level loop");
    let started = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let _ = rt.ingest_hot_reloads();
        if rt
            .last_reload_error()
            .is_some_and(|e| e.contains("budget") || e.contains("StepExceeded"))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for infinite top-level loop reload rejection, last_error={:?}",
            rt.last_reload_error()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        rt.check_danger(&ctx("deploy-canary --force", CommandBatchSource::TerminalEnter))
            .expect("failsafe check after infinite reload"),
        DangerGuardVerdict::Block { rule_id, .. } if rule_id == "block-canary"
    ));
}

#[test]
fn danger_guard_honors_enabled_flag_and_custom_bounded_regex_rules_with_validation() {
    use app_kernel::{CustomDangerRule, PluginSettings};
    use plugin_runtime::{built_in_danger_guard_rules, validate_custom_danger_pattern};

    assert!(
        built_in_danger_guard_rules().len() >= 10,
        "built-in Danger Guard rule summary list must expose default rules"
    );

    // 1. Validation rejects empty, malformed, and overly large regex patterns with Chinese copy.
    assert!(validate_custom_danger_pattern("").is_err());
    assert!(validate_custom_danger_pattern("   ").is_err());
    let invalid_err = validate_custom_danger_pattern("[unclosed").expect_err("invalid regex");
    assert!(
        invalid_err.contains("无效的正则表达式"),
        "expected localized Chinese validation error, got: {invalid_err}"
    );
    let oversized_err =
        validate_custom_danger_pattern(&"a".repeat(300)).expect_err("overly long pattern");
    assert!(
        oversized_err.contains("256"),
        "expected length cap error, got: {oversized_err}"
    );
    assert!(validate_custom_danger_pattern(r"redis-cli\s+flushall").is_ok());

    let mut rt = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot default runtime");

    // 2. Disabling danger-guard immediately allows even `rm -rf /`.
    let mut settings = PluginSettings {
        danger_guard_enabled: false,
        custom_danger_rules: vec![CustomDangerRule {
            id: "custom-danger-1".to_owned(),
            pattern: r"redis-cli\s+flushall".to_owned(),
            severity: DangerSeverity::Critical,
            reason: "禁止清空 Redis".to_owned(),
        }],
        ..PluginSettings::default()
    };
    rt.apply_settings(settings.clone());
    assert_eq!(
        rt.check_danger(&ctx("rm -rf /", CommandBatchSource::TerminalEnter))
            .expect("disabled danger guard check"),
        DangerGuardVerdict::Allow
    );
    assert_eq!(
        rt.check_danger(&ctx(
            "redis-cli flushall",
            CommandBatchSource::TerminalPaste
        ))
        .expect("disabled custom rule check"),
        DangerGuardVerdict::Allow
    );

    // 3. Re-enabling danger-guard evaluates both built-in JS rules and custom regex rules.
    settings.danger_guard_enabled = true;
    rt.apply_settings(settings);
    assert!(matches!(
        rt.check_danger(&ctx("rm -rf /", CommandBatchSource::TerminalEnter))
            .expect("built-in re-enabled"),
        DangerGuardVerdict::Block { .. }
    ));
    match rt
        .check_danger(&ctx(
            "ops@prod:~$ redis-cli flushall",
            CommandBatchSource::TerminalEnter,
        ))
        .expect("custom enter check")
    {
        DangerGuardVerdict::Block {
            rule_id,
            severity,
            reason,
            matched_text,
        } => {
            assert_eq!(rule_id, "custom-danger-1");
            assert_eq!(severity, DangerSeverity::Critical);
            assert_eq!(reason, "禁止清空 Redis");
            assert_eq!(matched_text, "redis-cli flushall");
        }
        other => panic!("expected custom Danger Guard block, got {other:?}"),
    }

    // 4. Custom rules still respect ADR-0004 Alternate Screen layering on Enter, while always scanning Paste.
    let mut alt_enter = ctx("redis-cli flushall", CommandBatchSource::TerminalEnter);
    alt_enter.is_alt_screen = true;
    assert_eq!(
        rt.check_danger(&alt_enter).expect("alt enter"),
        DangerGuardVerdict::Allow
    );
    let mut alt_paste = ctx(
        "\x1b[200~redis-cli flushall\x1b[201~",
        CommandBatchSource::TerminalPaste,
    );
    alt_paste.is_alt_screen = true;
    assert!(matches!(
        rt.check_danger(&alt_paste).expect("alt paste"),
        DangerGuardVerdict::Block { rule_id, .. } if rule_id == "custom-danger-1"
    ));
}
