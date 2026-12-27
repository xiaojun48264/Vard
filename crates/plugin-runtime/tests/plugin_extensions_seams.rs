use std::path::Path;
use std::time::{Duration, Instant};

use app_kernel::{
    CommandBatchSource, DangerSeverity, Environment, MAX_PLUGIN_COMMANDS_PER_PLUGIN,
    MAX_PLUGIN_TITLE_LEN, PluginSafeAction, PluginSettings,
};
use plugin_runtime::{
    DangerCheckContext, DangerGuardVerdict, PluginCommandContext, PluginRuntime,
    PluginRuntimeConfig, TerminalHoverContext, approve_plugin_trust, extract_hover_token_from_row,
    revoke_plugin_trust,
};
use vt_core::{Cell, CellWidth, ViewportRow};

const K8S_DOCKER_HELPER_MANIFEST: &str = r#"{
    "id": "k8s-docker-helper",
    "name": "K8s & Docker 助手",
    "version": "1.0.0",
    "api_version": 1,
    "entry": "index.js",
    "capabilities": ["commands", "terminal-hover"],
    "priority": 40,
    "description": "Recognize K8s Pod names and Docker container IDs on hover and contribute safe Cmd+K commands."
}"#;

const K8S_DOCKER_HELPER_JS: &str = r#"
const K8S_POD_RE = /^[a-z0-9](?:[a-z0-9-]{0,40})-[a-f0-9]{6,10}-[a-z0-9]{5}$/;
const DOCKER_ID_RE = /^[a-f0-9]{12,64}$/;

module.exports = {
  listCommands(ctx) {
    const host = ctx && ctx.hostLabel ? ctx.hostLabel : "current-host";
    const env = ctx && ctx.environment ? ctx.environment : "dev";
    return [
      {
        id: "k8s-get-pods",
        title: "查看集群 Pod 列表 (" + host + ")",
        subtitle: "kubectl get pods -A · " + env,
        keywords: ["k8s", "kubectl", "pod", env],
        action: {
          type: "insert_snippet_draft",
          text: "kubectl get pods -A -o wide\n",
        },
      },
      {
        id: "docker-ps",
        title: "列出运行中的 Docker 容器",
        subtitle: "docker ps --format table",
        keywords: ["docker", "container", "ps"],
        action: {
          type: "copy_text",
          text: "docker ps --format 'table {{.ID}}\\t{{.Names}}\\t{{.Status}}'",
        },
      },
      {
        id: "k8s-docs",
        title: "打开 Kubernetes 文档",
        subtitle: "https://kubernetes.io/docs/reference/kubectl/",
        keywords: ["docs", "kubectl", "help"],
        action: {
          type: "open_url",
          url: "https://kubernetes.io/docs/reference/kubectl/",
        },
      },
    ];
  },

  recognizeHover(ctx) {
    if (!ctx || !ctx.token) {
      return null;
    }
    const token = String(ctx.token);
    const env = ctx.environment || "dev";
    if (K8S_POD_RE.test(token)) {
      return {
        badge: "K8S POD",
        title: token,
        details: [
          "识别为 Kubernetes Pod 名称 (" + env + ")",
          "所在主机: " + (ctx.hostLabel || "未知"),
        ],
        actions: [
          {
            id: "tail-logs",
            label: "填入日志命令草稿",
            action: {
              type: "insert_snippet_draft",
              text: "kubectl logs -f " + token + "\r\n",
            },
          },
          {
            id: "copy-pod",
            label: "复制 Pod 名称",
            action: {
              type: "copy_text",
              text: token,
            },
          },
          {
            id: "open-runbook",
            label: "排障手册",
            action: {
              type: "open_url",
              url: "https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod/",
            },
          },
        ],
      };
    }
    if (DOCKER_ID_RE.test(token)) {
      const shortId = token.slice(0, 12);
      return {
        badge: "DOCKER",
        title: shortId,
        details: ["识别为 Docker 容器 ID"],
        actions: [
          {
            id: "inspect-draft",
            label: "填入 Inspect 草稿",
            action: {
              type: "insert_snippet_draft",
              text: "docker inspect " + shortId,
            },
          },
          {
            id: "copy-id",
            label: "复制容器 ID",
            action: {
              type: "copy_text",
              text: shortId,
            },
          },
        ],
      };
    }
    return null;
  },
};
"#;

fn write_plugin(root: &Path, dir_name: &str, manifest_json: &str, script: &str) {
    let dir = root.join(dir_name);
    std::fs::create_dir_all(&dir).expect("create plugin dir");
    std::fs::write(dir.join("plugin.json"), manifest_json).expect("write plugin.json");
    std::fs::write(dir.join("index.js"), script).expect("write index.js");
}

fn wait_for_discovered(rt: &mut PluginRuntime, expected_count: usize) {
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let _ = rt.ingest_hot_reloads();
        if rt.discovered_plugins().len() == expected_count {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let _ = rt.ingest_hot_reloads();
    assert_eq!(
        rt.discovered_plugins().len(),
        expected_count,
        "timed out waiting for plugin discovery; status={:?}",
        rt.status_projection()
    );
}

fn approve_all(rt: &mut PluginRuntime, settings: &mut PluginSettings) {
    let discovered: Vec<_> = rt
        .discovered_plugins()
        .iter()
        .filter_map(|p| Some((p.manifest.clone()?, p.sha256.clone()?)))
        .collect();
    for (manifest, sha256) in discovered {
        approve_plugin_trust(settings, &manifest, &sha256);
    }
    rt.apply_settings(settings.clone());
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

#[test]
fn k8s_and_docker_fixture_plugin_contributes_commands_and_hover_cards_only_when_trusted() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");
    write_plugin(
        temp.path(),
        "k8s-docker-helper",
        K8S_DOCKER_HELPER_MANIFEST,
        K8S_DOCKER_HELPER_JS,
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_discovered(&mut rt, 1);

    let cmd_ctx = PluginCommandContext {
        host_label: Some("prod-k8s-01".to_owned()),
        environment: Some(Environment::Prod),
        cwd: Some("/srv/app".to_owned()),
        connected: true,
    };

    // Untrusted plugin MUST NOT execute `listCommands` or `recognizeHover`.
    assert!(rt.collect_commands(&cmd_ctx).is_empty());
    assert!(!rt.has_active_commands_plugins());
    assert!(!rt.has_active_terminal_hover_plugins());

    // Approve trust lock.
    let mut settings = PluginSettings::default();
    approve_all(&mut rt, &mut settings);
    assert!(rt.has_active_commands_plugins());
    assert!(rt.has_active_terminal_hover_plugins());
    assert_eq!(rt.commands_generation(), 1);
    assert_eq!(rt.terminal_hover_generation(), 1);

    // Verify `listCommands(ctx)` strips trailing `\n` from `InsertSnippetDraft` and preserves safe actions.
    let commands = rt.collect_commands(&cmd_ctx);
    assert_eq!(commands.len(), 3);
    assert_eq!(commands[0].plugin_id, "k8s-docker-helper");
    assert_eq!(commands[0].command_id, "k8s-get-pods");
    assert!(commands[0].title.contains("prod-k8s-01"));
    assert_eq!(
        commands[0].action,
        PluginSafeAction::InsertSnippetDraft {
            text: "kubectl get pods -A -o wide".to_owned(),
        },
        "trailing newline MUST be stripped from InsertSnippetDraft so it never auto-executes"
    );
    assert!(matches!(
        commands[1].action,
        PluginSafeAction::CopyText { .. }
    ));
    assert_eq!(
        commands[2].action,
        PluginSafeAction::OpenUrl {
            url: "https://kubernetes.io/docs/reference/kubectl/".to_owned(),
        }
    );

    // Verify CJK wide-character column mapping + K8s Pod hover recognition.
    // "状态 " = 2+2+1 = 5 cols, so pod starts at col 5 and ends at col 5 + 29 - 1 = 33.
    let pod_name = "payments-api-7d9f8c5b6d-x2k9p";
    let vrow = make_row(&format!("状态 {pod_name} Running"), 80);
    let (line, token, start_col, end_col) =
        extract_hover_token_from_row(&vrow, 10).expect("extract pod token");
    assert_eq!(token, pod_name);
    assert_eq!(start_col, 5);
    assert_eq!(end_col, 5 + pod_name.len() as u16 - 1);

    let pod_card = rt
        .recognize_terminal_hover(&TerminalHoverContext {
            line,
            token,
            col: 10,
            token_start_col: start_col,
            token_end_col: end_col,
            host_label: Some("prod-k8s-01".to_owned()),
            environment: Environment::Prod,
        })
        .expect("recognize K8s Pod");
    assert_eq!(pod_card.plugin_id, "k8s-docker-helper");
    assert_eq!(pod_card.badge, "K8S POD");
    assert_eq!(pod_card.title, pod_name);
    assert_eq!(pod_card.start_col, start_col);
    assert_eq!(pod_card.end_col, end_col);
    assert_eq!(pod_card.actions.len(), 3);
    assert_eq!(
        pod_card.actions[0].action,
        PluginSafeAction::InsertSnippetDraft {
            text: format!("kubectl logs -f {pod_name}"),
        },
        "hover card InsertSnippetDraft MUST strip \\r\\n"
    );

    // Verify Docker container ID hover recognition.
    let docker_row = make_row("CONTAINER a1b2c3d4e5f6 Up 3 hours", 80);
    let (dline, dtok, ds, de) =
        extract_hover_token_from_row(&docker_row, 12).expect("extract docker id");
    assert_eq!(dtok, "a1b2c3d4e5f6");
    let docker_card = rt
        .recognize_terminal_hover(&TerminalHoverContext {
            line: dline,
            token: dtok,
            col: 12,
            token_start_col: ds,
            token_end_col: de,
            host_label: Some("dev-docker-01".to_owned()),
            environment: Environment::Dev,
        })
        .expect("recognize Docker container ID");
    assert_eq!(docker_card.badge, "DOCKER");
    assert_eq!(docker_card.title, "a1b2c3d4e5f6");
    assert_eq!(docker_card.actions.len(), 2);

    // Revoking trust unmounts both capabilities immediately.
    revoke_plugin_trust(&mut settings, "k8s-docker-helper");
    rt.apply_settings(settings);
    assert!(!rt.has_active_commands_plugins());
    assert!(!rt.has_active_terminal_hover_plugins());
    assert!(rt.collect_commands(&cmd_ctx).is_empty());
}

#[test]
fn unsafe_url_schemes_and_oversized_outputs_are_rejected_per_plugin() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // Bad URL plugin: tries file://, javascript:, http:// alongside 1 valid https:// command,
    // and returns a file:// hover card action.
    write_plugin(
        temp.path(),
        "unsafe-urls",
        r#"{
            "id": "unsafe-urls",
            "name": "Unsafe URLs",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["commands", "terminal-hover"],
            "priority": 10
        }"#,
        r#"
module.exports = {
  listCommands() {
    return [
      { id: "bad-file", title: "Local File", action: { type: "open_url", url: "file:///etc/passwd" } },
      { id: "bad-js", title: "XSS", action: { type: "open_url", url: "javascript:alert(1)" } },
      { id: "bad-http", title: "Plain HTTP", action: { type: "open_url", url: "http://example.com" } },
      { id: "good-https", title: "Safe HTTPS", action: { type: "open_url", url: "https://example.com/safe" } },
    ];
  },
  recognizeHover(ctx) {
    if (ctx.token === "trigger-bad-url") {
      return {
        badge: "BAD",
        title: "Bad URL Hover",
        actions: [
          { id: "open", label: "Open", action: { type: "open_url", url: "javascript:alert(1)" } }
        ]
      };
    }
    return null;
  }
};
"#,
    );

    // Oversized plugin: returns > MAX_PLUGIN_COMMANDS_PER_PLUGIN commands and an oversized hover title.
    let too_many_count = MAX_PLUGIN_COMMANDS_PER_PLUGIN + 5;
    let oversized_title_len = MAX_PLUGIN_TITLE_LEN + 20;
    write_plugin(
        temp.path(),
        "oversized-output",
        r#"{
            "id": "oversized-output",
            "name": "Oversized Output",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["commands", "terminal-hover"],
            "priority": 20
        }"#,
        &format!(
            r#"
module.exports = {{
  listCommands() {{
    const arr = [];
    for (let i = 0; i < {too_many_count}; i++) {{
      arr.push({{ id: "cmd-" + i, title: "Cmd " + i, action: {{ type: "copy_text", text: "x" }} }});
    }}
    return arr;
  }},
  recognizeHover(ctx) {{
    if (ctx.token === "trigger-oversized") {{
      return {{
        badge: "BIG",
        title: "X".repeat({oversized_title_len}),
      }};
    }}
    return null;
  }}
}};
"#
        ),
    );

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    wait_for_discovered(&mut rt, 2);
    let mut settings = PluginSettings::default();
    approve_all(&mut rt, &mut settings);

    // Only the single valid `https://` command survives; all unsafe URLs and the oversized list are rejected.
    let commands = rt.collect_commands(&PluginCommandContext::default());
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].command_id, "good-https");
    assert!(
        rt.external_plugin_error("unsafe-urls")
            .is_some_and(|e| e.contains("https://")),
        "expected invalid URL diagnostic on unsafe-urls, got {:?}",
        rt.external_plugin_error("unsafe-urls")
    );
    assert!(
        rt.external_plugin_error("oversized-output")
            .is_some_and(|e| e.contains("max")),
        "expected oversized list diagnostic on oversized-output, got {:?}",
        rt.external_plugin_error("oversized-output")
    );

    // Bad URL hover card rejected cleanly.
    let bad_hover = rt.recognize_terminal_hover(&TerminalHoverContext {
        line: "trigger-bad-url".to_owned(),
        token: "trigger-bad-url".to_owned(),
        col: 2,
        token_start_col: 0,
        token_end_col: 14,
        host_label: None,
        environment: Environment::Dev,
    });
    assert!(bad_hover.is_none());

    // Oversized hover title rejected cleanly.
    let big_hover = rt.recognize_terminal_hover(&TerminalHoverContext {
        line: "trigger-oversized".to_owned(),
        token: "trigger-oversized".to_owned(),
        col: 2,
        token_start_col: 0,
        token_end_col: 16,
        host_label: None,
        environment: Environment::Dev,
    });
    assert!(big_hover.is_none());
}

#[test]
fn runaway_hover_and_command_loops_abort_within_budget_without_disrupting_siblings_or_builtins() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // Priority 10: infinite loop in `recognizeHover`, healthy `listCommands`.
    write_plugin(
        temp.path(),
        "runaway-hover",
        r#"{
            "id": "runaway-hover",
            "name": "Runaway Hover",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["commands", "terminal-hover"],
            "priority": 10
        }"#,
        r#"
module.exports = {
  listCommands() {
    return [
      { id: "still-works", title: "Primary VM Still Alive", action: { type: "copy_text", text: "ok" } }
    ];
  },
  recognizeHover() {
    while (true) {}
  }
};
"#,
    );

    // Priority 20: healthy fallback hover & command plugin.
    write_plugin(
        temp.path(),
        "healthy-fallback",
        r#"{
            "id": "healthy-fallback",
            "name": "Healthy Fallback",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["commands", "terminal-hover"],
            "priority": 20
        }"#,
        r#"
module.exports = {
  listCommands() {
    return [
      { id: "fallback-cmd", title: "Fallback Cmd", action: { type: "copy_text", text: "fb" } }
    ];
  },
  recognizeHover(ctx) {
    if (ctx.token === "a1b2c3d4e5f6") {
      return { badge: "DOCKER", title: ctx.token };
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

    wait_for_discovered(&mut rt, 2);
    let mut settings = PluginSettings::default();
    approve_all(&mut rt, &mut settings);

    // Runaway hover aborts fast and sibling plugin still recognizes the token.
    let started = Instant::now();
    let card = rt
        .recognize_terminal_hover(&TerminalHoverContext {
            line: "id a1b2c3d4e5f6".to_owned(),
            token: "a1b2c3d4e5f6".to_owned(),
            col: 5,
            token_start_col: 3,
            token_end_col: 14,
            host_label: None,
            environment: Environment::Dev,
        })
        .expect("healthy sibling plugin must still match after runaway plugin aborts");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "tight hover budget must abort runaway loop rapidly, took {elapsed:?}"
    );
    assert_eq!(card.plugin_id, "healthy-fallback");
    assert!(
        rt.external_plugin_error("runaway-hover").is_some(),
        "runaway-hover must record a budget violation diagnostic"
    );

    // Primary VM for `listCommands` stays completely unaffected by `hover_vm` fault!
    let commands = rt.collect_commands(&PluginCommandContext::default());
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0].command_id, "still-works");
    assert_eq!(commands[1].command_id, "fallback-cmd");

    // Built-in Danger Guard remains 100% intact.
    let verdict = rt
        .check_danger(&DangerCheckContext {
            command_line: "rm -rf /".to_owned(),
            source: CommandBatchSource::TerminalEnter,
            environment: Environment::Prod,
            is_alt_screen: false,
            osc133_passthrough: false,
            strict_prod_mode: false,
        })
        .expect("built-in danger guard");
    assert!(matches!(
        verdict,
        DangerGuardVerdict::Block {
            severity: DangerSeverity::Critical,
            ..
        }
    ));
}
