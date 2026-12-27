use std::collections::HashSet;
use std::fs;
use std::time::{Duration, Instant};

use app_kernel::{
    Environment, HostId, LOCAL_SHELL_HOST_ID, PLUGIN_PROVIDER_HOST_ID_PREFIX, PluginCapability,
    PluginSettings, is_plugin_provider_host_id, synthetic_plugin_provider_host_id,
};
use plugin_runtime::{
    HostProviderContext, HostProviderInput, MAX_HOSTS_PER_PROVIDER, MAX_PROVIDER_STRING_BYTES,
    VmLimits, approve_plugin_trust, evaluate_host_provider, evaluate_host_providers,
    extract_trusted_host_providers, scan_plugins_root, set_trusted_plugin_enabled,
};

fn provider_input(id: &str, name: &str, source: &str) -> HostProviderInput {
    HostProviderInput {
        provider_id: id.to_owned(),
        provider_name: name.to_owned(),
        sha256: "deadbeef".to_owned(),
        source: source.to_owned(),
        priority: 100,
    }
}

#[test]
fn valid_host_provider_discovers_entries_from_object_and_array_shapes() {
    let obj_source = r#"
module.exports = {
  discoverHosts(ctx) {
    return {
      hosts: [
        {
          alias: "ts-prod-db",
          label: "Tailscale\nProd\tDB",
          hostname: "100.64.0.10",
          port: 2222,
          user: "ops",
          environment: "prod",
          group_name: "Tailscale DB",
          tags: ["tailscale", "db", "DB", "  "],
          jump_chain: ["bastion-01"]
        },
        {
          alias: "ts-dev-web",
          hostname: "100.64.0.11"
        },
        {
          alias: "ts-prod-db",
          hostname: "100.64.0.99"
        }
      ]
    };
  }
};
"#;

    let input = provider_input("tailscale-inventory", "Tailscale", obj_source);
    let ctx = HostProviderContext::new("tailscale-inventory", 1_700_000_000);
    let result = evaluate_host_provider(&input, &ctx, VmLimits::default());

    assert!(
        result.error.is_none(),
        "unexpected error: {:?}",
        result.error
    );
    assert_eq!(result.provider_id, "tailscale-inventory");
    assert_eq!(result.provider_name, "Tailscale");
    assert_eq!(result.refreshed_epoch_secs, 1_700_000_000);
    assert_eq!(
        result.hosts.len(),
        2,
        "duplicate alias within provider must deduplicate"
    );

    let first = &result.hosts[0];
    assert_eq!(first.alias, "ts-prod-db");
    assert_eq!(
        first.label, "TailscaleProdDB",
        "control characters must be stripped from label"
    );
    assert_eq!(first.hostname, "100.64.0.10");
    assert_eq!(first.port, 2222);
    assert_eq!(first.user.as_deref(), Some("ops"));
    assert_eq!(first.environment, Environment::Prod);
    assert_eq!(first.group_name.as_deref(), Some("Tailscale DB"));
    assert_eq!(first.tags, vec!["tailscale".to_owned(), "db".to_owned()]);
    assert_eq!(first.jump_chain, vec!["bastion-01".to_owned()]);

    let second = &result.hosts[1];
    assert_eq!(second.alias, "ts-dev-web");
    assert_eq!(second.label, "ts-dev-web");
    assert_eq!(second.hostname, "100.64.0.11");
    assert_eq!(second.port, 22);
    assert_eq!(second.user, None);
    assert_eq!(second.environment, Environment::Dev);

    // Direct array shape is also accepted.
    let arr_source = r#"
module.exports = {
  discoverHosts() {
    return [
      { alias: "k8s-node-1", hostname: "10.20.0.1", environment: "staging", groupName: "Cluster A", jumpChain: ["jump@gw:2200"] }
    ];
  }
};
"#;
    let arr_res = evaluate_host_provider(
        &provider_input("k8s-nodes", "Kubernetes", arr_source),
        &HostProviderContext::new("k8s-nodes", 1_700_000_001),
        VmLimits::default(),
    );
    assert!(
        arr_res.error.is_none(),
        "unexpected error: {:?}",
        arr_res.error
    );
    assert_eq!(arr_res.hosts.len(), 1);
    assert_eq!(arr_res.hosts[0].environment, Environment::Staging);
    assert_eq!(arr_res.hosts[0].group_name.as_deref(), Some("Cluster A"));
    assert_eq!(arr_res.hosts[0].jump_chain, vec!["jump@gw:2200".to_owned()]);
}

#[test]
fn host_provider_context_isolates_vault_credentials() {
    let inspector_source = r#"
module.exports = {
  discoverHosts(ctx) {
    const keys = Object.keys(ctx).sort().join(",");
    const forbidden = [
      "password",
      "passphrase",
      "privateKey",
      "private_key",
      "totp",
      "totpSecret",
      "vault",
      "vaultData",
      "secrets"
    ];
    for (let i = 0; i < forbidden.length; i++) {
      if (ctx[forbidden[i]] !== undefined) {
        throw new Error("credential leaked: " + forbidden[i]);
      }
    }
    return {
      hosts: [
        {
          alias: "ctx-check",
          label: keys + "|" + ctx.providerId + "|" + String(ctx.nowEpochSecs),
          hostname: "127.0.0.1"
        }
      ]
    };
  }
};
"#;

    let ctx = HostProviderContext::new("iso-check", 123_456);
    let res = evaluate_host_provider(
        &provider_input("iso-check", "Isolation Check", inspector_source),
        &ctx,
        VmLimits::default(),
    );
    assert!(res.error.is_none(), "unexpected error: {:?}", res.error);
    assert_eq!(res.hosts.len(), 1);
    assert_eq!(
        res.hosts[0].label,
        "config,nowEpochSecs,providerId|iso-check|123456"
    );
}

#[test]
fn host_provider_rejects_malformed_outputs_and_enforces_caps() {
    let limits = VmLimits {
        max_steps: 200_000,
        ..VmLimits::default()
    };

    // 1. Exceeding MAX_HOSTS_PER_PROVIDER cap (> 500) is rejected.
    let too_many_source = format!(
        r#"
module.exports = {{
  discoverHosts() {{
    const hosts = [];
    for (let i = 0; i < {}; i++) {{
      hosts.push({{ alias: "h-" + i, hostname: "10.0.0.1" }});
    }}
    return {{ hosts }};
  }}
}};
"#,
        MAX_HOSTS_PER_PROVIDER + 1
    );
    let cap_res = evaluate_host_provider(
        &provider_input("too-many", "Too Many", &too_many_source),
        &HostProviderContext::new("too-many", 1),
        limits,
    );
    assert!(cap_res.hosts.is_empty());
    assert!(
        cap_res
            .error
            .as_deref()
            .is_some_and(|e| e.contains("exceeding maximum cap")),
        "expected cap error, got {:?}",
        cap_res.error
    );

    // 2. Empty alias rejected.
    let empty_alias = evaluate_host_provider(
        &provider_input(
            "bad-alias",
            "Bad Alias",
            r#"module.exports = { discoverHosts() { return [{ alias: "   ", hostname: "10.0.0.1" }]; } };"#,
        ),
        &HostProviderContext::new("bad-alias", 1),
        VmLimits::default(),
    );
    assert!(empty_alias.hosts.is_empty());
    assert!(empty_alias.error.is_some());

    // 3. Invalid ports (0, 65536, string, fractional) rejected.
    for bad_port in ["0", "65536", "\"22\"", "22.5", "-1"] {
        let src = format!(
            r#"module.exports = {{ discoverHosts() {{ return [{{ alias: "a", hostname: "10.0.0.1", port: {bad_port} }}]; }} }};"#
        );
        let res = evaluate_host_provider(
            &provider_input("bad-port", "Bad Port", &src),
            &HostProviderContext::new("bad-port", 1),
            VmLimits::default(),
        );
        assert!(
            res.error.is_some() && res.hosts.is_empty(),
            "expected port `{bad_port}` to be rejected, got {res:?}"
        );
    }

    // 4. Overlong alias rejected; overlong label truncated safely to MAX_PROVIDER_STRING_BYTES.
    let overlong = "a".repeat(MAX_PROVIDER_STRING_BYTES + 10);
    let bad_alias_len = format!(
        r#"module.exports = {{ discoverHosts() {{ return [{{ alias: "{overlong}", hostname: "10.0.0.1" }}]; }} }};"#
    );
    let len_res = evaluate_host_provider(
        &provider_input("long-alias", "Long Alias", &bad_alias_len),
        &HostProviderContext::new("long-alias", 1),
        VmLimits::default(),
    );
    assert!(len_res.error.is_some());

    let long_label_src = format!(
        r#"module.exports = {{ discoverHosts() {{ return [{{ alias: "ok-host", label: "{overlong}", hostname: "10.0.0.1" }}]; }} }};"#
    );
    let label_res = evaluate_host_provider(
        &provider_input("long-label", "Long Label", &long_label_src),
        &HostProviderContext::new("long-label", 1),
        VmLimits::default(),
    );
    assert!(label_res.error.is_none());
    assert_eq!(label_res.hosts[0].label.len(), MAX_PROVIDER_STRING_BYTES);

    // 5. Non-array/non-object return value rejected.
    let bad_shape = evaluate_host_provider(
        &provider_input(
            "bad-shape",
            "Bad Shape",
            r#"module.exports = { discoverHosts() { return "not-hosts"; } };"#,
        ),
        &HostProviderContext::new("bad-shape", 1),
        VmLimits::default(),
    );
    assert!(bad_shape.error.is_some());
    assert!(bad_shape.hosts.is_empty());
}

#[test]
fn infinite_loop_provider_is_contained_without_affecting_sibling_providers() {
    let bad = provider_input(
        "spin-provider",
        "Runaway Provider",
        r#"module.exports = { discoverHosts() { while (true) {} } };"#,
    );
    let good = provider_input(
        "good-provider",
        "Good Provider",
        r#"module.exports = { discoverHosts() { return [{ alias: "healthy-node", hostname: "10.1.2.3" }]; } };"#,
    );

    let limits = VmLimits {
        max_steps: 25_000,
        slice_ms: 25,
        ..VmLimits::default()
    };
    let start = Instant::now();
    let results = evaluate_host_providers(&[bad, good], 999, limits);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "infinite-loop host provider must abort quickly within VM budget"
    );

    assert_eq!(results.len(), 2);
    assert_eq!(results[0].provider_id, "spin-provider");
    assert!(results[0].hosts.is_empty());
    assert!(
        results[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("budget")
                || e.contains("StepExceeded")
                || e.contains("SliceExceeded")),
        "expected budget error for runaway provider, got {:?}",
        results[0].error
    );

    assert_eq!(results[1].provider_id, "good-provider");
    assert!(results[1].error.is_none());
    assert_eq!(results[1].hosts.len(), 1);
    assert_eq!(results[1].hosts[0].alias, "healthy-node");
}

#[test]
fn synthetic_provider_host_id_uses_reserved_bit_space_and_never_collides() {
    let mut seen = HashSet::new();
    for provider in ["tailscale", "aws-ec2", "docker-local"] {
        for alias in ["app-1", "app-2", "db-prod", "bastion"] {
            let id1 = synthetic_plugin_provider_host_id(provider, alias);
            let id2 = synthetic_plugin_provider_host_id(provider, alias);
            assert_eq!(id1, id2, "synthetic provider HostId must be deterministic");
            assert_eq!(
                id1.0 & PLUGIN_PROVIDER_HOST_ID_PREFIX,
                PLUGIN_PROVIDER_HOST_ID_PREFIX,
                "bits 63 & 62 must be set"
            );
            assert_ne!(
                id1, LOCAL_SHELL_HOST_ID,
                "must never collide with LOCAL_SHELL_HOST_ID"
            );
            assert!(is_plugin_provider_host_id(id1));
            assert!(id1.0 >= (3u64 << 62));
            assert!(
                seen.insert(id1),
                "distinct (provider, alias) pairs must map to unique IDs"
            );
        }
    }

    // Verify other bit-spaces are strictly disjoint.
    assert!(!is_plugin_provider_host_id(HostId(1)));
    assert!(!is_plugin_provider_host_id(HostId(1u64 << 62)));
    assert!(!is_plugin_provider_host_id(HostId(2u64 << 62)));
    assert!(!is_plugin_provider_host_id(LOCAL_SHELL_HOST_ID));
}

#[test]
fn extract_trusted_host_providers_enforces_trust_and_enabled_gating() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let p1 = tmp.path().join("prov-b");
    let p2 = tmp.path().join("prov-a");
    fs::create_dir_all(&p1).unwrap();
    fs::create_dir_all(&p2).unwrap();

    fs::write(
        p1.join("plugin.json"),
        r#"{"id":"prov-b","name":"Provider B","version":"1.0.0","api_version":1,"entry":"index.js","capabilities":["host-provider"],"priority":20}"#,
    )
    .unwrap();
    fs::write(
        p1.join("index.js"),
        r#"module.exports = { discoverHosts() { return []; } };"#,
    )
    .unwrap();

    fs::write(
        p2.join("plugin.json"),
        r#"{"id":"prov-a","name":"Provider A","version":"1.0.0","api_version":1,"entry":"index.js","capabilities":["host-provider"],"priority":50}"#,
    )
    .unwrap();
    fs::write(
        p2.join("index.js"),
        r#"module.exports = { discoverHosts() { return []; } };"#,
    )
    .unwrap();

    let discovered = scan_plugins_root(tmp.path(), false);
    assert_eq!(discovered.len(), 2);

    // Before approval: zero providers extracted.
    let mut settings = PluginSettings::default();
    assert!(extract_trusted_host_providers(&discovered, &settings).is_empty());

    // Approve both: ordered by priority (prov-b priority 20 before prov-a priority 50).
    for d in &discovered {
        approve_plugin_trust(
            &mut settings,
            d.manifest.as_ref().unwrap(),
            d.sha256.as_deref().unwrap(),
        );
    }
    let active = extract_trusted_host_providers(&discovered, &settings);
    let ids: Vec<&str> = active.iter().map(|p| p.provider_id.as_str()).collect();
    assert_eq!(ids, vec!["prov-b", "prov-a"]);
    assert_eq!(active[0].provider_name, "Provider B");

    // Disable prov-b: excluded immediately.
    assert!(set_trusted_plugin_enabled(&mut settings, "prov-b", false));
    let remaining = extract_trusted_host_providers(&discovered, &settings);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].provider_id, "prov-a");
    assert!(
        discovered
            .iter()
            .find(|d| d.id() == "prov-a")
            .unwrap()
            .manifest
            .as_ref()
            .unwrap()
            .capabilities
            .contains(&PluginCapability::HostProvider)
    );
}
