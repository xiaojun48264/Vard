use app_kernel::{Environment, HostId, PaneId, PluginCapability, PluginTrustState};
use plugin_runtime::{
    AutoExpectContext, AutoExpectDecision, AutoExpectStage, HostProviderContext,
    PaneHighlightCache, PluginRuntime, PluginRuntimeConfig, VmLimits, approve_plugin_trust,
    bundled_official_plugins, evaluate_host_provider, evaluate_host_providers_with_configs,
    extract_trusted_host_providers, set_trusted_plugin_enabled, validate_plugin_manifest,
};
use vt_core::{Cell, CellWidth, RenderSnapshot, ViewportGrid, ViewportRow};

fn enable_official_pack(runtime: &mut PluginRuntime, plugin_id: &str) {
    let plugin = runtime
        .official_plugins()
        .iter()
        .find(|p| p.id() == plugin_id)
        .unwrap_or_else(|| panic!("missing official pack `{plugin_id}`"))
        .clone();
    let manifest = plugin.manifest.as_ref().expect("official manifest");
    let sha256 = plugin.sha256.as_deref().expect("official sha256");
    let mut settings = runtime.settings().clone();
    approve_plugin_trust(&mut settings, manifest, sha256);
    runtime.apply_settings(settings);
}

fn disable_official_pack(runtime: &mut PluginRuntime, plugin_id: &str) {
    let mut settings = runtime.settings().clone();
    assert!(set_trusted_plugin_enabled(&mut settings, plugin_id, false));
    runtime.apply_settings(settings);
}

fn make_row(text: &str, cols: usize) -> ViewportRow {
    let mut cells = Vec::with_capacity(cols);
    for ch in text.chars() {
        if cells.len() >= cols {
            break;
        }
        cells.push(Cell {
            text: ch.to_string(),
            width: CellWidth::Narrow,
            ..Cell::default()
        });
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
    RenderSnapshot {
        cols,
        rows: rows.len() as u16,
        viewport_offset,
        scrollback_len,
        dirty_rows,
        grid: ViewportGrid {
            rows: rows
                .iter()
                .map(|line| make_row(line, usize::from(cols)))
                .collect(),
            ..ViewportGrid::default()
        },
        ..RenderSnapshot::default()
    }
}

fn expect_ctx(stage: AutoExpectStage, line: &str) -> AutoExpectContext {
    AutoExpectContext {
        pane_id: PaneId(7),
        host_id: HostId(77),
        host_label: "bastion-prod-01".to_owned(),
        environment: Environment::Prod,
        stage,
        line: line.to_owned(),
        totp_code: None,
    }
}

#[test]
fn bundled_official_packs_have_valid_manifests_minimal_capabilities_and_pending_trust() {
    let official = bundled_official_plugins();
    assert_eq!(official.len(), 11, "expected 11 official curated packs");

    let mut host_providers = 0usize;
    let mut log_highlighters = 0usize;
    let mut auto_expects = 0usize;
    for pack in &official {
        assert!(pack.is_official(), "{} must be marked official", pack.id());
        assert!(
            pack.error.is_none(),
            "official pack {} invalid: {:?}",
            pack.id(),
            pack.error
        );
        let manifest = pack.manifest.as_ref().expect("official manifest parsed");
        validate_plugin_manifest(manifest, false).expect("valid ADR-0006 manifest");
        assert_eq!(
            manifest.capabilities.len(),
            1,
            "official pack {} must declare minimal single capability",
            manifest.id
        );
        assert_eq!(manifest.api_version, 1);
        assert_eq!(manifest.entry, "index.js");
        assert_eq!(
            pack.sha256.as_deref().map(str::len),
            Some(64),
            "official pack {} must be SHA-256 locked",
            manifest.id
        );
        assert!(pack.source.as_deref().is_some_and(|src| !src.is_empty()));
        match manifest.capabilities[0] {
            PluginCapability::HostProvider => {
                host_providers += 1;
                assert!(
                    manifest.name.contains("清单"),
                    "official cloud inventory pack `{}` must be named as an inventory importer, got `{}`",
                    manifest.id,
                    manifest.name
                );
                assert!(
                    !manifest.name.contains("发现"),
                    "official cloud inventory pack `{}` must not claim live cloud discovery: `{}`",
                    manifest.id,
                    manifest.name
                );
                assert!(
                    manifest.description.contains("本地只读")
                        && manifest.description.contains("不调用"),
                    "official cloud inventory pack `{}` description must state local read-only inventory semantics: `{}`",
                    manifest.id,
                    manifest.description
                );
                let source = pack.source.as_deref().expect("official source");
                assert!(
                    source.contains(&format!("name: \"{}\"", manifest.name)),
                    "official cloud inventory pack `{}` JS metadata must match manifest name `{}`",
                    manifest.id,
                    manifest.name
                );
                assert!(
                    !source.contains("发现"),
                    "official cloud inventory pack `{}` must not claim live discovery in metadata",
                    manifest.id
                );
            }
            PluginCapability::LogHighlighter => log_highlighters += 1,
            PluginCapability::AutoExpect => auto_expects += 1,
            other => panic!("unexpected capability {other:?} on official pack"),
        }
    }
    assert_eq!(host_providers, 4, "AWS / Alibaba / Tailscale / K8s nodes");
    assert_eq!(
        log_highlighters, 5,
        "Nginx / Docker / systemd / K8s / JVM+Rust"
    );
    assert_eq!(auto_expects, 2, "JumpServer / Teleport");

    let runtime = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot runtime");
    assert_eq!(runtime.official_plugins().len(), 11);
    assert!(runtime.discovered_plugins().is_empty());
    let projection = runtime.status_projection();
    assert_eq!(projection.official_plugins.len(), 11);
    assert!(projection.discovered_plugins.is_empty());
    for summary in &projection.official_plugins {
        assert_eq!(summary.trust_state, PluginTrustState::PendingTrust);
        assert!(!summary.enabled);
        assert!(summary.sha256.is_some());
    }
}

#[test]
fn official_host_providers_project_read_only_hosts_from_credential_free_inventory() {
    let mut runtime = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot runtime");
    for id in [
        "official-aws-ec2-hosts",
        "official-alibaba-ecs-hosts",
        "official-tailscale-hosts",
        "official-k8s-nodes-hosts",
    ] {
        enable_official_pack(&mut runtime, id);
    }
    let inputs = runtime.trusted_host_provider_inputs();
    assert_eq!(inputs.len(), 4);
    assert_eq!(
        inputs
            .iter()
            .map(|i| i.provider_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "official-aws-ec2-hosts",
            "official-alibaba-ecs-hosts",
            "official-tailscale-hosts",
            "official-k8s-nodes-hosts",
        ]
    );

    for input in &inputs {
        let mut ctx = HostProviderContext::new(input.provider_id.clone(), 1_700_000_000);
        ctx.config.insert(
            "inventory".to_owned(),
            "# alias|hostname|port|user|environment|group_name|tags\n\
             prod-web-01|10.10.1.11|2222|deploy|prod|生产集群|web,edge\n\
             dev-db-01|10.10.2.21||ops|staging|预发集群|db"
                .to_owned(),
        );
        ctx.config
            .insert("region".to_owned(), "ap-east-1".to_owned());
        let result = evaluate_host_provider(input, &ctx, VmLimits::default());
        assert!(
            result.error.is_none(),
            "{} failed: {:?}",
            input.provider_id,
            result.error
        );
        assert_eq!(result.hosts.len(), 2, "{}", input.provider_id);
        let prod = &result.hosts[0];
        assert_eq!(prod.alias, "prod-web-01");
        assert_eq!(prod.hostname, "10.10.1.11");
        assert_eq!(prod.port, 2222);
        assert_eq!(prod.user.as_deref(), Some("deploy"));
        assert_eq!(prod.environment, Environment::Prod);
        assert_eq!(prod.group_name.as_deref(), Some("生产集群"));
        assert!(prod.tags.contains(&"web".to_owned()));
        assert!(prod.tags.contains(&"edge".to_owned()));
        let staging = &result.hosts[1];
        assert_eq!(staging.environment, Environment::Staging);
        assert_eq!(staging.port, 22, "blank port must default to 22");
        assert_eq!(staging.group_name.as_deref(), Some("预发集群"));

        // Without injected local inventory the pack is a passive offline projection (zero hosts).
        let empty_ctx = HostProviderContext::new(input.provider_id.clone(), 1_700_000_000);
        let empty = evaluate_host_provider(input, &empty_ctx, VmLimits::default());
        assert!(empty.error.is_none());
        assert!(empty.hosts.is_empty());
    }

    // Disabling a pack removes it from trusted provider inputs deterministically.
    disable_official_pack(&mut runtime, "official-aws-ec2-hosts");
    let remaining: Vec<String> = runtime
        .trusted_host_provider_inputs()
        .into_iter()
        .map(|i| i.provider_id)
        .collect();
    assert!(!remaining.contains(&"official-aws-ec2-hosts".to_owned()));
    assert_eq!(remaining.len(), 3);

    // Official packs never enter credential-bearing context fields.
    let ctx = HostProviderContext::new("official-aws-ec2-hosts", 1);
    assert!(ctx.config.is_empty());
    assert!(
        extract_trusted_host_providers(&runtime.all_discovered_for_test(), runtime.settings())
            .iter()
            .all(|p| p.provider_id != "official-nginx-highlighter")
    );
}

trait RuntimeTestExt {
    fn all_discovered_for_test(&self) -> Vec<plugin_runtime::DiscoveredPlugin>;
}

impl RuntimeTestExt for PluginRuntime {
    fn all_discovered_for_test(&self) -> Vec<plugin_runtime::DiscoveredPlugin> {
        let mut all = self.official_plugins().to_vec();
        all.extend(self.discovered_plugins().iter().cloned());
        all
    }
}

#[test]
fn official_log_highlighter_packs_highlight_domain_rows_and_preserve_dirty_row_caching() {
    let mut runtime = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot runtime");
    for id in [
        "official-nginx-highlighter",
        "official-docker-highlighter",
        "official-systemd-highlighter",
        "official-kubernetes-highlighter",
        "official-java-rust-stacktrace-highlighter",
    ] {
        enable_official_pack(&mut runtime, id);
    }

    let nginx_row = make_row(
        "10.0.0.1 - - [10/Oct/2026:13:55:36 +0800] \"GET /api/v1/orders HTTP/1.1\" 502 157 upstream=api_backend:8080 request_time=0.325",
        160,
    );
    let spans = runtime
        .highlight_viewport_row(&nginx_row)
        .expect("highlight nginx row");
    for kind in [
        "nginx_5xx",
        "nginx_method",
        "nginx_path",
        "nginx_upstream",
        "nginx_timing",
    ] {
        assert!(
            spans.iter().any(|s| s.kind == kind),
            "missing `{kind}` span in {spans:?}"
        );
    }

    let docker_row = make_row(
        "2026-10-10T13:55:36Z container=api-gateway health_status: unhealthy 4f8e2c1a9b7d image pull failed warning",
        140,
    );
    let spans = runtime
        .highlight_viewport_row(&docker_row)
        .expect("highlight docker row");
    for kind in [
        "docker_container_id",
        "docker_health",
        "docker_level",
        "docker_event",
    ] {
        assert!(
            spans.iter().any(|s| s.kind == kind),
            "missing `{kind}` span in {spans:?}"
        );
    }

    let systemd_row = make_row(
        "Oct 10 13:55:36 prod-db-01 systemd[1]: nginx.service: Failed with result 'exit-code' Active: failed PID: 1842",
        160,
    );
    let spans = runtime
        .highlight_viewport_row(&systemd_row)
        .expect("highlight systemd row");
    for kind in [
        "systemd_failed",
        "systemd_unit",
        "systemd_pid",
        "systemd_timestamp",
    ] {
        assert!(
            spans.iter().any(|s| s.kind == kind),
            "missing `{kind}` span in {spans:?}"
        );
    }

    let k8s_row = make_row(
        "Warning BackOff pod/api-gateway-7c9f8d namespace=prod container=api-gateway OOMKilled Normal Scheduled",
        140,
    );
    let spans = runtime
        .highlight_viewport_row(&k8s_row)
        .expect("highlight k8s row");
    for kind in [
        "k8s_warning",
        "k8s_normal",
        "k8s_resource",
        "k8s_namespace",
        "k8s_container",
    ] {
        assert!(
            spans.iter().any(|s| s.kind == kind),
            "missing `{kind}` span in {spans:?}"
        );
    }

    let stack_row = make_row(
        "Caused by: com.example.PaymentException at com.example.Pay.run(Pay.java:42) panicked at src/main.rs:12:5 thread 'main' panicked",
        160,
    );
    let spans = runtime
        .highlight_viewport_row(&stack_row)
        .expect("highlight stack row");
    for kind in ["jvm_exception", "jvm_frame", "jvm_cause", "rust_panic"] {
        assert!(
            spans.iter().any(|s| s.kind == kind),
            "missing `{kind}` span in {spans:?}"
        );
    }

    // Dirty-row cache: initial cold frame evaluates each row once; clean frame does zero work;
    // a single dirty row re-evaluates only that row while official spans stay accurate.
    let mut cache = PaneHighlightCache::default();
    let snap1 = make_snapshot(
        120,
        &[
            "10.0.0.1 \"GET /health HTTP/1.1\" 200 12 request_time=0.002",
            "Warning BackOff pod/api-gateway namespace=prod",
            "plain line",
        ],
        vec![true, true, true],
        0,
        20,
    );
    assert!(cache.update(&mut runtime, &snap1));
    assert_eq!(cache.stats().invalidations, 1);
    assert_eq!(cache.stats().eval_count, 3);
    assert!(
        cache
            .row_spans(0)
            .iter()
            .any(|s| s.kind == "nginx_path" || s.kind == "nginx_timing")
    );
    assert!(cache.row_spans(1).iter().any(|s| s.kind == "k8s_warning"));

    let snap2 = make_snapshot(
        120,
        &[
            "10.0.0.1 \"GET /health HTTP/1.1\" 200 12 request_time=0.002",
            "Warning BackOff pod/api-gateway namespace=prod",
            "plain line",
        ],
        vec![false, false, false],
        0,
        20,
    );
    assert!(!cache.update(&mut runtime, &snap2));
    assert_eq!(
        cache.stats().eval_count,
        3,
        "clean frame must not re-evaluate"
    );
    assert_eq!(cache.stats().cache_hits, 3);

    let snap3 = make_snapshot(
        120,
        &[
            "10.0.0.1 \"GET /health HTTP/1.1\" 200 12 request_time=0.002",
            "Warning BackOff pod/api-gateway namespace=prod",
            "Failed nginx.service PID: 77",
        ],
        vec![false, false, true],
        0,
        20,
    );
    assert!(cache.update(&mut runtime, &snap3));
    assert_eq!(cache.stats().eval_count, 4, "only one dirty row evaluated");
    assert_eq!(cache.stats().cache_hits, 5);
    assert!(
        cache
            .row_spans(2)
            .iter()
            .any(|s| s.kind == "systemd_failed")
    );

    // Disabling all official highlighters removes their spans deterministically.
    for id in [
        "official-nginx-highlighter",
        "official-docker-highlighter",
        "official-systemd-highlighter",
        "official-kubernetes-highlighter",
        "official-java-rust-stacktrace-highlighter",
    ] {
        disable_official_pack(&mut runtime, id);
    }
    let after = runtime
        .highlight_viewport_row(&nginx_row)
        .expect("highlight after disable");
    assert!(
        after.iter().all(|s| !s.kind.starts_with("nginx_")),
        "disabled official highlighter must be unloaded: {after:?}"
    );
}

#[test]
fn official_bastion_auto_expect_templates_are_bounded_rate_limited_and_safe() {
    let mut runtime = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot runtime");
    enable_official_pack(&mut runtime, "official-jumpserver-auto-expect");
    enable_official_pack(&mut runtime, "official-teleport-auto-expect");

    let jump = runtime
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BastionInteraction,
                "JumpServer: please select asset [1-3]:",
            ),
            10.0,
        )
        .expect("jumpserver eval");
    match jump {
        AutoExpectDecision::Send {
            rule_id,
            response,
            summary,
        } => {
            assert_eq!(rule_id, "jumpserver-select-asset");
            assert_eq!(response, "1\r");
            assert!(!summary.is_empty());
        }
        other => panic!("expected JumpServer Send decision, got {other:?}"),
    }

    // Rapid repeat within the shared cooldown window must be rate-limited, not re-sent.
    let rapid = runtime
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BastionInteraction,
                "JumpServer: please select asset [1-3]:",
            ),
            10.1,
        )
        .expect("rapid eval");
    assert!(
        matches!(rapid, AutoExpectDecision::RateLimited { .. }),
        "expected RateLimited, got {rapid:?}"
    );

    let teleport = runtime
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BastionInteraction,
                "Teleport: please select a cluster:",
            ),
            20.0,
        )
        .expect("teleport eval");
    match teleport {
        AutoExpectDecision::Send {
            rule_id, response, ..
        } => {
            assert_eq!(rule_id, "teleport-select-cluster");
            assert_eq!(response, "1\r");
        }
        other => panic!("expected Teleport Send decision, got {other:?}"),
    }

    // Inactive stage and OpenSSH host-key TOFU prompts are never auto-answered.
    let inactive = runtime
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::Inactive,
                "JumpServer: please select asset [1-3]:",
            ),
            30.0,
        )
        .expect("inactive eval");
    assert_eq!(inactive, AutoExpectDecision::NoMatch);
    let tofu = runtime
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BastionInteraction,
                "The authenticity of host 'bastion' can't be established. Are you sure you want to continue connecting (yes/no)?",
            ),
            31.0,
        )
        .expect("tofu eval");
    assert_eq!(tofu, AutoExpectDecision::NoMatch);

    // Unrelated prompts do not match either official template.
    let unknown = runtime
        .evaluate_auto_expect(
            &expect_ctx(
                AutoExpectStage::BastionInteraction,
                "Last login: Fri Oct 10 13:55:36 2026 from 10.0.0.2",
            ),
            40.0,
        )
        .expect("unknown eval");
    assert_eq!(unknown, AutoExpectDecision::NoMatch);
}

#[test]
fn official_host_providers_receive_runtime_supplied_inventory_configs() {
    let mut runtime = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot runtime");
    enable_official_pack(&mut runtime, "official-aws-ec2-hosts");
    let inputs = runtime.trusted_host_provider_inputs();
    assert_eq!(inputs.len(), 1);
    let results = evaluate_host_providers_with_configs(
        &inputs,
        1_700_000_000,
        VmLimits::default(),
        |input| {
            assert_eq!(input.provider_id, "official-aws-ec2-hosts");
            let mut config = std::collections::BTreeMap::new();
            config.insert(
                "inventory".to_owned(),
                "cloud-web-01|10.9.0.8|22|ec2-user|prod|AWS EC2|edge".to_owned(),
            );
            config.insert("region".to_owned(), "ap-east-1".to_owned());
            config
        },
    );
    assert_eq!(results.len(), 1);
    assert!(results[0].error.is_none());
    assert_eq!(results[0].hosts.len(), 1);
    assert_eq!(results[0].hosts[0].alias, "cloud-web-01");
    assert!(results[0].hosts[0].tags.contains(&"ap-east-1".to_owned()));
}

#[test]
fn official_cloud_packs_parse_native_cli_json_exports_offline() {
    let mut runtime = PluginRuntime::new(PluginRuntimeConfig::default()).expect("boot runtime");
    for id in [
        "official-aws-ec2-hosts",
        "official-alibaba-ecs-hosts",
        "official-tailscale-hosts",
        "official-k8s-nodes-hosts",
    ] {
        enable_official_pack(&mut runtime, id);
    }
    let inputs = runtime.trusted_host_provider_inputs();
    let results = evaluate_host_providers_with_configs(
        &inputs,
        1_700_000_000,
        VmLimits::default(),
        |input| {
            let mut config = std::collections::BTreeMap::new();
            let payload = match input.provider_id.as_str() {
                "official-aws-ec2-hosts" => {
                    r#"{"Reservations":[{"Instances":[{"InstanceId":"i-123","PrivateIpAddress":"10.1.0.10","Placement":{"AvailabilityZone":"ap-east-1a"},"Tags":[{"Key":"Name","Value":"aws-prod-api"},{"Key":"Environment","Value":"prod"}]}]}]}"#
                }
                "official-alibaba-ecs-hosts" => {
                    r#"{"Instances":{"Instance":[{"InstanceId":"i-bp1","InstanceName":"ecs-stg-01","RegionId":"cn-hangzhou","VpcAttributes":{"PrivateIpAddress":{"IpAddress":["172.16.0.9"]}},"Tags":{"Tag":[{"TagKey":"env","TagValue":"staging"}]}}]}}"#
                }
                "official-tailscale-hosts" => {
                    r#"{"Peer":{"nodekey:1":{"HostName":"ts-prod-db","TailscaleIPs":["100.64.0.8"],"Tags":["tag:prod","tag:db"]}}}"#
                }
                "official-k8s-nodes-hosts" => {
                    r#"{"items":[{"metadata":{"name":"k8s-worker-01","labels":{"environment":"prod","topology.kubernetes.io/zone":"az-1"}},"status":{"addresses":[{"type":"InternalIP","address":"10.244.1.5"}]}}]}"#
                }
                _ => "",
            };
            config.insert("inventory".to_owned(), payload.to_owned());
            config
        },
    );
    assert_eq!(results.len(), 4);
    for res in &results {
        assert!(
            res.error.is_none(),
            "provider `{}` failed: {:?}",
            res.provider_id,
            res.error
        );
        assert_eq!(
            res.hosts.len(),
            1,
            "provider `{}` expected 1 parsed host",
            res.provider_id
        );
    }
    let by_id = |id: &str| {
        results
            .iter()
            .find(|r| r.provider_id == id)
            .expect("provider")
            .hosts[0]
            .clone()
    };
    assert_eq!(by_id("official-aws-ec2-hosts").alias, "aws-prod-api");
    assert_eq!(
        by_id("official-aws-ec2-hosts").environment,
        Environment::Prod
    );
    assert_eq!(by_id("official-alibaba-ecs-hosts").alias, "ecs-stg-01");
    assert_eq!(
        by_id("official-alibaba-ecs-hosts").environment,
        Environment::Staging
    );
    assert_eq!(by_id("official-tailscale-hosts").hostname, "100.64.0.8");
    assert_eq!(
        by_id("official-tailscale-hosts").environment,
        Environment::Prod
    );
    assert_eq!(by_id("official-k8s-nodes-hosts").hostname, "10.244.1.5");
    assert_eq!(
        by_id("official-k8s-nodes-hosts").environment,
        Environment::Prod
    );
}
