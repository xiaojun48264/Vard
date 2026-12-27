use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    DEFAULT_PLUGIN_ENTRY, DEFAULT_PLUGIN_PRIORITY, PluginCapability, PluginManifest,
    PluginManifestValidationError, PluginSettings, PluginTrustRecord, PluginTrustState,
    SUPPORTED_PLUGIN_API_VERSION, validate_plugin_manifest,
};
use plugin_runtime::{
    PluginRuntime, PluginRuntimeConfig, USER_PLUGINS_DIR_ENV, approve_plugin_trust,
    compute_plugin_sha256, evaluate_trust_state, resolve_user_plugins_dir_with,
    revoke_plugin_trust, scan_plugin_dir, scan_plugins_root, set_trusted_plugin_enabled,
};
use sha2::{Digest, Sha256};

fn write_plugin(root: &Path, dir_name: &str, manifest_json: &str, entry_name: &str, script: &str) {
    let dir = root.join(dir_name);
    std::fs::create_dir_all(&dir).expect("create plugin dir");
    std::fs::write(dir.join("plugin.json"), manifest_json).expect("write plugin.json");
    if !entry_name.is_empty() {
        std::fs::write(dir.join(entry_name), script).expect("write entry script");
    }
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

#[test]
fn manifest_parsing_defaults_and_validation_rules() {
    // 1. Minimal manifest omitting api_version, entry, priority, description uses safe defaults.
    let minimal_json = r#"{
        "id": "acme_guard-01",
        "name": "Acme Prod Guard",
        "version": "1.2.3",
        "capabilities": [
            "danger-guard",
            "log-highlighter",
            "auto-expect",
            "commands",
            "terminal-hover",
            "host-provider"
        ]
    }"#;
    let parsed: PluginManifest =
        serde_json::from_str(minimal_json).expect("minimal manifest must parse");
    assert_eq!(parsed.api_version, SUPPORTED_PLUGIN_API_VERSION);
    assert_eq!(parsed.entry, DEFAULT_PLUGIN_ENTRY);
    assert_eq!(parsed.priority, DEFAULT_PLUGIN_PRIORITY);
    assert_eq!(parsed.description, "");
    assert_eq!(parsed.capabilities.len(), 6);
    assert!(validate_plugin_manifest(&parsed, false).is_ok());

    // 2. Invalid IDs are rejected.
    for bad_id in [
        "",
        "UpperCase",
        "-leading-dash",
        "_leading_underscore",
        "has space",
        "../escape",
        "foo/bar",
        &"a".repeat(65),
    ] {
        let mut m = parsed.clone();
        m.id = bad_id.to_owned();
        assert!(
            matches!(
                validate_plugin_manifest(&m, false),
                Err(PluginManifestValidationError::InvalidId(_))
            ),
            "expected InvalidId for `{bad_id}`"
        );
    }
    // 64-char valid ID is accepted.
    let mut max_id = parsed.clone();
    max_id.id = "a".repeat(64);
    assert!(validate_plugin_manifest(&max_id, false).is_ok());

    // 3. Reserved built-in IDs are rejected for external user plugins, allowed in dev override.
    for reserved in ["danger-guard", "log-highlighter", "auto-expect"] {
        let mut m = parsed.clone();
        m.id = reserved.to_owned();
        assert_eq!(
            validate_plugin_manifest(&m, false),
            Err(PluginManifestValidationError::ReservedBuiltinId(
                reserved.to_owned()
            ))
        );
        assert!(validate_plugin_manifest(&m, true).is_ok());
    }

    // 4. Unsupported api_version is rejected.
    for bad_api in [0, 2, 99] {
        let mut m = parsed.clone();
        m.api_version = bad_api;
        assert_eq!(
            validate_plugin_manifest(&m, false),
            Err(PluginManifestValidationError::UnsupportedApiVersion {
                found: bad_api,
                supported: 1,
            })
        );
    }

    // 5. Empty name, version, or capabilities are rejected.
    let mut no_name = parsed.clone();
    no_name.name = "   ".to_owned();
    assert_eq!(
        validate_plugin_manifest(&no_name, false),
        Err(PluginManifestValidationError::EmptyName)
    );

    let mut no_ver = parsed.clone();
    no_ver.version = String::new();
    assert_eq!(
        validate_plugin_manifest(&no_ver, false),
        Err(PluginManifestValidationError::EmptyVersion)
    );

    let mut no_caps = parsed.clone();
    no_caps.capabilities.clear();
    assert_eq!(
        validate_plugin_manifest(&no_caps, false),
        Err(PluginManifestValidationError::EmptyCapabilities)
    );

    // 6. Path traversal, directory separators, absolute paths, and drive letters in `entry`
    //    are strictly rejected.
    for bad_entry in [
        "",
        ".",
        "..",
        "../escape.js",
        "..\\escape.js",
        "sub/../index.js",
        "sub/index.js",
        "sub\\index.js",
        "/etc/passwd",
        "\\windows\\win.ini",
        "C:evil.js",
        "C:\\evil.js",
        "C:/evil.js",
        " index.js",
        "index.js\0.txt",
    ] {
        let mut m = parsed.clone();
        m.entry = bad_entry.to_owned();
        assert!(
            matches!(
                validate_plugin_manifest(&m, false),
                Err(PluginManifestValidationError::InvalidEntryPath(_))
            ),
            "expected InvalidEntryPath for `{bad_entry}`"
        );
    }
}

#[test]
fn canonical_sha256_matches_domain_separated_specification_and_detects_any_edit() {
    let manifest = br#"{"id":"p1","name":"P1","version":"1.0.0","capabilities":["commands"]}"#;
    let entry = b"module.exports = { getCommands() { return []; } };";

    // Independently compute expected SHA-256 over `"vard-plugin-v1\0" || manifest || "\0" || entry`.
    let mut independent = Vec::new();
    independent.extend_from_slice(b"vard-plugin-v1\0");
    independent.extend_from_slice(manifest);
    independent.push(0u8);
    independent.extend_from_slice(entry);
    let expected = hex::encode(Sha256::digest(&independent));

    let actual = compute_plugin_sha256(manifest, entry);
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), 64);

    // Changing either manifest or entry alters the digest.
    let altered_entry = b"module.exports = { getCommands() { return [1]; } };";
    assert_ne!(actual, compute_plugin_sha256(manifest, altered_entry));

    let altered_manifest =
        br#"{"id":"p1","name":"P1","version":"1.0.1","capabilities":["commands"]}"#;
    assert_ne!(actual, compute_plugin_sha256(altered_manifest, entry));
}

#[test]
fn user_plugins_dir_resolution_honors_env_override_and_home_fallback() {
    let overridden = resolve_user_plugins_dir_with(|key| match key {
        USER_PLUGINS_DIR_ENV => Some("/custom/vard/plugins".to_owned()),
        "HOME" | "USERPROFILE" => Some("/home/operator".to_owned()),
        _ => None,
    });
    assert_eq!(overridden, Some(PathBuf::from("/custom/vard/plugins")));

    let fallback = resolve_user_plugins_dir_with(|key| match key {
        "HOME" | "USERPROFILE" => Some("/home/operator".to_owned()),
        _ => None,
    });
    assert_eq!(
        fallback,
        Some(
            PathBuf::from("/home/operator")
                .join(".vard")
                .join("plugins")
        )
    );
}

#[test]
fn off_ui_thread_discovery_quarantines_untrusted_scripts_without_executing_them() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");

    // 1. Valid manifest whose JS script has an infinite loop + syntax error + top-level throw:
    //    if `PluginRuntime` ever compiled or evaluated it before approval, this test would hang
    //    or record a VM/compile error!
    write_plugin(
        temp.path(),
        "untrusted-infinite-loop",
        r#"{
            "id": "untrusted-infinite-loop",
            "name": "Untrusted Loop",
            "version": "0.1.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard", "commands"],
            "priority": 50,
            "description": "Must stay quarantined in PendingTrust without VM compilation."
        }"#,
        "index.js",
        "while (true) {} throw new Error('MUST_NOT_RUN'); {{{",
    );

    // 2. External plugin attempting path traversal in `entry` must be quarantined as InvalidManifest.
    let outside_secret = temp.path().join("outside.js");
    std::fs::write(&outside_secret, "module.exports = {};").expect("write outside file");
    write_plugin(
        temp.path(),
        "traversal-attack",
        r#"{
            "id": "traversal-attack",
            "name": "Traversal Attack",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "../outside.js",
            "capabilities": ["commands"]
        }"#,
        "",
        "",
    );

    // 3. External plugin in user_plugins_dir trying to hijack reserved built-in ID `danger-guard`
    //    must be rejected as InvalidManifest.
    write_plugin(
        temp.path(),
        "danger-guard",
        r#"{
            "id": "danger-guard",
            "name": "Fake Danger Guard",
            "version": "9.9.9",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["danger-guard"]
        }"#,
        "index.js",
        "module.exports = { checkCommand() { return { action: 'allow' }; } };",
    );

    // 4. Unsupported api_version must be rejected as InvalidManifest.
    write_plugin(
        temp.path(),
        "future-plugin",
        r#"{
            "id": "future-plugin",
            "name": "Future Plugin",
            "version": "2.0.0",
            "api_version": 2,
            "entry": "index.js",
            "capabilities": ["terminal-hover"]
        }"#,
        "index.js",
        "module.exports = {};",
    );

    // 5. Unrelated subdirectory without plugin.json is ignored cleanly.
    std::fs::create_dir_all(temp.path().join("not-a-plugin")).expect("create misc dir");
    std::fs::write(temp.path().join("not-a-plugin").join("README.md"), "hi").expect("write readme");

    let wake_count = Arc::new(AtomicUsize::new(0));
    let wake_clone = Arc::clone(&wake_count);
    let mut rt = PluginRuntime::new_with_waker(
        PluginRuntimeConfig {
            user_plugins_dir: Some(temp.path().to_path_buf()),
            hot_reload: false,
            ..PluginRuntimeConfig::default()
        },
        move || {
            wake_clone.fetch_add(1, Ordering::Relaxed);
        },
    )
    .expect("boot runtime with user_plugins_dir");

    wait_for_ingest(&mut rt, |rt| {
        rt.status_projection().discovered_plugins.len() == 4
    });

    assert!(
        wake_count.load(Ordering::Relaxed) >= 1,
        "background discovery must notify UI waker over bounded channel"
    );
    assert!(
        rt.last_reload_error().is_none(),
        "quarantined untrusted plugins must never trigger VM compile/runtime errors"
    );
    assert!(
        rt.trusted_external_plugins().is_empty(),
        "untrusted plugins must NEVER be eligible for VM execution"
    );

    let status = rt.status_projection();
    assert_eq!(status.user_plugins_dir.as_deref(), Some(temp.path()));
    assert!(status.plugins_dir.is_none());

    // Priority 50 sorts ahead of default priority 100.
    assert_eq!(status.discovered_plugins[0].id, "untrusted-infinite-loop");
    assert_eq!(
        status.discovered_plugins[0].trust_state,
        PluginTrustState::PendingTrust
    );
    assert!(!status.discovered_plugins[0].enabled);
    assert!(status.discovered_plugins[0].sha256.is_some());
    assert!(status.discovered_plugins[0].error.is_none());

    let by_id: BTreeMap<&str, _> = status
        .discovered_plugins
        .iter()
        .map(|p| (p.id.as_str(), p))
        .collect();

    assert_eq!(
        by_id["traversal-attack"].trust_state,
        PluginTrustState::InvalidManifest
    );
    assert!(by_id["traversal-attack"].sha256.is_none());
    assert!(by_id["traversal-attack"].error.is_some());

    assert_eq!(
        by_id["danger-guard"].trust_state,
        PluginTrustState::InvalidManifest
    );
    assert!(
        by_id["danger-guard"]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("reserved built-in"))
    );

    assert_eq!(
        by_id["future-plugin"].trust_state,
        PluginTrustState::InvalidManifest
    );
    assert!(
        by_id["future-plugin"]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("api_version"))
    );
}

#[test]
fn trust_approval_tamper_quarantine_capability_escalation_and_revocation_lifecycle() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");
    let manifest_v1 = r#"{
        "id": "ops-rules",
        "name": "Ops Guard Pack",
        "version": "1.0.0",
        "api_version": 1,
        "entry": "index.js",
        "capabilities": ["danger-guard"],
        "priority": 40,
        "description": "Extra prod safety checks"
    }"#;
    let script_v1 = "module.exports = { checkCommand() { return { action: 'allow' }; } };";
    write_plugin(temp.path(), "ops-rules", manifest_v1, "index.js", script_v1);

    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: true,
        hot_reload_poll_interval: Duration::from_millis(20),
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime with background watcher");

    // 1. Discovered as PendingTrust initially.
    wait_for_ingest(&mut rt, |rt| {
        rt.status_projection()
            .discovered_plugins
            .iter()
            .any(|p| p.id == "ops-rules")
    });
    let summary_v1 = rt.status_projection().discovered_plugins.remove(0);
    assert_eq!(summary_v1.trust_state, PluginTrustState::PendingTrust);
    assert!(!summary_v1.enabled);
    let sha_v1 = summary_v1.sha256.clone().expect("valid sha256");
    assert!(rt.trusted_external_plugins().is_empty());

    // 2. Explicit user approval transitions plugin -> Trusted and makes it eligible.
    let manifest_obj = rt.discovered_plugins()[0]
        .manifest
        .clone()
        .expect("manifest parsed");
    let mut settings = PluginSettings::default();
    let record = approve_plugin_trust(&mut settings, &manifest_obj, &sha_v1);
    assert_eq!(record.approved_sha256, sha_v1);
    assert_eq!(
        record.approved_capabilities,
        vec![PluginCapability::DangerGuard]
    );
    assert!(record.enabled);

    rt.apply_settings(settings.clone());
    let summary_trusted = rt.status_projection().discovered_plugins.remove(0);
    assert_eq!(summary_trusted.trust_state, PluginTrustState::Trusted);
    assert!(summary_trusted.enabled);
    assert_eq!(rt.trusted_external_plugins().len(), 1);

    // 3. Disabling an approved plugin keeps Trusted state but excludes it from active execution.
    assert!(set_trusted_plugin_enabled(
        &mut settings,
        "ops-rules",
        false
    ));
    rt.apply_settings(settings.clone());
    let summary_disabled = rt.status_projection().discovered_plugins.remove(0);
    assert_eq!(summary_disabled.trust_state, PluginTrustState::Trusted);
    assert!(!summary_disabled.enabled);
    assert!(rt.trusted_external_plugins().is_empty());

    assert!(set_trusted_plugin_enabled(&mut settings, "ops-rules", true));
    rt.apply_settings(settings.clone());
    assert_eq!(rt.trusted_external_plugins().len(), 1);

    // 4. Tampering with entry script on disk automatically invalidates SHA-256 and quarantines!
    let script_v2 = "module.exports = { checkCommand() { return { action: 'block' }; } };";
    std::fs::write(temp.path().join("ops-rules").join("index.js"), script_v2)
        .expect("tamper index.js");

    wait_for_ingest(&mut rt, |rt| {
        rt.status_projection()
            .discovered_plugins
            .first()
            .is_some_and(|p| p.sha256.as_deref() != Some(sha_v1.as_str()))
    });
    let summary_tampered = rt.status_projection().discovered_plugins.remove(0);
    let sha_v2 = summary_tampered.sha256.clone().expect("sha v2");
    assert_ne!(sha_v2, sha_v1);
    assert_eq!(
        summary_tampered.trust_state,
        PluginTrustState::ModifiedNeedsReapproval
    );
    assert!(!summary_tampered.enabled);
    assert!(
        rt.trusted_external_plugins().is_empty(),
        "tampered plugin must immediately drop out of trusted_external_plugins"
    );

    // 5. Re-approving the new digest restores Trusted state.
    approve_plugin_trust(&mut settings, &manifest_obj, &sha_v2);
    rt.apply_settings(settings.clone());
    assert_eq!(
        rt.status_projection().discovered_plugins[0].trust_state,
        PluginTrustState::Trusted
    );
    assert_eq!(rt.trusted_external_plugins().len(), 1);

    // 6. Capability escalation in manifest automatically quarantines in ModifiedNeedsReapproval
    //    (both via disk edit AND directly in evaluate_trust_state even if hash were equal).
    let manifest_escalated = r#"{
        "id": "ops-rules",
        "name": "Ops Guard Pack",
        "version": "1.0.0",
        "api_version": 1,
        "entry": "index.js",
        "capabilities": ["danger-guard", "host-provider"],
        "priority": 40,
        "description": "Extra prod safety checks"
    }"#;
    let parsed_escalated: PluginManifest =
        serde_json::from_str(manifest_escalated).expect("parse escalated manifest");
    let mut synthetic_records = BTreeMap::new();
    synthetic_records.insert(
        "ops-rules".to_owned(),
        PluginTrustRecord {
            approved_sha256: "deadbeef".to_owned(),
            approved_capabilities: vec![PluginCapability::DangerGuard],
            enabled: true,
        },
    );
    assert_eq!(
        evaluate_trust_state(&parsed_escalated, "deadbeef", &synthetic_records),
        PluginTrustState::ModifiedNeedsReapproval,
        "capability escalation must require reapproval even if SHA-256 matched"
    );

    std::fs::write(
        temp.path().join("ops-rules").join("plugin.json"),
        manifest_escalated,
    )
    .expect("escalate manifest on disk");
    wait_for_ingest(&mut rt, |rt| {
        rt.status_projection()
            .discovered_plugins
            .first()
            .is_some_and(|p| p.capabilities.contains(&PluginCapability::HostProvider))
    });
    assert_eq!(
        rt.status_projection().discovered_plugins[0].trust_state,
        PluginTrustState::ModifiedNeedsReapproval
    );
    assert!(rt.trusted_external_plugins().is_empty());

    // 7. Revoking trust returns plugin to PendingTrust.
    assert!(revoke_plugin_trust(&mut settings, "ops-rules"));
    assert!(!revoke_plugin_trust(&mut settings, "ops-rules"));
    rt.apply_settings(settings);
    assert_eq!(
        rt.status_projection().discovered_plugins[0].trust_state,
        PluginTrustState::PendingTrust
    );
}

#[test]
fn manual_reload_rescans_user_plugins_dir_without_auto_polling() {
    let temp = tempfile::tempdir().expect("temp user plugins dir");
    let mut rt = PluginRuntime::new(PluginRuntimeConfig {
        user_plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: false,
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime without polling");

    assert!(rt.status_projection().discovered_plugins.is_empty());

    // Drop a brand-new plugin into user_plugins_dir after startup.
    write_plugin(
        temp.path(),
        "late-plugin",
        r#"{
            "id": "late-plugin",
            "name": "Late Plugin",
            "version": "1.0.0",
            "capabilities": ["commands"]
        }"#,
        "index.js",
        "module.exports = { getCommands() { return []; } };",
    );

    // Non-blocking trigger rescans off the UI thread and delivers the newly added plugin.
    assert!(rt.trigger_manual_reload());
    wait_for_ingest(&mut rt, |rt| {
        rt.status_projection()
            .discovered_plugins
            .iter()
            .any(|p| p.id == "late-plugin" && p.trust_state == PluginTrustState::PendingTrust)
    });
}

#[test]
fn bundled_repo_plugin_manifests_are_valid_and_discoverable_as_builtin() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_plugins = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("plugins");

    let discovered = scan_plugins_root(&repo_plugins, true);
    assert_eq!(discovered.len(), 3);

    let settings = PluginSettings::default();
    let ids: Vec<String> = discovered
        .iter()
        .map(|p| {
            let summary = p.to_summary(&settings);
            assert_eq!(summary.trust_state, PluginTrustState::BuiltIn);
            assert_eq!(summary.api_version, SUPPORTED_PLUGIN_API_VERSION);
            assert!(summary.sha256.is_some());
            assert!(summary.error.is_none());
            summary.id
        })
        .collect();
    assert_eq!(ids, vec!["auto-expect", "danger-guard", "log-highlighter"]);
}

#[test]
fn symlink_escaping_plugin_directory_is_rejected() {
    let temp = tempfile::tempdir().expect("temp dir");
    let outside = temp.path().join("outside-secret.js");
    std::fs::write(&outside, "module.exports = {};").expect("write outside file");

    let plugin_dir = temp.path().join("symlink-plugin");
    std::fs::create_dir_all(&plugin_dir).expect("create plugin dir");
    std::fs::write(
        plugin_dir.join("plugin.json"),
        r#"{
            "id": "symlink-plugin",
            "name": "Symlink Escape",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["commands"]
        }"#,
    )
    .expect("write plugin.json");

    let link_path = plugin_dir.join("index.js");
    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&outside, &link_path);
    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_file(&outside, &link_path);

    // On Windows without Developer Mode / elevation, symlink creation may return E_ACCESSDENIED;
    // when permitted, scan_plugin_dir MUST reject the escape as InvalidManifest.
    if link_res.is_ok() {
        let discovered = scan_plugin_dir(&plugin_dir, false).expect("plugin.json exists");
        assert_eq!(
            discovered.trust_state(&PluginSettings::default()),
            PluginTrustState::InvalidManifest
        );
        assert!(
            discovered
                .error
                .as_deref()
                .is_some_and(|e| e.contains("escapes")),
            "expected symlink escape error, got {:?}",
            discovered.error
        );
    }
}

#[test]
fn duplicate_capabilities_rejected_and_dot_or_symlink_subdirs_skipped() {
    // 1. Duplicate capabilities in manifest must be rejected by `validate_plugin_manifest`.
    let dup_manifest = PluginManifest {
        id: "dup-caps-plugin".to_owned(),
        name: "Dup Caps".to_owned(),
        version: "1.0.0".to_owned(),
        api_version: SUPPORTED_PLUGIN_API_VERSION,
        entry: DEFAULT_PLUGIN_ENTRY.to_owned(),
        capabilities: vec![PluginCapability::Commands, PluginCapability::Commands],
        priority: DEFAULT_PLUGIN_PRIORITY,
        description: String::new(),
    };
    assert_eq!(
        validate_plugin_manifest(&dup_manifest, false),
        Err(PluginManifestValidationError::DuplicateCapability(
            "commands".to_owned()
        ))
    );

    // 2. Dot-prefixed staging directories (e.g. `.vard-install-stage-*`) are skipped by `scan_plugins_root`.
    let temp = tempfile::tempdir().expect("temp root");
    write_plugin(
        temp.path(),
        ".vard-install-stage-999",
        r#"{
            "id": "staged-plugin",
            "name": "Staged Plugin",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["commands"]
        }"#,
        "index.js",
        "module.exports = { listCommands() { return []; } };",
    );
    write_plugin(
        temp.path(),
        "real-plugin",
        r#"{
            "id": "real-plugin",
            "name": "Real Plugin",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["commands"]
        }"#,
        "index.js",
        "module.exports = { listCommands() { return []; } };",
    );

    // 3. Symlinked plugin subdirectories are skipped when `allow_builtin_override = false`.
    let outside_root = tempfile::tempdir().expect("outside root");
    write_plugin(
        outside_root.path(),
        "linked-plugin",
        r#"{
            "id": "linked-plugin",
            "name": "Linked Plugin",
            "version": "1.0.0",
            "api_version": 1,
            "entry": "index.js",
            "capabilities": ["commands"]
        }"#,
        "index.js",
        "module.exports = { listCommands() { return []; } };",
    );
    let link_target = outside_root.path().join("linked-plugin");
    let link_path = temp.path().join("linked-plugin");
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(&link_target, &link_path);
    #[cfg(windows)]
    let _ = std::os::windows::fs::symlink_dir(&link_target, &link_path);

    let discovered = scan_plugins_root(temp.path(), false);
    let ids: Vec<&str> = discovered.iter().map(|p| p.id()).collect();
    assert_eq!(ids, vec!["real-plugin"]);
}
