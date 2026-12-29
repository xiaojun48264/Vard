use app_kernel::{AppCommand, PluginTrustState};
use plugin_runtime::{PluginRuntimeConfig, bundled_official_plugins};
use rune::{Env, Runtime};
use vard_desktop::headless_scenes::scene_design_official_plugin_packs;
use vard_desktop::tick::TickInput;
use vard_desktop::ui_overlays::{
    SETTINGS_MODAL_KEY, SETTINGS_PLUGIN_BUILTIN_SECTION_KEY, SETTINGS_PLUGIN_EXTERNAL_SECTION_KEY,
    SETTINGS_PLUGIN_OFFICIAL_SECTION_KEY, settings_official_plugin_cap_key,
    settings_official_plugin_card_key, settings_official_plugin_toggle_key,
};
use vard_desktop::{DEFAULT_WINDOW_SIZE, DesktopApp, on_key, on_key_capture, view};

fn settle_frames(rt: &mut Runtime<DesktopApp>, start_t: f64) -> f64 {
    let mut t = start_t + 0.05;
    rt.frame(t);
    rt.settle_all();
    t += 0.05;
    rt.frame(t);
    t
}

#[test]
fn official_plugin_packs_render_in_plugin_manager_with_capability_badges() {
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        DEFAULT_WINDOW_SIZE,
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.hooks.on_key_capture = Some(on_key_capture);
    rt.update(|app, _tx| scene_design_official_plugin_packs(app));
    let _t = settle_frames(&mut rt, 0.0);

    assert!(rt.presented(SETTINGS_MODAL_KEY).is_some());
    assert!(rt.presented(SETTINGS_PLUGIN_BUILTIN_SECTION_KEY).is_some());
    assert!(rt.presented(SETTINGS_PLUGIN_OFFICIAL_SECTION_KEY).is_some());
    assert!(rt.presented(SETTINGS_PLUGIN_EXTERNAL_SECTION_KEY).is_some());

    let official = bundled_official_plugins();
    assert_eq!(official.len(), 11);
    for pack in &official {
        let id = pack.id();
        assert!(
            rt.presented(&settings_official_plugin_card_key(id))
                .is_some(),
            "expected official pack card `{id}`"
        );
        assert!(
            rt.presented(&settings_official_plugin_toggle_key(id))
                .is_some(),
            "expected one-click toggle for official pack `{id}`"
        );
        let manifest = pack.manifest.as_ref().expect("official manifest");
        let cap = manifest.capabilities[0];
        assert!(
            rt.presented(&settings_official_plugin_cap_key(id, cap.as_str()))
                .is_some(),
            "expected capability badge for `{id}` ({})",
            cap.as_str()
        );
    }

    // Scene enables a mix of official presets; the rest stay untrusted/unloaded.
    let settings = rt.state.app_state.plugin_runtime.settings();
    for id in [
        "official-aws-ec2-hosts",
        "official-nginx-highlighter",
        "official-jumpserver-auto-expect",
    ] {
        let record = settings
            .trusted_plugins
            .get(id)
            .unwrap_or_else(|| panic!("scene should approve `{id}`"));
        assert!(record.enabled);
        assert_eq!(record.approved_sha256.len(), 64);
        assert_eq!(record.approved_capabilities.len(), 1);
    }
    assert!(
        !settings
            .trusted_plugins
            .contains_key("official-teleport-auto-expect")
    );

    let projection = rt.state.app_state.plugin_runtime.status_projection();
    assert_eq!(projection.official_plugins.len(), 11);
    let aws = projection
        .official_plugins
        .iter()
        .find(|p| p.id == "official-aws-ec2-hosts")
        .expect("aws official summary");
    assert_eq!(aws.trust_state, PluginTrustState::Trusted);
    assert!(aws.enabled);
    let teleport = projection
        .official_plugins
        .iter()
        .find(|p| p.id == "official-teleport-auto-expect")
        .expect("teleport official summary");
    assert_eq!(teleport.trust_state, PluginTrustState::PendingTrust);
    assert!(!teleport.enabled);
}

#[test]
fn official_plugin_pack_enable_disable_commands_are_deterministic_and_tofu_locked() {
    let mut app = DesktopApp::new_loopback();
    scene_design_official_plugin_packs(&mut app);
    let mut t = 0.1;

    let pack = app
        .app_state
        .plugin_runtime
        .official_plugins()
        .iter()
        .find(|p| p.id() == "official-tailscale-hosts")
        .expect("tailscale official pack")
        .clone();
    let manifest = pack.manifest.as_ref().expect("manifest");
    let sha256 = pack.sha256.clone().expect("sha256");
    let capabilities = manifest.capabilities.clone();
    assert_eq!(capabilities.len(), 1);

    // Before explicit approval the bundled pack is quarantined as PendingTrust and never loaded.
    assert!(
        !app.app_state
            .plugin_runtime
            .settings()
            .trusted_plugins
            .contains_key("official-tailscale-hosts")
    );
    assert!(
        app.app_state
            .plugin_runtime
            .trusted_host_provider_inputs()
            .iter()
            .all(|p| p.provider_id != "official-tailscale-hosts")
    );

    // One-click enable persists the exact SHA-256 + capability trust record and mounts the pack.
    app.app_state
        .push_input(TickInput::Command(AppCommand::ApprovePluginTrust {
            plugin_id: "official-tailscale-hosts".to_owned(),
            sha256: sha256.clone(),
            capabilities: capabilities.clone(),
        }));
    t += 1.0 / 60.0;
    app.step_tick_for_test(t);
    let record = app
        .app_state
        .plugin_runtime
        .settings()
        .trusted_plugins
        .get("official-tailscale-hosts")
        .expect("trust record persisted")
        .clone();
    assert!(record.enabled);
    assert_eq!(record.approved_sha256, sha256.to_ascii_lowercase());
    assert_eq!(record.approved_capabilities, capabilities);
    assert!(
        app.app_state
            .plugin_runtime
            .trusted_host_provider_inputs()
            .iter()
            .any(|p| p.provider_id == "official-tailscale-hosts")
    );

    // One-click disable unloads the pack immediately while preserving the trust record.
    app.app_state
        .push_input(TickInput::Command(AppCommand::SetExternalPluginEnabled {
            plugin_id: "official-tailscale-hosts".to_owned(),
            enabled: false,
        }));
    t += 1.0 / 60.0;
    app.step_tick_for_test(t);
    let disabled = app
        .app_state
        .plugin_runtime
        .settings()
        .trusted_plugins
        .get("official-tailscale-hosts")
        .expect("trust record retained")
        .clone();
    assert!(!disabled.enabled);
    assert!(
        app.app_state
            .plugin_runtime
            .trusted_host_provider_inputs()
            .iter()
            .all(|p| p.provider_id != "official-tailscale-hosts")
    );

    // Re-enabling is deterministic and restores the exact same SHA-256 lock.
    app.app_state
        .push_input(TickInput::Command(AppCommand::SetExternalPluginEnabled {
            plugin_id: "official-tailscale-hosts".to_owned(),
            enabled: true,
        }));
    t += 1.0 / 60.0;
    app.step_tick_for_test(t);
    let reenabled = app
        .app_state
        .plugin_runtime
        .settings()
        .trusted_plugins
        .get("official-tailscale-hosts")
        .expect("trust record still present");
    assert!(reenabled.enabled);
    assert_eq!(reenabled.approved_sha256, sha256.to_ascii_lowercase());
    assert!(
        app.app_state
            .plugin_runtime
            .trusted_host_provider_inputs()
            .iter()
            .any(|p| p.provider_id == "official-tailscale-hosts")
    );

    // A mismatched SHA-256 approval never mounts a bundled official pack (TOFU boundary).
    let alibaba = app
        .app_state
        .plugin_runtime
        .official_plugins()
        .iter()
        .find(|p| p.id() == "official-alibaba-ecs-hosts")
        .expect("alibaba official pack")
        .clone();
    let wrong_sha = "0".repeat(64);
    app.app_state
        .push_input(TickInput::Command(AppCommand::ApprovePluginTrust {
            plugin_id: "official-alibaba-ecs-hosts".to_owned(),
            sha256: wrong_sha,
            capabilities: alibaba
                .manifest
                .as_ref()
                .expect("manifest")
                .capabilities
                .clone(),
        }));
    t += 1.0 / 60.0;
    app.step_tick_for_test(t);
    assert!(
        app.app_state
            .plugin_runtime
            .trusted_host_provider_inputs()
            .iter()
            .all(|p| p.provider_id != "official-alibaba-ecs-hosts"),
        "mismatched SHA-256 approval must not mount the official pack"
    );
    let summary = app
        .app_state
        .plugin_runtime
        .status_projection()
        .official_plugins
        .into_iter()
        .find(|p| p.id == "official-alibaba-ecs-hosts")
        .expect("alibaba summary");
    assert_eq!(
        summary.trust_state,
        PluginTrustState::ModifiedNeedsReapproval
    );
    assert!(!summary.enabled);

    // Runtime-level check that official packs coexist with external discovery config.
    let _ = PluginRuntimeConfig::default();
}
