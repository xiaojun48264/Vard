//! First-party curated plugin packs bundled with Vard (`ADR-0006`).
//!
//! Official packs ship inside the application binary via `include_str!` and are surfaced in
//! Settings → 插件管理 as one-click presets. They are still gated by the same SHA-256 TOFU trust
//! record and capability approval model as user-installed external plugins: a bundled pack is
//! never compiled or executed until the user enables it, which persists its canonical SHA-256
//! digest and declared capabilities in the encrypted **Vault**.

use std::path::{Path, PathBuf};

use app_kernel::{PluginManifest, validate_plugin_manifest};

use crate::manifest::{DiscoveredPlugin, compute_plugin_sha256};

/// Synthetic `root_dir` prefix identifying bundled official curated packs.
pub const OFFICIAL_PACK_ROOT_PREFIX: &str = "official://";

struct OfficialPackSource {
    pack_id: &'static str,
    manifest_json: &'static str,
    entry_js: &'static str,
}

const OFFICIAL_PACK_SOURCES: &[OfficialPackSource] = &[
    OfficialPackSource {
        pack_id: "official-aws-ec2-hosts",
        manifest_json: include_str!("../../../plugins/official/official-aws-ec2-hosts/plugin.json"),
        entry_js: include_str!("../../../plugins/official/official-aws-ec2-hosts/index.js"),
    },
    OfficialPackSource {
        pack_id: "official-alibaba-ecs-hosts",
        manifest_json: include_str!(
            "../../../plugins/official/official-alibaba-ecs-hosts/plugin.json"
        ),
        entry_js: include_str!("../../../plugins/official/official-alibaba-ecs-hosts/index.js"),
    },
    OfficialPackSource {
        pack_id: "official-tailscale-hosts",
        manifest_json: include_str!(
            "../../../plugins/official/official-tailscale-hosts/plugin.json"
        ),
        entry_js: include_str!("../../../plugins/official/official-tailscale-hosts/index.js"),
    },
    OfficialPackSource {
        pack_id: "official-k8s-nodes-hosts",
        manifest_json: include_str!(
            "../../../plugins/official/official-k8s-nodes-hosts/plugin.json"
        ),
        entry_js: include_str!("../../../plugins/official/official-k8s-nodes-hosts/index.js"),
    },
    OfficialPackSource {
        pack_id: "official-nginx-highlighter",
        manifest_json: include_str!(
            "../../../plugins/official/official-nginx-highlighter/plugin.json"
        ),
        entry_js: include_str!("../../../plugins/official/official-nginx-highlighter/index.js"),
    },
    OfficialPackSource {
        pack_id: "official-docker-highlighter",
        manifest_json: include_str!(
            "../../../plugins/official/official-docker-highlighter/plugin.json"
        ),
        entry_js: include_str!("../../../plugins/official/official-docker-highlighter/index.js"),
    },
    OfficialPackSource {
        pack_id: "official-systemd-highlighter",
        manifest_json: include_str!(
            "../../../plugins/official/official-systemd-highlighter/plugin.json"
        ),
        entry_js: include_str!("../../../plugins/official/official-systemd-highlighter/index.js"),
    },
    OfficialPackSource {
        pack_id: "official-kubernetes-highlighter",
        manifest_json: include_str!(
            "../../../plugins/official/official-kubernetes-highlighter/plugin.json"
        ),
        entry_js: include_str!(
            "../../../plugins/official/official-kubernetes-highlighter/index.js"
        ),
    },
    OfficialPackSource {
        pack_id: "official-java-rust-stacktrace-highlighter",
        manifest_json: include_str!(
            "../../../plugins/official/official-java-rust-stacktrace-highlighter/plugin.json"
        ),
        entry_js: include_str!(
            "../../../plugins/official/official-java-rust-stacktrace-highlighter/index.js"
        ),
    },
    OfficialPackSource {
        pack_id: "official-jumpserver-auto-expect",
        manifest_json: include_str!(
            "../../../plugins/official/official-jumpserver-auto-expect/plugin.json"
        ),
        entry_js: include_str!(
            "../../../plugins/official/official-jumpserver-auto-expect/index.js"
        ),
    },
    OfficialPackSource {
        pack_id: "official-teleport-auto-expect",
        manifest_json: include_str!(
            "../../../plugins/official/official-teleport-auto-expect/plugin.json"
        ),
        entry_js: include_str!("../../../plugins/official/official-teleport-auto-expect/index.js"),
    },
];

/// Returns `true` when `path` is the synthetic root directory of a bundled official pack.
pub fn is_official_plugin_root(path: &Path) -> bool {
    path.to_string_lossy()
        .starts_with(OFFICIAL_PACK_ROOT_PREFIX)
}

/// Parses, validates, and hashes all bundled official curated packs into [`DiscoveredPlugin`]
/// candidates. Every pack starts in `PendingTrust` until the user explicitly enables it, which
/// persists its exact SHA-256 digest and declared capabilities in the **Vault** (`ADR-0006`).
pub fn bundled_official_plugins() -> Vec<DiscoveredPlugin> {
    let mut out = Vec::with_capacity(OFFICIAL_PACK_SOURCES.len());
    for source in OFFICIAL_PACK_SOURCES {
        let manifest_bytes = source.manifest_json.as_bytes();
        let entry_bytes = source.entry_js.as_bytes();
        let root_dir = PathBuf::from(format!("{OFFICIAL_PACK_ROOT_PREFIX}{}", source.pack_id));
        let manifest: PluginManifest = match serde_json::from_str(source.manifest_json) {
            Ok(manifest) => manifest,
            Err(err) => {
                out.push(DiscoveredPlugin {
                    fallback_id: source.pack_id.to_owned(),
                    root_dir,
                    entry_path: None,
                    manifest: None,
                    sha256: None,
                    source: None,
                    is_builtin_override: false,
                    error: Some(format!("invalid bundled official plugin.json: {err}")),
                });
                continue;
            }
        };
        let validation_error = validate_plugin_manifest(&manifest, false).err();
        let valid = validation_error.is_none();
        let sha256 = valid.then(|| compute_plugin_sha256(manifest_bytes, entry_bytes));
        out.push(DiscoveredPlugin {
            fallback_id: manifest.id.clone(),
            root_dir,
            entry_path: None,
            manifest: Some(manifest),
            sha256,
            source: valid.then(|| source.entry_js.to_owned()),
            is_builtin_override: false,
            error: validation_error.map(|err| err.to_string()),
        });
    }
    out.sort_by(|a, b| {
        a.priority()
            .cmp(&b.priority())
            .then_with(|| a.id().cmp(b.id()))
    });
    out
}

/// Prevents user-installed external plugins from shadowing bundled official pack IDs.
///
/// Any external candidate whose manifest ID collides with an official pack is quarantined as
/// `InvalidManifest` while the first-party bundled pack remains authoritative.
pub fn quarantine_official_id_collisions(
    external: &mut [DiscoveredPlugin],
    official: &[DiscoveredPlugin],
) {
    for plugin in external.iter_mut() {
        let Some(manifest_id) = plugin.manifest.as_ref().map(|m| m.id.clone()) else {
            continue;
        };
        if official.iter().any(|pack| pack.id() == manifest_id) {
            plugin.sha256 = None;
            plugin.source = None;
            plugin.entry_path = None;
            plugin.is_builtin_override = false;
            plugin.error = Some(format!(
                "duplicate plugin id `{manifest_id}` collides with a bundled official pack"
            ));
        }
    }
}
