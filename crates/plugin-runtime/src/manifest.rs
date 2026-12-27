//! Plugin manifest loading, canonical SHA-256 TOFU digest computation, safe directory scanning,
//! and trust evaluation (`ADR-0006`).
//!
//! All filesystem helpers in this module are intended to run strictly off the Rune UI thread
//! (inside the `vard-plugin-hot` background thread or test harnesses).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use app_kernel::{
    DEFAULT_PLUGIN_PRIORITY, DiscoveredPluginSummary, PluginKind, PluginManifest, PluginSettings,
    PluginTrustRecord, PluginTrustState, is_reserved_builtin_plugin_id, validate_plugin_manifest,
};
use sha2::{Digest, Sha256};

/// Domain separator prefixed to every canonical plugin SHA-256 trust digest (`ADR-0006`).
pub const PLUGIN_DIGEST_DOMAIN_SEPARATOR: &[u8] = b"vard-plugin-v1\0";
/// Maximum allowed `plugin.json` manifest size in bytes (64 KiB).
pub const MAX_PLUGIN_MANIFEST_BYTES: usize = 64 * 1024;
/// Maximum allowed plugin entry script size in bytes (512 KiB, matching `VmLimits`).
pub const MAX_PLUGIN_ENTRY_BYTES: usize = 512 * 1024;
/// Environment variable overriding the default `~/.vard/plugins` user plugin directory.
pub const USER_PLUGINS_DIR_ENV: &str = "VARD_USER_PLUGINS_DIR";

/// Computes the canonical lowercase hex SHA-256 digest over:
/// `"vard-plugin-v1\0" || manifest_bytes || "\0" || entry_bytes`.
pub fn compute_plugin_sha256(manifest_bytes: &[u8], entry_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PLUGIN_DIGEST_DOMAIN_SEPARATOR);
    hasher.update(manifest_bytes);
    hasher.update([0u8]);
    hasher.update(entry_bytes);
    hex::encode(hasher.finalize())
}

/// Resolves the default user plugin directory (`$VARD_USER_PLUGINS_DIR` or `~/.vard/plugins`).
pub fn default_user_plugins_dir() -> Option<PathBuf> {
    resolve_user_plugins_dir_with(|var| std::env::var(var).ok())
}

/// Deterministic helper resolving the user plugin directory from an injected environment lookup.
pub fn resolve_user_plugins_dir_with<F>(get_env: F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = get_env(USER_PLUGINS_DIR_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let home = resolve_home_dir_with(&get_env)?;
    Some(home.join(".vard").join("plugins"))
}

fn resolve_home_dir_with<F>(get_env: &F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    if cfg!(windows) {
        if let Some(profile) = get_env("USERPROFILE").filter(|s| !s.trim().is_empty()) {
            return Some(PathBuf::from(profile));
        }
        if let (Some(drive), Some(path)) = (get_env("HOMEDRIVE"), get_env("HOMEPATH")) {
            let combined = format!("{drive}{path}");
            if !combined.trim().is_empty() {
                return Some(PathBuf::from(combined));
            }
        }
        if let Some(home) = get_env("HOME").filter(|s| !s.trim().is_empty()) {
            return Some(PathBuf::from(home));
        }
        None
    } else {
        if let Some(home) = get_env("HOME").filter(|s| !s.trim().is_empty()) {
            return Some(PathBuf::from(home));
        }
        get_env("USERPROFILE")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    }
}

/// Evaluates the TOFU trust state of a validated external plugin against persisted trust records.
///
/// Returns [`PluginTrustState::Trusted`] ONLY when `approved_sha256` matches `sha256` AND every
/// capability declared in `manifest.capabilities` is present in `approved_capabilities`.
pub fn evaluate_trust_state(
    manifest: &PluginManifest,
    sha256: &str,
    trusted_plugins: &BTreeMap<String, PluginTrustRecord>,
) -> PluginTrustState {
    let Some(record) = trusted_plugins.get(&manifest.id) else {
        return PluginTrustState::PendingTrust;
    };
    let digest_matches = record.approved_sha256.eq_ignore_ascii_case(sha256);
    let capabilities_approved = manifest
        .capabilities
        .iter()
        .all(|cap| record.approved_capabilities.contains(cap));
    if digest_matches && capabilities_approved {
        PluginTrustState::Trusted
    } else {
        PluginTrustState::ModifiedNeedsReapproval
    }
}

/// Records explicit user trust approval for a validated external plugin ID, canonical SHA-256
/// digest, and approved capability set in [`PluginSettings`].
pub fn approve_plugin_trust_record(
    settings: &mut PluginSettings,
    plugin_id: &str,
    sha256: &str,
    capabilities: &[app_kernel::PluginCapability],
) -> PluginTrustRecord {
    let mut approved_capabilities = capabilities.to_vec();
    approved_capabilities.sort();
    approved_capabilities.dedup();
    let record = PluginTrustRecord {
        approved_sha256: sha256.to_ascii_lowercase(),
        approved_capabilities,
        enabled: true,
    };
    settings
        .trusted_plugins
        .insert(plugin_id.to_owned(), record.clone());
    record
}

/// Records explicit user trust approval for a validated external plugin manifest and its
/// canonical SHA-256 digest in [`PluginSettings`].
pub fn approve_plugin_trust(
    settings: &mut PluginSettings,
    manifest: &PluginManifest,
    sha256: &str,
) -> PluginTrustRecord {
    approve_plugin_trust_record(settings, &manifest.id, sha256, &manifest.capabilities)
}

/// Revokes persisted trust for `plugin_id`, returning `true` if a trust record was removed.
pub fn revoke_plugin_trust(settings: &mut PluginSettings, plugin_id: &str) -> bool {
    settings.trusted_plugins.remove(plugin_id).is_some()
}

/// Enables or disables an already-trusted external plugin, returning `true` if a record existed.
pub fn set_trusted_plugin_enabled(
    settings: &mut PluginSettings,
    plugin_id: &str,
    enabled: bool,
) -> bool {
    let Some(record) = settings.trusted_plugins.get_mut(plugin_id) else {
        return false;
    };
    record.enabled = enabled;
    true
}

/// Background-scanned plugin candidate delivered over a bounded channel to UI `Ingest`.
///
/// External plugins discovered in `PendingTrust`, `ModifiedNeedsReapproval`, or `InvalidManifest`
/// state are strictly quarantined as metadata and are NEVER compiled or evaluated in
/// `SyncPluginVm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredPlugin {
    pub fallback_id: String,
    pub root_dir: PathBuf,
    pub entry_path: Option<PathBuf>,
    pub manifest: Option<PluginManifest>,
    pub sha256: Option<String>,
    pub source: Option<String>,
    pub is_builtin_override: bool,
    pub error: Option<String>,
}

impl DiscoveredPlugin {
    fn invalid(dir_name: String, root_dir: PathBuf, error: String) -> Self {
        Self {
            fallback_id: dir_name,
            root_dir,
            entry_path: None,
            manifest: None,
            sha256: None,
            source: None,
            is_builtin_override: false,
            error: Some(error),
        }
    }

    fn invalid_with_manifest(manifest: PluginManifest, root_dir: PathBuf, error: String) -> Self {
        let fallback_id = manifest.id.clone();
        Self {
            fallback_id,
            root_dir,
            entry_path: None,
            manifest: Some(manifest),
            sha256: None,
            source: None,
            is_builtin_override: false,
            error: Some(error),
        }
    }

    /// Returns `true` when this candidate is a bundled first-party curated official pack.
    pub fn is_official(&self) -> bool {
        crate::official_packs::is_official_plugin_root(&self.root_dir)
    }

    /// Effective plugin identifier (manifest ID when available, otherwise directory name).
    pub fn id(&self) -> &str {
        self.manifest
            .as_ref()
            .filter(|m| !m.id.is_empty())
            .map_or(self.fallback_id.as_str(), |m| m.id.as_str())
    }

    /// Effective hook priority (defaults to [`DEFAULT_PLUGIN_PRIORITY`] for invalid manifests).
    pub fn priority(&self) -> i32 {
        self.manifest
            .as_ref()
            .map_or(DEFAULT_PLUGIN_PRIORITY, |m| m.priority)
    }

    /// Evaluates the current [`PluginTrustState`] against `settings`.
    pub fn trust_state(&self, settings: &PluginSettings) -> PluginTrustState {
        if self.error.is_some() {
            return PluginTrustState::InvalidManifest;
        }
        let (Some(manifest), Some(sha256)) = (&self.manifest, &self.sha256) else {
            return PluginTrustState::InvalidManifest;
        };
        if self.is_builtin_override {
            return PluginTrustState::BuiltIn;
        }
        evaluate_trust_state(manifest, sha256, &settings.trusted_plugins)
    }

    /// Returns `true` ONLY for a valid, non-builtin external plugin whose SHA-256 digest and
    /// capabilities are explicitly approved and currently enabled in `settings`.
    pub fn is_trusted_external_and_enabled(&self, settings: &PluginSettings) -> bool {
        if self.is_builtin_override || self.error.is_some() || self.source.is_none() {
            return false;
        }
        let Some(manifest) = &self.manifest else {
            return false;
        };
        if self.trust_state(settings) != PluginTrustState::Trusted {
            return false;
        }
        settings
            .trusted_plugins
            .get(&manifest.id)
            .is_some_and(|record| record.enabled)
    }

    /// Projects this discovered plugin into a read-only [`DiscoveredPluginSummary`] for UI display.
    pub fn to_summary(&self, settings: &PluginSettings) -> DiscoveredPluginSummary {
        let trust_state = self.trust_state(settings);
        let enabled = match trust_state {
            PluginTrustState::BuiltIn => self
                .manifest
                .as_ref()
                .and_then(|m| PluginKind::from_id(&m.id))
                .is_some_and(|kind| settings.is_enabled(kind)),
            PluginTrustState::Trusted => self
                .manifest
                .as_ref()
                .and_then(|m| settings.trusted_plugins.get(&m.id))
                .is_some_and(|record| record.enabled),
            PluginTrustState::PendingTrust
            | PluginTrustState::ModifiedNeedsReapproval
            | PluginTrustState::InvalidManifest => false,
        };

        if let Some(manifest) = &self.manifest {
            DiscoveredPluginSummary {
                id: if manifest.id.is_empty() {
                    self.fallback_id.clone()
                } else {
                    manifest.id.clone()
                },
                name: if manifest.name.trim().is_empty() {
                    self.fallback_id.clone()
                } else {
                    manifest.name.clone()
                },
                version: manifest.version.clone(),
                api_version: manifest.api_version,
                entry: manifest.entry.clone(),
                capabilities: manifest.capabilities.clone(),
                priority: manifest.priority,
                description: manifest.description.clone(),
                root_dir: self.root_dir.clone(),
                sha256: self.sha256.clone(),
                trust_state,
                enabled,
                error: self.error.clone(),
                runtime_error: None,
            }
        } else {
            DiscoveredPluginSummary {
                id: self.fallback_id.clone(),
                name: self.fallback_id.clone(),
                version: String::new(),
                api_version: 0,
                entry: String::new(),
                capabilities: Vec::new(),
                priority: DEFAULT_PLUGIN_PRIORITY,
                description: String::new(),
                root_dir: self.root_dir.clone(),
                sha256: None,
                trust_state: PluginTrustState::InvalidManifest,
                enabled: false,
                error: self.error.clone(),
                runtime_error: None,
            }
        }
    }
}

/// Scans a single `<plugins_root>/<dir>` directory for `plugin.json`, validating the manifest,
/// enforcing strict directory containment (blocking path traversal and symlink escapes), reading
/// the entry script, and computing the canonical SHA-256 digest.
///
/// Returns `None` when `plugin_dir` does not contain a `plugin.json` entry.
pub fn scan_plugin_dir(
    plugin_dir: &Path,
    allow_builtin_override: bool,
) -> Option<DiscoveredPlugin> {
    let manifest_path = plugin_dir.join("plugin.json");
    if fs::symlink_metadata(&manifest_path).is_err() {
        return None;
    }

    let dir_name = plugin_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_owned();

    let canon_dir = match fs::canonicalize(plugin_dir) {
        Ok(p) => p,
        Err(err) => {
            return Some(DiscoveredPlugin::invalid(
                dir_name,
                plugin_dir.to_path_buf(),
                format!("failed to resolve plugin directory: {err}"),
            ));
        }
    };

    let canon_manifest = match fs::canonicalize(&manifest_path) {
        Ok(p) => p,
        Err(err) => {
            return Some(DiscoveredPlugin::invalid(
                dir_name,
                plugin_dir.to_path_buf(),
                format!("failed to resolve plugin.json: {err}"),
            ));
        }
    };
    if !canon_manifest.starts_with(&canon_dir) || !canon_manifest.is_file() {
        return Some(DiscoveredPlugin::invalid(
            dir_name,
            plugin_dir.to_path_buf(),
            "plugin.json must be a regular file strictly inside the plugin directory".to_owned(),
        ));
    }

    let manifest_meta = match fs::metadata(&canon_manifest) {
        Ok(meta) => meta,
        Err(err) => {
            return Some(DiscoveredPlugin::invalid(
                dir_name,
                plugin_dir.to_path_buf(),
                format!("failed to stat plugin.json: {err}"),
            ));
        }
    };
    if manifest_meta.len() as usize > MAX_PLUGIN_MANIFEST_BYTES {
        return Some(DiscoveredPlugin::invalid(
            dir_name,
            plugin_dir.to_path_buf(),
            format!("plugin.json exceeds maximum size ({MAX_PLUGIN_MANIFEST_BYTES} bytes)"),
        ));
    }

    let manifest_bytes = match fs::read(&canon_manifest) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Some(DiscoveredPlugin::invalid(
                dir_name,
                plugin_dir.to_path_buf(),
                format!("failed to read plugin.json: {err}"),
            ));
        }
    };

    let manifest: PluginManifest = match serde_json::from_slice(&manifest_bytes) {
        Ok(m) => m,
        Err(err) => {
            return Some(DiscoveredPlugin::invalid(
                dir_name,
                plugin_dir.to_path_buf(),
                format!("invalid plugin.json: {err}"),
            ));
        }
    };

    if let Err(err) = validate_plugin_manifest(&manifest, allow_builtin_override) {
        return Some(DiscoveredPlugin::invalid_with_manifest(
            manifest,
            plugin_dir.to_path_buf(),
            err.to_string(),
        ));
    }

    let entry_path = plugin_dir.join(&manifest.entry);
    let canon_entry = match fs::canonicalize(&entry_path) {
        Ok(p) => p,
        Err(err) => {
            return Some(DiscoveredPlugin::invalid_with_manifest(
                manifest,
                plugin_dir.to_path_buf(),
                format!(
                    "failed to resolve plugin entry `{}`: {err}",
                    entry_path.display()
                ),
            ));
        }
    };
    if !canon_entry.starts_with(&canon_dir) || !canon_entry.is_file() {
        return Some(DiscoveredPlugin::invalid_with_manifest(
            manifest,
            plugin_dir.to_path_buf(),
            "plugin entry script escapes the plugin directory or is not a regular file".to_owned(),
        ));
    }

    let entry_meta = match fs::metadata(&canon_entry) {
        Ok(meta) => meta,
        Err(err) => {
            return Some(DiscoveredPlugin::invalid_with_manifest(
                manifest,
                plugin_dir.to_path_buf(),
                format!("failed to stat plugin entry: {err}"),
            ));
        }
    };
    if entry_meta.len() as usize > MAX_PLUGIN_ENTRY_BYTES {
        return Some(DiscoveredPlugin::invalid_with_manifest(
            manifest,
            plugin_dir.to_path_buf(),
            format!("plugin entry script exceeds maximum size ({MAX_PLUGIN_ENTRY_BYTES} bytes)"),
        ));
    }

    let entry_bytes = match fs::read(&canon_entry) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Some(DiscoveredPlugin::invalid_with_manifest(
                manifest,
                plugin_dir.to_path_buf(),
                format!("failed to read plugin entry script: {err}"),
            ));
        }
    };

    let source = match String::from_utf8(entry_bytes.clone()) {
        Ok(text) => text,
        Err(_) => {
            return Some(DiscoveredPlugin::invalid_with_manifest(
                manifest,
                plugin_dir.to_path_buf(),
                "plugin entry script must be valid UTF-8".to_owned(),
            ));
        }
    };

    let sha256 = compute_plugin_sha256(&manifest_bytes, &entry_bytes);
    let is_builtin_override = allow_builtin_override && is_reserved_builtin_plugin_id(&manifest.id);

    Some(DiscoveredPlugin {
        fallback_id: manifest.id.clone(),
        root_dir: plugin_dir.to_path_buf(),
        entry_path: Some(canon_entry),
        manifest: Some(manifest),
        sha256: Some(sha256),
        source: Some(source),
        is_builtin_override,
        error: None,
    })
}

/// Scans all immediate subdirectories under `root_dir` for `<id>/plugin.json` plugins.
///
/// Returns an empty list if `root_dir` does not exist yet.
pub fn scan_plugins_root(root_dir: &Path, allow_builtin_override: bool) -> Vec<DiscoveredPlugin> {
    let Ok(read_dir) = fs::read_dir(root_dir) else {
        return Vec::new();
    };
    let mut subdirs: Vec<PathBuf> = read_dir
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            !name.to_string_lossy().starts_with('.')
        })
        .map(|entry| entry.path())
        .filter(|path| {
            if allow_builtin_override {
                path.is_dir()
            } else {
                fs::symlink_metadata(path)
                    .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
            }
        })
        .collect();
    subdirs.sort();

    let mut discovered = Vec::new();
    for subdir in subdirs {
        if let Some(plugin) = scan_plugin_dir(&subdir, allow_builtin_override) {
            discovered.push(plugin);
        }
    }
    discovered
}

/// Scans optional developer `plugins_dir` (`allow_builtin_override = true`) and optional user
/// `user_plugins_dir` (`allow_builtin_override = false`), deduplicating roots and flagging
/// colliding plugin IDs deterministically.
pub fn scan_all_plugin_roots(
    plugins_dir: Option<&Path>,
    user_plugins_dir: Option<&Path>,
) -> Vec<DiscoveredPlugin> {
    let mut raw = Vec::new();
    let canon_dev = plugins_dir.and_then(|dir| fs::canonicalize(dir).ok());

    if let Some(dev_dir) = plugins_dir {
        raw.extend(scan_plugins_root(dev_dir, true));
    }
    if let Some(user_dir) = user_plugins_dir {
        let same_as_dev = canon_dev.is_some()
            && fs::canonicalize(user_dir)
                .ok()
                .is_some_and(|canon_user| Some(canon_user) == canon_dev);
        if !same_as_dev {
            raw.extend(scan_plugins_root(user_dir, false));
        }
    }

    let mut seen_valid_ids = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for mut item in raw {
        if item.error.is_none()
            && let Some(manifest) = &item.manifest
            && !seen_valid_ids.insert(manifest.id.clone())
        {
            let dup_id = manifest.id.clone();
            item.sha256 = None;
            item.source = None;
            item.entry_path = None;
            item.is_builtin_override = false;
            item.error = Some(format!("duplicate plugin id `{dup_id}`"));
        }
        out.push(item);
    }

    out.sort_by(|a, b| {
        a.priority()
            .cmp(&b.priority())
            .then_with(|| a.id().cmp(b.id()))
            .then_with(|| a.root_dir.cmp(&b.root_dir))
    });
    out
}
