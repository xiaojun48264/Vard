//! Canonical release manifest (`latest.json`), A/B launcher activation state
//! (`active-release.json`), persisted update preferences, and non-blocking UI status projections
//! shared across `app-kernel`, `vault-core`, `apps/desktop`, and `apps/desktop-thin`.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use semver::Version;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const UPDATE_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const ACTIVE_RELEASE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_UPDATE_MANIFEST_URL: &str =
    "https://github.com/xiaojun48264/Vard/releases/latest/download/latest.json";
pub const DEFAULT_UPDATE_CHECK_INTERVAL_HOURS: u32 = 24;

pub const TARGET_WINDOWS_X86_64: &str = "windows-x86_64";
pub const TARGET_MACOS_ARM64: &str = "macos-arm64";
pub const TARGET_LINUX_X86_64: &str = "linux-x86_64";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Beta,
}

impl UpdateChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }

    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Stable => "稳定版",
            Self::Beta => "测试版",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "stable" => Some(Self::Stable),
            "beta" => Some(Self::Beta),
            _ => None,
        }
    }

    /// Returns `true` when a subscriber on `self` is eligible for a release published on
    /// `release_channel` (`Stable` accepts only `Stable`; `Beta` accepts both `Stable` and `Beta`).
    pub const fn accepts_release_channel(self, release_channel: Self) -> bool {
        match self {
            Self::Stable => matches!(release_channel, Self::Stable),
            Self::Beta => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateKind {
    #[default]
    ThinRuntime,
    Installer,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTargetEntry {
    pub payload_url: String,
    pub payload_sha256: String,
    pub payload_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_sha256: Option<String>,
    #[serde(default)]
    pub update_kind: UpdateKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema_version: u32,
    pub version: String,
    pub channel: UpdateChannel,
    pub published_at: String,
    #[serde(default)]
    pub release_notes_md: String,
    pub min_launcher_version: String,
    pub targets: BTreeMap<String, UpdateTargetEntry>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UpdateManifestError {
    #[error("failed to parse update manifest JSON: {0}")]
    Json(String),
    #[error("unsupported update manifest schema_version {found} (expected {expected})")]
    UnsupportedSchemaVersion { found: u32, expected: u32 },
    #[error("invalid semver version `{value}`: {reason}")]
    InvalidSemver { value: String, reason: String },
    #[error("manifest field `{field}` must not be empty")]
    EmptyField { field: &'static str },
    #[error("target `{target}` has invalid SHA-256 digest in `{field}`: `{digest}`")]
    InvalidSha256 {
        target: String,
        field: &'static str,
        digest: String,
    },
    #[error("target `{target}` has invalid URL in `{field}`")]
    InvalidUrl { target: String, field: &'static str },
    #[error("target `{target}` must specify a non-zero payload_size")]
    ZeroPayloadSize { target: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateEligibility {
    UpToDate,
    ChannelFiltered,
    TargetUnavailable {
        target_id: String,
    },
    Available {
        target: UpdateTargetEntry,
        effective_kind: UpdateKind,
        requires_launcher_upgrade: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveReleaseState {
    #[serde(default = "default_active_release_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    #[serde(default)]
    pub pending_health_check: bool,
    #[serde(default)]
    pub boot_attempts: u32,
    #[serde(default)]
    pub failed_versions: Vec<String>,
    #[serde(default)]
    pub updated_at_epoch_secs: u64,
}

impl Default for ActiveReleaseState {
    fn default() -> Self {
        Self {
            schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
            active_version: None,
            previous_version: None,
            pending_health_check: false,
            boot_attempts: 0,
            failed_versions: Vec::new(),
            updated_at_epoch_secs: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSettings {
    #[serde(default = "default_true")]
    pub auto_check_enabled: bool,
    #[serde(default)]
    pub channel: UpdateChannel,
    #[serde(default = "default_check_interval_hours")]
    pub check_interval_hours: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_manifest_url: Option<String>,
    /// Optional explicit outbound HTTP/HTTPS/SOCKS5 proxy URL for update downloads
    /// (e.g. `http://127.0.0.1:8080` or `socks5h://127.0.0.1:1080`). `None` uses system/env proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            auto_check_enabled: true,
            channel: UpdateChannel::Stable,
            check_interval_hours: DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
            skipped_version: None,
            custom_manifest_url: None,
            proxy_url: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available,
    Downloading,
    Verifying,
    ReadyToRestart,
    InstallerRequired,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateStatusProjection {
    pub current_version: String,
    pub launcher_version: Option<String>,
    pub channel: UpdateChannel,
    pub phase: UpdatePhase,
    pub available_version: Option<String>,
    pub release_notes_md: Option<String>,
    pub published_at: Option<String>,
    pub update_kind: Option<UpdateKind>,
    pub installer_url: Option<String>,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub staged_version: Option<String>,
    pub last_checked_epoch_secs: Option<u64>,
    pub last_error: Option<String>,
    pub rolled_back_from_version: Option<String>,
}

impl Default for UpdateStatusProjection {
    fn default() -> Self {
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            launcher_version: None,
            channel: UpdateChannel::Stable,
            phase: UpdatePhase::Idle,
            available_version: None,
            release_notes_md: None,
            published_at: None,
            update_kind: None,
            installer_url: None,
            downloaded_bytes: 0,
            total_bytes: None,
            staged_version: None,
            last_checked_epoch_secs: None,
            last_error: None,
            rolled_back_from_version: None,
        }
    }
}

impl UpdateStatusProjection {
    /// Applies a non-blocking [`UpdateEvent`] emitted by the background updater runtime onto this
    /// UI projection.
    pub fn apply_event(&mut self, event: &UpdateEvent) {
        match event {
            UpdateEvent::CheckStarted => {
                self.phase = UpdatePhase::Checking;
                self.last_error = None;
            }
            UpdateEvent::UpToDate {
                checked_at_epoch_secs,
            } => {
                self.phase = UpdatePhase::UpToDate;
                self.available_version = None;
                self.release_notes_md = None;
                self.published_at = None;
                self.update_kind = None;
                self.installer_url = None;
                self.downloaded_bytes = 0;
                self.total_bytes = None;
                self.last_checked_epoch_secs = Some(*checked_at_epoch_secs);
                self.last_error = None;
            }
            UpdateEvent::UpdateAvailable {
                version,
                channel: _,
                published_at,
                release_notes_md,
                update_kind,
                payload_size,
                installer_url,
                requires_launcher_upgrade,
                checked_at_epoch_secs,
            } => {
                self.phase = if *requires_launcher_upgrade || *update_kind == UpdateKind::Installer
                {
                    UpdatePhase::InstallerRequired
                } else {
                    UpdatePhase::Available
                };
                self.available_version = Some(version.clone());
                self.published_at = Some(published_at.clone());
                self.release_notes_md = Some(release_notes_md.clone());
                self.update_kind = Some(*update_kind);
                self.installer_url = installer_url.clone();
                self.downloaded_bytes = 0;
                self.total_bytes = Some(*payload_size);
                self.last_checked_epoch_secs = Some(*checked_at_epoch_secs);
                self.last_error = None;
            }
            UpdateEvent::DownloadProgress {
                version,
                downloaded_bytes,
                total_bytes,
            } => {
                self.phase = UpdatePhase::Downloading;
                self.available_version = Some(version.clone());
                self.downloaded_bytes = *downloaded_bytes;
                if total_bytes.is_some() {
                    self.total_bytes = *total_bytes;
                }
                self.last_error = None;
            }
            UpdateEvent::Verifying { version } => {
                self.phase = UpdatePhase::Verifying;
                self.available_version = Some(version.clone());
                self.last_error = None;
            }
            UpdateEvent::StagedReady { version } => {
                self.phase = UpdatePhase::ReadyToRestart;
                self.available_version = Some(version.clone());
                self.staged_version = Some(version.clone());
                self.last_error = None;
            }
            UpdateEvent::Failed { message } => {
                self.phase = UpdatePhase::Error;
                self.last_error = Some(message.clone());
            }
            UpdateEvent::RollbackDetected {
                failed_version,
                active_version: _,
            } => {
                self.rolled_back_from_version = Some(failed_version.clone());
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateEvent {
    CheckStarted,
    UpToDate {
        checked_at_epoch_secs: u64,
    },
    UpdateAvailable {
        version: String,
        channel: UpdateChannel,
        published_at: String,
        release_notes_md: String,
        update_kind: UpdateKind,
        payload_size: u64,
        installer_url: Option<String>,
        requires_launcher_upgrade: bool,
        checked_at_epoch_secs: u64,
    },
    DownloadProgress {
        version: String,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
    },
    Verifying {
        version: String,
    },
    StagedReady {
        version: String,
    },
    Failed {
        message: String,
    },
    RollbackDetected {
        failed_version: String,
        active_version: Option<String>,
    },
}

impl UpdateManifest {
    /// Parses and validates a canonical `latest.json` release manifest.
    pub fn parse_json(raw: &str) -> Result<Self, UpdateManifestError> {
        let manifest: Self =
            serde_json::from_str(raw).map_err(|e| UpdateManifestError::Json(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates schema version, semver fields, timestamps, URLs, and SHA-256 digests.
    pub fn validate(&self) -> Result<(), UpdateManifestError> {
        if self.schema_version != UPDATE_MANIFEST_SCHEMA_VERSION {
            return Err(UpdateManifestError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: UPDATE_MANIFEST_SCHEMA_VERSION,
            });
        }
        parse_semver(&self.version)?;
        parse_semver(&self.min_launcher_version)?;
        if self.published_at.trim().is_empty() {
            return Err(UpdateManifestError::EmptyField {
                field: "published_at",
            });
        }
        for (target_id, entry) in &self.targets {
            entry.validate(target_id)?;
        }
        Ok(())
    }

    pub fn parsed_version(&self) -> Result<Version, UpdateManifestError> {
        parse_semver(&self.version)
    }

    pub fn parsed_min_launcher_version(&self) -> Result<Version, UpdateManifestError> {
        parse_semver(&self.min_launcher_version)
    }

    pub fn target(&self, target_id: &str) -> Option<&UpdateTargetEntry> {
        self.targets.get(target_id)
    }

    pub fn target_for_current_platform(&self) -> Option<&UpdateTargetEntry> {
        current_target_id().and_then(|id| self.targets.get(id))
    }

    /// Returns `true` if this release may be offered to a client subscribed to `subscribed`.
    ///
    /// A `Stable` subscriber rejects both `UpdateChannel::Beta` manifests and any prerelease
    /// semver (e.g. `0.2.0-beta.1`) even if the manifest `channel` field was mislabeled.
    pub fn is_channel_eligible(&self, subscribed: UpdateChannel) -> bool {
        if !subscribed.accepts_release_channel(self.channel) {
            return false;
        }
        if matches!(subscribed, UpdateChannel::Stable) {
            match self.parsed_version() {
                Ok(v) => v.pre.is_empty(),
                Err(_) => false,
            }
        } else {
            true
        }
    }

    pub fn is_newer_than(&self, current_version: &str) -> Result<bool, UpdateManifestError> {
        is_newer_version(&self.version, current_version)
    }

    pub fn requires_launcher_upgrade(
        &self,
        launcher_version: &str,
    ) -> Result<bool, UpdateManifestError> {
        Ok(compare_versions(launcher_version, &self.min_launcher_version)? == Ordering::Less)
    }

    /// Evaluates update eligibility for a client with the given running version, thin-launcher
    /// version, subscribed channel, and target identifier.
    pub fn evaluate_for_client(
        &self,
        current_version: &str,
        launcher_version: &str,
        subscribed_channel: UpdateChannel,
        target_id: &str,
    ) -> Result<UpdateEligibility, UpdateManifestError> {
        if !self.is_channel_eligible(subscribed_channel) {
            return Ok(UpdateEligibility::ChannelFiltered);
        }
        if !self.is_newer_than(current_version)? {
            return Ok(UpdateEligibility::UpToDate);
        }
        let Some(target) = self.target(target_id) else {
            return Ok(UpdateEligibility::TargetUnavailable {
                target_id: target_id.to_owned(),
            });
        };
        let requires_launcher_upgrade = self.requires_launcher_upgrade(launcher_version)?;
        let effective_kind = if requires_launcher_upgrade {
            UpdateKind::Installer
        } else {
            target.update_kind
        };
        Ok(UpdateEligibility::Available {
            target: target.clone(),
            effective_kind,
            requires_launcher_upgrade,
        })
    }
}

impl UpdateTargetEntry {
    pub fn validate(&self, target_id: &str) -> Result<(), UpdateManifestError> {
        if !is_valid_http_url(&self.payload_url) {
            return Err(UpdateManifestError::InvalidUrl {
                target: target_id.to_owned(),
                field: "payload_url",
            });
        }
        if !is_valid_sha256(&self.payload_sha256) {
            return Err(UpdateManifestError::InvalidSha256 {
                target: target_id.to_owned(),
                field: "payload_sha256",
                digest: self.payload_sha256.clone(),
            });
        }
        if self.payload_size == 0 {
            return Err(UpdateManifestError::ZeroPayloadSize {
                target: target_id.to_owned(),
            });
        }
        if let Some(url) = &self.installer_url
            && !is_valid_http_url(url)
        {
            return Err(UpdateManifestError::InvalidUrl {
                target: target_id.to_owned(),
                field: "installer_url",
            });
        }
        if let Some(digest) = &self.installer_sha256
            && !is_valid_sha256(digest)
        {
            return Err(UpdateManifestError::InvalidSha256 {
                target: target_id.to_owned(),
                field: "installer_sha256",
                digest: digest.clone(),
            });
        }
        Ok(())
    }
}

/// Parses a semver version string (accepting an optional leading `v` or `V`).
pub fn parse_semver(raw: &str) -> Result<Version, UpdateManifestError> {
    let trimmed = raw.trim();
    let normalized = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    Version::parse(normalized).map_err(|e| UpdateManifestError::InvalidSemver {
        value: raw.to_owned(),
        reason: e.to_string(),
    })
}

fn is_valid_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    matches!(rest, Some(after) if !after.is_empty())
}

pub fn compare_versions(a: &str, b: &str) -> Result<Ordering, UpdateManifestError> {
    let va = parse_semver(a)?;
    let vb = parse_semver(b)?;
    Ok(va.cmp(&vb))
}

pub fn is_newer_version(candidate: &str, current: &str) -> Result<bool, UpdateManifestError> {
    Ok(compare_versions(candidate, current)? == Ordering::Greater)
}

pub const fn target_id_for(os: &str, arch: &str) -> Option<&'static str> {
    match (os.as_bytes(), arch.as_bytes()) {
        (b"windows", b"x86_64") => Some(TARGET_WINDOWS_X86_64),
        (b"macos", b"aarch64") => Some(TARGET_MACOS_ARM64),
        (b"linux", b"x86_64") => Some(TARGET_LINUX_X86_64),
        _ => None,
    }
}

pub const fn current_target_id() -> Option<&'static str> {
    target_id_for(std::env::consts::OS, std::env::consts::ARCH)
}

const fn default_active_release_schema_version() -> u32 {
    ACTIVE_RELEASE_SCHEMA_VERSION
}

const fn default_true() -> bool {
    true
}

const fn default_check_interval_hours() -> u32 {
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_manifest_json() -> String {
        format!(
            r###"{{
  "schema_version": 1,
  "version": "0.2.0",
  "channel": "stable",
  "published_at": "2026-04-01T12:00:00Z",
  "release_notes_md": "## What's New\n- Online updater",
  "min_launcher_version": "0.1.0",
  "targets": {{
    "windows-x86_64": {{
      "payload_url": "https://github.com/xiaojun48264/Vard/releases/download/v0.2.0/vard-0.2.0-windows-x86_64-runtime.zip",
      "payload_sha256": "{SAMPLE_SHA}",
      "payload_size": 12345678,
      "installer_url": "https://github.com/xiaojun48264/Vard/releases/download/v0.2.0/vard-0.2.0-windows-x86_64-setup.exe",
      "installer_sha256": "{SAMPLE_SHA}",
      "update_kind": "thin-runtime"
    }}
  }}
}}"###
        )
    }

    #[test]
    fn parse_valid_manifest_json_and_roundtrip_canonical_fields() {
        let manifest =
            UpdateManifest::parse_json(&sample_manifest_json()).expect("valid manifest parses");
        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.version, "0.2.0");
        assert_eq!(manifest.channel, UpdateChannel::Stable);
        assert_eq!(manifest.min_launcher_version, "0.1.0");
        let win = manifest
            .targets
            .get(TARGET_WINDOWS_X86_64)
            .expect("windows-x86_64 entry");
        assert_eq!(win.update_kind, UpdateKind::ThinRuntime);
        assert_eq!(win.payload_size, 12_345_678);

        let serialized = serde_json::to_string(&manifest).expect("serialize");
        assert!(serialized.contains(r#""channel":"stable""#));
        assert!(serialized.contains(r#""update_kind":"thin-runtime""#));
        let reparsed = UpdateManifest::parse_json(&serialized).expect("reparse");
        assert_eq!(reparsed, manifest);
    }

    #[test]
    fn manifest_rejects_unsupported_schema_bad_sha_bad_url_and_zero_size() {
        let bad_schema =
            sample_manifest_json().replace(r#""schema_version": 1"#, r#""schema_version": 2"#);
        assert_eq!(
            UpdateManifest::parse_json(&bad_schema),
            Err(UpdateManifestError::UnsupportedSchemaVersion {
                found: 2,
                expected: 1,
            })
        );

        let bad_sha = sample_manifest_json().replace(SAMPLE_SHA, "not-a-sha256");
        assert!(matches!(
            UpdateManifest::parse_json(&bad_sha),
            Err(UpdateManifestError::InvalidSha256 {
                field: "payload_sha256",
                ..
            })
        ));

        let bad_url = sample_manifest_json().replace("https://", "file://");
        assert!(matches!(
            UpdateManifest::parse_json(&bad_url),
            Err(UpdateManifestError::InvalidUrl {
                field: "payload_url",
                ..
            })
        ));

        let zero_size =
            sample_manifest_json().replace(r#""payload_size": 12345678"#, r#""payload_size": 0"#);
        assert!(matches!(
            UpdateManifest::parse_json(&zero_size),
            Err(UpdateManifestError::ZeroPayloadSize { .. })
        ));

        let empty_published = sample_manifest_json().replace("2026-04-01T12:00:00Z", "   ");
        assert_eq!(
            UpdateManifest::parse_json(&empty_published),
            Err(UpdateManifestError::EmptyField {
                field: "published_at"
            })
        );
    }

    #[test]
    fn semver_comparison_handles_multi_digit_and_prerelease_precedence() {
        assert_eq!(
            compare_versions("0.10.0", "0.9.9").unwrap(),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("v0.2.0", "0.2.0").unwrap(),
            Ordering::Equal
        );
        assert_eq!(
            compare_versions("0.2.0-beta.1", "0.2.0").unwrap(),
            Ordering::Less
        );
        assert_eq!(
            compare_versions("0.2.0-beta.2", "0.2.0-beta.1").unwrap(),
            Ordering::Greater
        );
        assert!(is_newer_version("0.2.0", "0.1.0").unwrap());
        assert!(!is_newer_version("0.1.0", "0.1.0").unwrap());
        assert!(!is_newer_version("0.1.0", "0.2.0").unwrap());
        assert!(is_newer_version("0.2.0", "0.2.0-beta.3").unwrap());
        assert!(parse_semver("not-a-version").is_err());
    }

    #[test]
    fn channel_eligibility_filters_beta_from_stable_but_allows_stable_on_beta() {
        assert!(UpdateChannel::Stable.accepts_release_channel(UpdateChannel::Stable));
        assert!(!UpdateChannel::Stable.accepts_release_channel(UpdateChannel::Beta));
        assert!(UpdateChannel::Beta.accepts_release_channel(UpdateChannel::Stable));
        assert!(UpdateChannel::Beta.accepts_release_channel(UpdateChannel::Beta));

        let mut manifest = UpdateManifest::parse_json(&sample_manifest_json()).unwrap();
        assert!(manifest.is_channel_eligible(UpdateChannel::Stable));
        assert!(manifest.is_channel_eligible(UpdateChannel::Beta));

        // Explicit beta channel is rejected for stable subscribers.
        manifest.channel = UpdateChannel::Beta;
        manifest.version = "0.2.0-beta.1".to_owned();
        assert!(!manifest.is_channel_eligible(UpdateChannel::Stable));
        assert!(manifest.is_channel_eligible(UpdateChannel::Beta));

        // Even if channel is mislabeled "stable", a prerelease semver is still rejected on Stable.
        manifest.channel = UpdateChannel::Stable;
        assert!(!manifest.is_channel_eligible(UpdateChannel::Stable));
        assert!(manifest.is_channel_eligible(UpdateChannel::Beta));
    }

    #[test]
    fn platform_target_resolution_maps_supported_os_arch_and_current_platform() {
        assert_eq!(
            target_id_for("windows", "x86_64"),
            Some(TARGET_WINDOWS_X86_64)
        );
        assert_eq!(target_id_for("macos", "aarch64"), Some(TARGET_MACOS_ARM64));
        assert_eq!(target_id_for("linux", "x86_64"), Some(TARGET_LINUX_X86_64));
        assert_eq!(target_id_for("freebsd", "x86_64"), None);

        let current = current_target_id();
        if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
            assert_eq!(current, Some(TARGET_WINDOWS_X86_64));
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            assert_eq!(current, Some(TARGET_MACOS_ARM64));
        } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            assert_eq!(current, Some(TARGET_LINUX_X86_64));
        }

        let mut manifest = UpdateManifest::parse_json(&sample_manifest_json()).unwrap();
        if let Some(tid) = current {
            let entry = manifest.targets.values().next().unwrap().clone();
            manifest.targets.insert(tid.to_owned(), entry);
            assert!(manifest.target_for_current_platform().is_some());
        }
    }

    #[test]
    fn evaluate_for_client_enforces_launcher_upgrade_and_target_availability() {
        let mut manifest = UpdateManifest::parse_json(&sample_manifest_json()).unwrap();
        manifest.min_launcher_version = "0.1.5".to_owned();

        // Up-to-date when current >= manifest version
        assert_eq!(
            manifest
                .evaluate_for_client(
                    "0.2.0",
                    "0.2.0",
                    UpdateChannel::Stable,
                    TARGET_WINDOWS_X86_64
                )
                .unwrap(),
            UpdateEligibility::UpToDate
        );

        // Launcher meets min_launcher_version -> ThinRuntime preserved
        let eligible = manifest
            .evaluate_for_client(
                "0.1.5",
                "0.1.5",
                UpdateChannel::Stable,
                TARGET_WINDOWS_X86_64,
            )
            .unwrap();
        assert!(matches!(
            eligible,
            UpdateEligibility::Available {
                effective_kind: UpdateKind::ThinRuntime,
                requires_launcher_upgrade: false,
                ..
            }
        ));

        // Launcher older than min_launcher_version -> downgraded to Installer
        let launcher_too_old = manifest
            .evaluate_for_client(
                "0.1.0",
                "0.1.0",
                UpdateChannel::Stable,
                TARGET_WINDOWS_X86_64,
            )
            .unwrap();
        assert!(matches!(
            launcher_too_old,
            UpdateEligibility::Available {
                effective_kind: UpdateKind::Installer,
                requires_launcher_upgrade: true,
                ..
            }
        ));

        // Missing target entry -> TargetUnavailable
        assert_eq!(
            manifest
                .evaluate_for_client("0.1.0", "0.1.5", UpdateChannel::Stable, TARGET_MACOS_ARM64)
                .unwrap(),
            UpdateEligibility::TargetUnavailable {
                target_id: TARGET_MACOS_ARM64.to_owned(),
            }
        );
    }

    #[test]
    fn active_release_state_and_update_settings_default_and_deserialize_empty_json() {
        let empty_active: ActiveReleaseState = serde_json::from_str("{}").expect("empty active");
        assert_eq!(empty_active, ActiveReleaseState::default());
        assert_eq!(empty_active.schema_version, ACTIVE_RELEASE_SCHEMA_VERSION);
        assert!(!empty_active.pending_health_check);

        let empty_settings: UpdateSettings = serde_json::from_str("{}").expect("empty settings");
        assert_eq!(empty_settings, UpdateSettings::default());
        assert!(empty_settings.auto_check_enabled);
        assert_eq!(empty_settings.channel, UpdateChannel::Stable);
        assert_eq!(empty_settings.check_interval_hours, 24);
        assert_eq!(empty_settings.proxy_url, None);

        let mut projection = UpdateStatusProjection::default();
        projection.apply_event(&UpdateEvent::CheckStarted);
        assert_eq!(projection.phase, UpdatePhase::Checking);
        projection.apply_event(&UpdateEvent::UpdateAvailable {
            version: "0.2.0".to_owned(),
            channel: UpdateChannel::Stable,
            published_at: "2026-04-01T12:00:00Z".to_owned(),
            release_notes_md: "Notes".to_owned(),
            update_kind: UpdateKind::ThinRuntime,
            payload_size: 4096,
            installer_url: None,
            requires_launcher_upgrade: false,
            checked_at_epoch_secs: 100,
        });
        assert_eq!(projection.phase, UpdatePhase::Available);
        assert_eq!(projection.available_version.as_deref(), Some("0.2.0"));
        assert_eq!(projection.total_bytes, Some(4096));

        projection.apply_event(&UpdateEvent::DownloadProgress {
            version: "0.2.0".to_owned(),
            downloaded_bytes: 2048,
            total_bytes: Some(4096),
        });
        assert_eq!(projection.phase, UpdatePhase::Downloading);
        assert_eq!(projection.downloaded_bytes, 2048);

        projection.apply_event(&UpdateEvent::Verifying {
            version: "0.2.0".to_owned(),
        });
        assert_eq!(projection.phase, UpdatePhase::Verifying);

        projection.apply_event(&UpdateEvent::StagedReady {
            version: "0.2.0".to_owned(),
        });
        assert_eq!(projection.phase, UpdatePhase::ReadyToRestart);
        assert_eq!(projection.staged_version.as_deref(), Some("0.2.0"));

        projection.apply_event(&UpdateEvent::RollbackDetected {
            failed_version: "0.2.0".to_owned(),
            active_version: Some("0.1.0".to_owned()),
        });
        assert_eq!(
            projection.rolled_back_from_version.as_deref(),
            Some("0.2.0")
        );

        let populated = ActiveReleaseState {
            schema_version: 1,
            active_version: Some("0.2.0".to_owned()),
            previous_version: Some("0.1.0".to_owned()),
            pending_health_check: true,
            boot_attempts: 1,
            failed_versions: vec!["0.1.9".to_owned()],
            updated_at_epoch_secs: 1_750_000_000,
        };
        let encoded = serde_json::to_string(&populated).expect("encode active release");
        let decoded: ActiveReleaseState = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, populated);
    }

    #[test]
    fn release_manifest_script_end_to_end_and_rust_parse_compat() {
        use std::fs;
        use std::path::PathBuf;
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        match Command::new("node").arg("--version").output() {
            Ok(out) if out.status.success() => {}
            _ => return,
        }

        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let script = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root")
            .join("scripts")
            .join("release-manifest.mjs");
        assert!(script.is_file(), "missing {}", script.display());

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!(
            "vard-manifest-e2e-{}-{}",
            std::process::id(),
            nonce
        ));
        let assets = tmp.join("release-assets");
        fs::create_dir_all(&assets).expect("create temp assets dir");

        let priv_key = tmp.join("update.key");
        let pub_key = tmp.join("update.pub");
        let pub_raw = tmp.join("update.pub.b64");
        let latest_json = assets.join("latest.json");
        let latest_sig = assets.join("latest.json.sig");

        // 1. keygen
        let out = Command::new("node")
            .args([
                script.to_str().unwrap(),
                "keygen",
                "--out-private",
                priv_key.to_str().unwrap(),
                "--out-public",
                pub_key.to_str().unwrap(),
                "--out-public-raw",
                pub_raw.to_str().unwrap(),
            ])
            .output()
            .expect("run keygen");
        assert!(
            out.status.success(),
            "keygen failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let raw_b64 = fs::read_to_string(&pub_raw)
            .expect("read raw pubkey")
            .trim()
            .to_owned();
        assert_eq!(
            raw_b64.len(),
            44,
            "32-byte Ed25519 pubkey base64 is 44 chars"
        );

        // 2. create synthetic assets for all 3 targets + SHA256SUMS.txt
        let files = [
            (
                "vard-0.2.0-windows-x86_64-runtime.zip",
                b"win-runtime-zip-bytes".as_slice(),
            ),
            (
                "vard-0.2.0-windows-x86_64-setup.exe",
                b"win-setup-exe-bytes".as_slice(),
            ),
            (
                "vard-0.2.0-macos-arm64-runtime.zip",
                b"mac-runtime-zip-bytes".as_slice(),
            ),
            ("vard-0.2.0-macos-arm64.dmg", b"mac-dmg-bytes".as_slice()),
            (
                "vard-0.2.0-linux-x86_64-runtime.zip",
                b"linux-runtime-zip-bytes".as_slice(),
            ),
            ("vard_0.2.0_amd64.deb", b"linux-deb-bytes".as_slice()),
        ];
        for (name, content) in files {
            fs::write(assets.join(name), content).expect("write synthetic asset");
        }
        // Compute SHA256SUMS.txt via node crypto to independently test checksum cross-verification
        let sums_script = r#"
const crypto = require('crypto'), fs = require('fs'), path = require('path');
const dir = process.argv[1];
const lines = fs.readdirSync(dir).sort().map(f => {
  const h = crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, f))).digest('hex');
  return `${h}  ${f}`;
});
fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), lines.join('\n') + '\n');
"#;
        let out = Command::new("node")
            .args(["-e", sums_script, assets.to_str().unwrap()])
            .output()
            .expect("write SHA256SUMS.txt");
        assert!(out.status.success());

        // 3. generate
        let out = Command::new("node")
            .args([
                script.to_str().unwrap(),
                "generate",
                "--assets-dir",
                assets.to_str().unwrap(),
                "--version",
                "0.2.0",
                "--base-url",
                "https://github.com/xiaojun48264/Vard/releases/download/v0.2.0",
                "--min-launcher-version",
                "0.1.0",
                "--release-notes",
                "## Highlights\n- Signed online updater",
                "--require-all-targets",
                "--out",
                latest_json.to_str().unwrap(),
            ])
            .output()
            .expect("run generate");
        assert!(
            out.status.success(),
            "generate failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // 4. Rust cross-compatibility: parse generated latest.json with app_kernel::UpdateManifest
        let manifest_raw = fs::read_to_string(&latest_json).expect("read latest.json");
        let parsed = UpdateManifest::parse_json(&manifest_raw)
            .expect("Rust UpdateManifest must parse JS-generated latest.json");
        assert_eq!(parsed.schema_version, UPDATE_MANIFEST_SCHEMA_VERSION);
        assert_eq!(parsed.version, "0.2.0");
        assert_eq!(parsed.channel, UpdateChannel::Stable);
        assert_eq!(parsed.min_launcher_version, "0.1.0");
        assert_eq!(parsed.targets.len(), 3);
        for tid in [
            TARGET_WINDOWS_X86_64,
            TARGET_MACOS_ARM64,
            TARGET_LINUX_X86_64,
        ] {
            let entry = parsed.target(tid).expect("target present");
            assert_eq!(entry.update_kind, UpdateKind::ThinRuntime);
            assert!(entry.installer_url.is_some());
            assert!(entry.installer_sha256.is_some());
        }

        // 5. sign (via env var containing base64-encoded PEM, matching CI secret usage)
        let pem_bytes = fs::read(&priv_key).expect("read priv key");
        let out = Command::new("node")
            .args([
                script.to_str().unwrap(),
                "sign",
                "--input",
                latest_json.to_str().unwrap(),
                "--output",
                latest_sig.to_str().unwrap(),
                "--key-env",
                "TEST_VARD_SIGNING_KEY",
            ])
            .env(
                "TEST_VARD_SIGNING_KEY",
                String::from_utf8(pem_bytes).unwrap(),
            )
            .output()
            .expect("run sign");
        assert!(
            out.status.success(),
            "sign failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // 6. verify with PEM file AND raw base64 public key + asset digest check
        let out = Command::new("node")
            .args([
                script.to_str().unwrap(),
                "verify",
                "--input",
                latest_json.to_str().unwrap(),
                "--signature",
                latest_sig.to_str().unwrap(),
                "--public-key-file",
                pub_key.to_str().unwrap(),
                "--assets-dir",
                assets.to_str().unwrap(),
            ])
            .output()
            .expect("run verify with pem");
        assert!(
            out.status.success(),
            "verify (pem) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out = Command::new("node")
            .args([
                script.to_str().unwrap(),
                "verify",
                "--input",
                latest_json.to_str().unwrap(),
                "--signature",
                latest_sig.to_str().unwrap(),
                "--public-key",
                &raw_b64,
            ])
            .output()
            .expect("run verify with raw base64");
        assert!(
            out.status.success(),
            "verify (raw base64) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // 7. tamper manifest -> verify MUST fail
        let tampered_json = manifest_raw.replace("0.2.0", "0.2.1");
        fs::write(&latest_json, &tampered_json).expect("write tampered manifest");
        let out = Command::new("node")
            .args([
                script.to_str().unwrap(),
                "verify",
                "--input",
                latest_json.to_str().unwrap(),
                "--signature",
                latest_sig.to_str().unwrap(),
                "--public-key",
                &raw_b64,
            ])
            .output()
            .expect("run verify on tampered manifest");
        assert!(
            !out.status.success(),
            "tampered manifest must fail Ed25519 signature verification"
        );

        // 8. tamper SHA256SUMS.txt -> generate MUST fail
        fs::write(
            assets.join("SHA256SUMS.txt"),
            format!("{SAMPLE_SHA}  vard-0.2.0-windows-x86_64-runtime.zip\n"),
        )
        .expect("corrupt SHA256SUMS");
        let out = Command::new("node")
            .args([
                script.to_str().unwrap(),
                "generate",
                "--assets-dir",
                assets.to_str().unwrap(),
                "--version",
                "0.2.0",
                "--base-url",
                "https://github.com/xiaojun48264/Vard/releases/download/v0.2.0",
                "--out",
                latest_json.to_str().unwrap(),
            ])
            .output()
            .expect("run generate with bad checksums");
        assert!(
            !out.status.success(),
            "mismatched SHA256SUMS.txt must fail manifest generation"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
