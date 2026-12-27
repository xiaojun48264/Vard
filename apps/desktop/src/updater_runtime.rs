//! Off-UI-thread async online updater runtime for Vard Desktop.
//!
//! Architecture invariants:
//! - Red Line #3: Emits progress and lifecycle events over a bounded `crossbeam_channel::bounded`
//!   channel (`64`); never uses unbounded channels.
//! - Red Line #4: Zero sync network/disk I/O, zero `blocking_send`/`blocking_recv`, and zero
//!   `block_on` on the Rune GPU UI thread. All HTTP/TLS fetches, Ed25519 verification, streaming
//!   downloads, SHA-256 verification, zip-slip inspection, archive extraction, and atomic
//!   `active-release.json` updates run exclusively on the Tokio domain.
//! - Cryptographic fail-closed pipeline: `latest.json` raw bytes MUST verify against the embedded
//!   (or test-configured) Ed25519 public key before parsing JSON or trusting any download URL or
//!   checksum, and downloaded archives MUST match exact `payload_sha256` and `payload_size` and
//!   pass strict path-traversal checks before modifying `versions/` or `active-release.json`.

use std::cmp::Ordering;
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use app_kernel::{
    ACTIVE_RELEASE_SCHEMA_VERSION, ActiveReleaseState, DEFAULT_BETA_UPDATE_MANIFEST_URL,
    DEFAULT_UPDATE_MANIFEST_URL, UpdateChannel, UpdateEligibility, UpdateEvent, UpdateKind,
    UpdateManifest, UpdateSettings, UpdateTargetEntry, compare_versions, current_target_id,
    is_loopback_http_url, is_valid_update_url, redact_url_credentials,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use crossbeam_channel::{Receiver, Sender, bounded};
use futures_util::StreamExt;
use parking_lot::Mutex;
use ring::signature::{ED25519, UnparsedPublicKey};
use rune::Waker;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;
use vault_core::atomic_write_private;
use zip::ZipArchive;

const UPDATE_EVENT_QUEUE_CAPACITY: usize = 64;
const TERMINAL_EVENT_HEADROOM: usize = 8;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 4096;
const MAX_UNCOMPRESSED_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 10;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(50);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MANIFEST_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const PAYLOAD_READ_TIMEOUT: Duration = Duration::from_secs(60);

const MISSING_PUBLIC_KEY_ERROR_ZH: &str = "当前构建未内置官方更新验证公钥，已拒绝校验更新清单。";

/// ASN.1 DER SubjectPublicKeyInfo prefix for raw 32-byte Ed25519 public keys.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Environment variable overriding the updates root directory (`~/.vard/updates` by default).
pub const VARD_UPDATES_DIR_ENV: &str = "VARD_UPDATES_DIR";
/// Environment variable exported by `vard-desktop-thin` indicating the running launcher version.
pub const VARD_LAUNCHER_VERSION_ENV: &str = "VARD_LAUNCHER_VERSION";
/// Environment variable exported by `vard-desktop-thin` indicating the thin launcher executable
/// path.
pub const VARD_LAUNCHER_EXE_ENV: &str = "VARD_LAUNCHER_EXE";
/// Optional environment variable exported by `vard-desktop-thin` when the current launch rolled
/// back from a failed staged version.
pub const VARD_ROLLED_BACK_FROM_ENV: &str = "VARD_ROLLED_BACK_FROM";
/// Compile-time (and debug-only runtime) environment variable supplying the trusted Ed25519
/// update public key.
pub const VARD_UPDATE_PUBLIC_KEY_ENV: &str = "VARD_UPDATE_PUBLIC_KEY";

static STAGING_NONCE: AtomicU64 = AtomicU64::new(1);
static STAGING_MUTEX: Mutex<()> = Mutex::new(());

/// Configuration for [`DesktopUpdaterRuntime`].
#[derive(Clone)]
pub struct UpdaterConfig {
    /// Currently running application semver version (`env!("CARGO_PKG_VERSION")` by default).
    pub current_version: String,
    /// Running thin-launcher semver version (`VARD_LAUNCHER_VERSION` env var when launched via
    /// `vard-desktop-thin`, or `None` when running standalone).
    pub launcher_version: Option<String>,
    /// Running thin-launcher executable path (`VARD_LAUNCHER_EXE` env var when launched via
    /// `vard-desktop-thin`, or `None` when running standalone).
    pub launcher_exe: Option<PathBuf>,
    /// Version that `vard-desktop-thin` rolled back from during this launch
    /// (`VARD_ROLLED_BACK_FROM`), if any.
    pub rolled_back_from: Option<String>,
    /// Target triple key in `latest.json` (defaults to [`current_target_id`]).
    pub target_id: Option<String>,
    /// Default manifest URL used when `UpdateSettings::custom_manifest_url` is `None`.
    pub default_manifest_url: String,
    /// Trusted raw 32-byte Ed25519 public key used to verify `latest.json.sig`.
    /// `None` fails closed and refuses to verify or stage any update.
    pub public_key: Option<[u8; 32]>,
    /// Optional explicit updates root directory (defaults to `VARD_UPDATES_DIR` or
    /// `~/.vard/updates`).
    pub updates_dir: Option<PathBuf>,
    /// Optional explicit outbound HTTP/HTTPS/SOCKS5 proxy URL overriding `UpdateSettings::proxy_url`.
    pub proxy_url: Option<String>,
}

impl fmt::Debug for UpdaterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let default_manifest_url = redact_url_credentials(&self.default_manifest_url);
        let proxy_url = self.proxy_url.as_deref().map(redact_url_credentials);
        let public_key = self.public_key.as_ref().map(|_| "<ed25519:32B>");
        f.debug_struct("UpdaterConfig")
            .field("current_version", &self.current_version)
            .field("launcher_version", &self.launcher_version)
            .field("launcher_exe", &self.launcher_exe)
            .field("rolled_back_from", &self.rolled_back_from)
            .field("target_id", &self.target_id)
            .field("default_manifest_url", &default_manifest_url)
            .field("public_key", &public_key)
            .field("updates_dir", &self.updates_dir)
            .field("proxy_url", &proxy_url)
            .finish()
    }
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        let public_key = resolve_default_public_key();
        let launcher_version = std::env::var(VARD_LAUNCHER_VERSION_ENV)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let launcher_exe = std::env::var_os(VARD_LAUNCHER_EXE_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let rolled_back_from = std::env::var(VARD_ROLLED_BACK_FROM_ENV)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            launcher_version,
            launcher_exe,
            rolled_back_from,
            target_id: current_target_id().map(str::to_owned),
            default_manifest_url: DEFAULT_UPDATE_MANIFEST_URL.to_owned(),
            public_key,
            updates_dir: None,
            proxy_url: None,
        }
    }
}

impl UpdaterConfig {
    /// Resolves the effective updates root directory (`config.updates_dir` -> `VARD_UPDATES_DIR`
    /// -> `~/.vard/updates`).
    pub fn resolve_updates_dir(&self) -> PathBuf {
        if let Some(dir) = &self.updates_dir {
            return dir.clone();
        }
        if let Some(env_dir) = std::env::var_os(VARD_UPDATES_DIR_ENV)
            && !env_dir.is_empty()
        {
            return PathBuf::from(env_dir);
        }
        default_home_dir().join(".vard").join("updates")
    }

    /// Returns `true` when the process was launched via `vard-desktop-thin` with a known launcher
    /// version capable of A/B DLL swapping.
    pub fn launched_via_thin_launcher(&self) -> bool {
        self.launcher_version.is_some()
    }

    /// Effective launcher version used when checking `min_launcher_version`.
    pub fn effective_launcher_version(&self) -> &str {
        self.launcher_version
            .as_deref()
            .unwrap_or(&self.current_version)
    }

    /// Resolves the effective update manifest URL for `settings`, honoring explicit
    /// `custom_manifest_url` first and switching the official default feed to `latest-beta.json`
    /// when subscribed to [`UpdateChannel::Beta`].
    pub fn effective_manifest_url(&self, settings: &UpdateSettings) -> String {
        if let Some(custom) = settings
            .custom_manifest_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return custom.to_owned();
        }
        if settings.channel == UpdateChannel::Beta
            && self.default_manifest_url == DEFAULT_UPDATE_MANIFEST_URL
        {
            return DEFAULT_BETA_UPDATE_MANIFEST_URL.to_owned();
        }
        self.default_manifest_url.clone()
    }
}

/// Summary returned by [`confirm_boot_health_and_prune`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootHealthConfirmOutcome {
    /// `true` when `active-release.json` had `pending_health_check == true` and was confirmed.
    pub confirmed: bool,
    pub active_version: Option<String>,
    pub previous_version: Option<String>,
    pub pruned_versions: Vec<String>,
}

/// Verified update candidate cached in memory after `latest.json` passes Ed25519 signature check
/// and client eligibility evaluation.
#[derive(Clone)]
struct VerifiedUpdateCandidate {
    manifest: UpdateManifest,
    target: UpdateTargetEntry,
    effective_kind: UpdateKind,
    proxy_url: Option<String>,
}

impl fmt::Debug for VerifiedUpdateCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proxy_url = self.proxy_url.as_deref().map(redact_url_credentials);
        f.debug_struct("VerifiedUpdateCandidate")
            .field("manifest", &self.manifest)
            .field("target", &self.target)
            .field("effective_kind", &self.effective_kind)
            .field("proxy_url", &proxy_url)
            .finish()
    }
}

/// RAII guard that releases `active_generation` ONLY if this task is still the active generation
/// (preventing a cancelled task from clearing a newer task's `in_flight` state).
struct TaskGenerationGuard {
    active_generation: Arc<AtomicU64>,
    generation: u64,
}

impl Drop for TaskGenerationGuard {
    fn drop(&mut self) {
        let _ = self.active_generation.compare_exchange(
            self.generation,
            0,
            AtomicOrdering::AcqRel,
            AtomicOrdering::Acquire,
        );
    }
}

/// RAII guard that deletes a temporary `.zip.part` download file on error or task cancellation.
struct TempPartGuard(Option<PathBuf>);

impl TempPartGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempPartGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Non-blocking desktop updater runtime owning bounded event reporting and off-UI-thread Tokio
/// tasks.
pub struct DesktopUpdaterRuntime {
    config: UpdaterConfig,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    tx_events: Sender<UpdateEvent>,
    rx_events: Receiver<UpdateEvent>,
    candidate: Arc<Mutex<Option<VerifiedUpdateCandidate>>>,
    generation_counter: AtomicU64,
    active_generation: Arc<AtomicU64>,
    in_flight_task: Option<JoinHandle<()>>,
    health_confirm_dispatched: bool,
    health_in_flight: Arc<AtomicBool>,
    health_task: Option<JoinHandle<()>>,
    external_rt: Option<tokio::runtime::Handle>,
    owned_rt: Option<tokio::runtime::Runtime>,
}

impl DesktopUpdaterRuntime {
    /// Creates an updater runtime that lazily spins up a lightweight background Tokio runtime when
    /// the first check/download is requested (zero threads/I/O at startup).
    pub fn new(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        Self::with_config(UpdaterConfig::default(), waker_slot)
    }

    /// Creates an updater runtime with explicit [`UpdaterConfig`].
    pub fn with_config(config: UpdaterConfig, waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let (tx_events, rx_events) = bounded(UPDATE_EVENT_QUEUE_CAPACITY);
        Self {
            config,
            waker_slot,
            tx_events,
            rx_events,
            candidate: Arc::new(Mutex::new(None)),
            generation_counter: AtomicU64::new(1),
            active_generation: Arc::new(AtomicU64::new(0)),
            in_flight_task: None,
            health_confirm_dispatched: false,
            health_in_flight: Arc::new(AtomicBool::new(false)),
            health_task: None,
            external_rt: None,
            owned_rt: None,
        }
    }

    /// Creates an updater runtime executing tasks on a caller-provided Tokio runtime handle.
    pub fn with_handle(
        config: UpdaterConfig,
        rt_handle: tokio::runtime::Handle,
        waker_slot: Arc<Mutex<Option<Waker>>>,
    ) -> Self {
        let mut runtime = Self::with_config(config, waker_slot);
        runtime.external_rt = Some(rt_handle);
        runtime
    }

    /// Replaces runtime configuration (useful in tests before triggering checks).
    pub fn set_config(&mut self, config: UpdaterConfig) {
        self.config = config;
        *self.candidate.lock() = None;
    }

    pub fn config(&self) -> &UpdaterConfig {
        &self.config
    }

    pub fn launcher_version(&self) -> Option<String> {
        self.config.launcher_version.clone()
    }

    pub fn launcher_exe(&self) -> Option<&Path> {
        self.config.launcher_exe.as_deref()
    }

    pub fn launched_via_thin_launcher(&self) -> bool {
        self.config.launched_via_thin_launcher()
    }

    pub fn is_in_flight(&self) -> bool {
        self.active_generation.load(AtomicOrdering::Acquire) != 0
    }

    pub fn is_health_check_in_flight(&self) -> bool {
        self.health_in_flight.load(AtomicOrdering::Acquire)
    }

    /// Clears any cached verified update candidate (e.g. after switching channel or manifest URL).
    pub fn clear_candidate(&mut self) {
        *self.candidate.lock() = None;
    }

    /// Dispatches one-shot post-boot health confirmation off the Rune UI thread after the first
    /// live frame renders.
    ///
    /// Reads `<updates_dir>/active-release.json`; when `pending_health_check == true`, atomically
    /// clears `pending_health_check = false` and `boot_attempts = 0`, and prunes obsolete
    /// `versions/<old>/` directories while preserving `active_version` and `previous_version`.
    /// When `VARD_ROLLED_BACK_FROM` is set, also emits [`UpdateEvent::RollbackDetected`].
    pub fn confirm_boot_health_async(&mut self) -> bool {
        if self.health_confirm_dispatched {
            return false;
        }
        let Some(rt_handle) = self.ensure_runtime_handle() else {
            return false;
        };

        self.health_confirm_dispatched = true;
        self.health_in_flight.store(true, AtomicOrdering::Release);

        let updates_dir = self.config.resolve_updates_dir();
        let rolled_back_from = self.config.rolled_back_from.clone();
        let tx_events = self.tx_events.clone();
        let waker_slot = Arc::clone(&self.waker_slot);
        let health_in_flight = Arc::clone(&self.health_in_flight);

        self.health_task = Some(rt_handle.spawn(async move {
            let outcome =
                tokio::task::spawn_blocking(move || confirm_boot_health_and_prune(&updates_dir))
                    .await;

            if let Some(failed_version) = rolled_back_from {
                let active_version = match &outcome {
                    Ok(Ok(res)) => res.active_version.clone(),
                    _ => None,
                };
                emit_event(
                    &tx_events,
                    &waker_slot,
                    UpdateEvent::RollbackDetected {
                        failed_version,
                        active_version,
                    },
                );
            }

            health_in_flight.store(false, AtomicOrdering::Release);
        }));

        true
    }

    /// Clears the cached verified candidate when the user skips `version`.
    pub fn clear_candidate_if_version(&mut self, version: &str) {
        let mut guard = self.candidate.lock();
        if guard
            .as_ref()
            .is_some_and(|c| versions_match(&c.manifest.version, version))
        {
            *guard = None;
        }
    }

    /// Non-blocking drain of all queued [`UpdateEvent`]s during `phase_ingest`.
    pub fn drain_events(&mut self) -> Vec<UpdateEvent> {
        let mut events = Vec::new();
        while let Ok(ev) = self.rx_events.try_recv() {
            events.push(ev);
        }
        events
    }

    /// Starts an asynchronous update check off the UI thread.
    ///
    /// Returns `false` immediately if another check or download is already in flight.
    pub fn trigger_check(&mut self, settings: UpdateSettings) -> bool {
        let generation = self.next_task_generation();
        if self
            .active_generation
            .compare_exchange(
                0,
                generation,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            )
            .is_err()
        {
            return false;
        }

        let Some(rt_handle) = self.ensure_runtime_handle() else {
            let _ = self.active_generation.compare_exchange(
                generation,
                0,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            );
            emit_event(
                &self.tx_events,
                &self.waker_slot,
                UpdateEvent::Failed {
                    message: "更新后台服务初始化失败。".to_owned(),
                },
            );
            return true;
        };

        let config = self.config.clone();
        let tx_events = self.tx_events.clone();
        let waker_slot = Arc::clone(&self.waker_slot);
        let candidate_slot = Arc::clone(&self.candidate);
        let active_generation = Arc::clone(&self.active_generation);

        emit_event(&tx_events, &waker_slot, UpdateEvent::CheckStarted);

        self.in_flight_task = Some(rt_handle.spawn(async move {
            let _gen_guard = TaskGenerationGuard {
                active_generation: Arc::clone(&active_generation),
                generation,
            };
            let result = execute_check_for_updates(&config, &settings).await;
            if active_generation.load(AtomicOrdering::Acquire) != generation {
                return;
            }
            match result {
                Ok(CheckOutcome::UpToDate {
                    checked_at_epoch_secs,
                }) => {
                    *candidate_slot.lock() = None;
                    emit_event(
                        &tx_events,
                        &waker_slot,
                        UpdateEvent::UpToDate {
                            checked_at_epoch_secs,
                        },
                    );
                }
                Ok(CheckOutcome::Available {
                    candidate,
                    requires_launcher_upgrade,
                    checked_at_epoch_secs,
                }) => {
                    let event = UpdateEvent::UpdateAvailable {
                        version: candidate.manifest.version.clone(),
                        channel: candidate.manifest.channel,
                        published_at: candidate.manifest.published_at.clone(),
                        release_notes_md: candidate.manifest.release_notes_md.clone(),
                        update_kind: candidate.effective_kind,
                        payload_size: candidate.target.payload_size,
                        installer_url: candidate.target.installer_url.clone(),
                        requires_launcher_upgrade,
                        checked_at_epoch_secs,
                    };
                    *candidate_slot.lock() = Some(*candidate);
                    emit_event(&tx_events, &waker_slot, event);
                }
                Err(message) => {
                    *candidate_slot.lock() = None;
                    emit_event(&tx_events, &waker_slot, UpdateEvent::Failed { message });
                }
            }
        }));

        true
    }

    /// Starts streaming download, SHA-256 verification, zip-slip inspection, atomic extraction,
    /// and atomic `active-release.json` staging for the currently cached verified update candidate.
    pub fn trigger_download(&mut self) -> bool {
        let generation = self.next_task_generation();
        if self
            .active_generation
            .compare_exchange(
                0,
                generation,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            )
            .is_err()
        {
            return false;
        }

        if self.config.public_key.is_none() {
            let _ = self.active_generation.compare_exchange(
                generation,
                0,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            );
            emit_event(
                &self.tx_events,
                &self.waker_slot,
                UpdateEvent::Failed {
                    message: MISSING_PUBLIC_KEY_ERROR_ZH.to_owned(),
                },
            );
            return true;
        }

        let candidate = { self.candidate.lock().clone() };
        let Some(candidate) = candidate else {
            let _ = self.active_generation.compare_exchange(
                generation,
                0,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            );
            emit_event(
                &self.tx_events,
                &self.waker_slot,
                UpdateEvent::Failed {
                    message: "当前没有可下载的已验证更新版本。".to_owned(),
                },
            );
            return true;
        };

        if candidate.effective_kind == UpdateKind::Installer {
            let _ = self.active_generation.compare_exchange(
                generation,
                0,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            );
            emit_event(
                &self.tx_events,
                &self.waker_slot,
                UpdateEvent::Failed {
                    message: "该版本需要通过完整安装包升级，请前往下载安装程序。".to_owned(),
                },
            );
            return true;
        }

        let Some(rt_handle) = self.ensure_runtime_handle() else {
            let _ = self.active_generation.compare_exchange(
                generation,
                0,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            );
            emit_event(
                &self.tx_events,
                &self.waker_slot,
                UpdateEvent::Failed {
                    message: "更新后台服务初始化失败。".to_owned(),
                },
            );
            return true;
        };

        let config = self.config.clone();
        let tx_events = self.tx_events.clone();
        let waker_slot = Arc::clone(&self.waker_slot);
        let active_generation = Arc::clone(&self.active_generation);

        self.in_flight_task = Some(rt_handle.spawn(async move {
            let _gen_guard = TaskGenerationGuard {
                active_generation: Arc::clone(&active_generation),
                generation,
            };
            let result =
                execute_download_and_stage(&config, &candidate, &tx_events, &waker_slot).await;
            if active_generation.load(AtomicOrdering::Acquire) != generation {
                return;
            }
            match result {
                Ok(version) => {
                    emit_event(
                        &tx_events,
                        &waker_slot,
                        UpdateEvent::StagedReady { version },
                    );
                }
                Err(message) => {
                    emit_event(&tx_events, &waker_slot, UpdateEvent::Failed { message });
                }
            }
        }));

        true
    }

    /// Cancels any currently running background update task without blocking the UI thread.
    pub fn cancel_in_flight(&mut self) {
        if let Some(handle) = self.in_flight_task.take() {
            handle.abort();
        }
        self.active_generation.store(0, AtomicOrdering::Release);
    }

    fn next_task_generation(&self) -> u64 {
        loop {
            let g = self.generation_counter.fetch_add(1, AtomicOrdering::AcqRel);
            if g != 0 {
                return g;
            }
        }
    }

    fn ensure_runtime_handle(&mut self) -> Option<tokio::runtime::Handle> {
        if let Some(handle) = &self.external_rt {
            return Some(handle.clone());
        }
        if self.owned_rt.is_none() {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name("vard-updater-tokio")
                .enable_all()
                .build()
                .ok()?;
            self.owned_rt = Some(rt);
        }
        self.owned_rt.as_ref().map(|rt| rt.handle().clone())
    }
}

impl Drop for DesktopUpdaterRuntime {
    fn drop(&mut self) {
        self.cancel_in_flight();
        if let Some(handle) = self.health_task.take() {
            handle.abort();
        }
        self.health_in_flight.store(false, AtomicOrdering::Release);
        if let Some(rt) = self.owned_rt.take() {
            // Red Line #4: never block the Rune GPU UI thread on Drop.
            rt.shutdown_background();
        }
    }
}

enum CheckOutcome {
    UpToDate {
        checked_at_epoch_secs: u64,
    },
    Available {
        candidate: Box<VerifiedUpdateCandidate>,
        requires_launcher_upgrade: bool,
        checked_at_epoch_secs: u64,
    },
}

/// Verifies a raw 64-byte base64-encoded Ed25519 signature (`latest.json.sig`) against the exact
/// manifest bytes (`latest.json`) and a 32-byte Ed25519 public key.
///
/// Compatible with `scripts/release-manifest.mjs sign`.
pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    sig_b64: &str,
    pubkey_bytes: &[u8; 32],
) -> Result<(), String> {
    let trimmed = sig_b64.trim();
    if trimmed.is_empty() {
        return Err("更新清单签名文件为空，已中止更新。".to_owned());
    }
    let sig_bytes = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|_| "更新清单签名格式无效，已中止更新。".to_owned())?;
    if sig_bytes.len() != 64 {
        return Err("更新清单签名长度无效，已中止更新。".to_owned());
    }
    let public_key = UnparsedPublicKey::new(&ED25519, pubkey_bytes);
    public_key
        .verify(manifest_bytes, &sig_bytes)
        .map_err(|_| "更新清单 Ed25519 签名校验失败，已中止更新。".to_owned())
}

/// Decodes an Ed25519 public key from raw 32-byte base64, 64-char hex, SPKI DER base64, or SPKI
/// PEM text (matching `scripts/release-manifest.mjs`).
pub fn decode_ed25519_public_key(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Ed25519 公钥不能为空。".to_owned());
    }

    if trimmed.contains("BEGIN PUBLIC KEY") {
        let b64_body: String = trimmed
            .lines()
            .filter(|line| !line.trim_start().starts_with("-----"))
            .map(str::trim)
            .collect();
        let der = BASE64_STANDARD
            .decode(b64_body)
            .map_err(|_| "无法解析 PEM 格式的 Ed25519 公钥。".to_owned())?;
        return extract_raw_pubkey_from_spki(&der);
    }

    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes =
            hex::decode(trimmed).map_err(|_| "无法解析十六进制 Ed25519 公钥。".to_owned())?;
        return bytes
            .try_into()
            .map_err(|_| "十六进制 Ed25519 公钥长度必须为 32 字节。".to_owned());
    }

    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = BASE64_STANDARD
        .decode(compact)
        .map_err(|_| "无法解析 Base64 格式的 Ed25519 公钥。".to_owned())?;
    if decoded.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        return Ok(out);
    }
    if decoded.len() == 44 {
        return extract_raw_pubkey_from_spki(&decoded);
    }
    if let Ok(as_utf8) = std::str::from_utf8(&decoded)
        && as_utf8.contains("BEGIN PUBLIC KEY")
    {
        return decode_ed25519_public_key(as_utf8);
    }
    Err("不支持的 Ed25519 公钥格式。".to_owned())
}

fn extract_raw_pubkey_from_spki(der: &[u8]) -> Result<[u8; 32], String> {
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        return Err("Ed25519 SPKI 公钥结构无效。".to_owned());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&der[12..]);
    Ok(out)
}

fn resolve_default_public_key() -> Option<[u8; 32]> {
    #[cfg(debug_assertions)]
    if let Ok(env_key) = std::env::var(VARD_UPDATE_PUBLIC_KEY_ENV) {
        let trimmed = env_key.trim();
        if !trimmed.is_empty() {
            return decode_ed25519_public_key(trimmed).ok();
        }
    }
    option_env!("VARD_UPDATE_PUBLIC_KEY")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|compile_key| decode_ed25519_public_key(compile_key).ok())
}

/// Derives the companion signature URL (`<manifest_url>.sig`) preserving any query string.
pub fn derive_signature_url(manifest_url: &str) -> String {
    let trimmed = manifest_url.trim();
    if let Some((base, query)) = trimmed.split_once('?') {
        format!("{base}.sig?{query}")
    } else {
        format!("{trimmed}.sig")
    }
}

async fn execute_check_for_updates(
    config: &UpdaterConfig,
    settings: &UpdateSettings,
) -> Result<CheckOutcome, String> {
    let Some(public_key) = config.public_key else {
        return Err(MISSING_PUBLIC_KEY_ERROR_ZH.to_owned());
    };

    let manifest_url = config.effective_manifest_url(settings);
    if !is_valid_update_url(&manifest_url) {
        return Err("更新清单地址无效：仅支持 HTTPS 地址（本地回环地址除外）。".to_owned());
    }
    let sig_url = derive_signature_url(&manifest_url);

    let effective_proxy = config
        .proxy_url
        .as_deref()
        .or(settings.proxy_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let client = build_http_client(
        &config.current_version,
        effective_proxy.as_deref(),
        &manifest_url,
        MANIFEST_REQUEST_TIMEOUT,
    )?;

    // Fetch both raw manifest bytes and detached signature text before parsing any JSON.
    let manifest_bytes = fetch_bounded_bytes(&client, &manifest_url, MAX_MANIFEST_BYTES)
        .await
        .map_err(|err| format!("获取更新清单失败：{err}"))?;
    let sig_bytes = fetch_bounded_bytes(&client, &sig_url, MAX_SIGNATURE_BYTES)
        .await
        .map_err(|err| format!("获取更新清单签名失败：{err}"))?;
    let sig_text = std::str::from_utf8(&sig_bytes)
        .map_err(|_| "更新清单签名文件编码无效，已中止更新。".to_owned())?;

    // CRITICAL: verify Ed25519 signature on exact raw manifest bytes BEFORE trusting JSON.
    verify_manifest_signature(&manifest_bytes, sig_text, &public_key)?;

    let manifest_str = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| "更新清单不是有效的 UTF-8 文本。".to_owned())?;
    let manifest = UpdateManifest::parse_json(manifest_str)
        .map_err(|err| format!("更新清单校验失败：{}", err.message_zh()))?;

    let checked_at_epoch_secs = now_unix_secs();
    let Some(target_id) = config.target_id.as_deref() else {
        return Ok(CheckOutcome::UpToDate {
            checked_at_epoch_secs,
        });
    };

    let eligibility = manifest
        .evaluate_for_client(
            &config.current_version,
            config.effective_launcher_version(),
            settings.channel,
            target_id,
        )
        .map_err(|err| format!("版本号评估失败：{}", err.message_zh()))?;

    match eligibility {
        UpdateEligibility::UpToDate
        | UpdateEligibility::ChannelFiltered
        | UpdateEligibility::TargetUnavailable { .. } => Ok(CheckOutcome::UpToDate {
            checked_at_epoch_secs,
        }),
        UpdateEligibility::Available {
            target,
            effective_kind,
            requires_launcher_upgrade,
        } => {
            if settings
                .skipped_version
                .as_deref()
                .is_some_and(|skipped| versions_match(skipped, &manifest.version))
            {
                return Ok(CheckOutcome::UpToDate {
                    checked_at_epoch_secs,
                });
            }
            // If the process was NOT launched via `vard-desktop-thin`, in-place A/B DLL swap is
            // unavailable; force the installer upgrade path instead.
            let (effective_kind, requires_launcher_upgrade) =
                if !config.launched_via_thin_launcher() {
                    (UpdateKind::Installer, true)
                } else {
                    (effective_kind, requires_launcher_upgrade)
                };
            Ok(CheckOutcome::Available {
                candidate: Box::new(VerifiedUpdateCandidate {
                    manifest,
                    target,
                    effective_kind,
                    proxy_url: effective_proxy,
                }),
                requires_launcher_upgrade,
                checked_at_epoch_secs,
            })
        }
    }
}

async fn execute_download_and_stage(
    config: &UpdaterConfig,
    candidate: &VerifiedUpdateCandidate,
    tx_events: &Sender<UpdateEvent>,
    waker_slot: &Arc<Mutex<Option<Waker>>>,
) -> Result<String, String> {
    if config.public_key.is_none() {
        return Err(MISSING_PUBLIC_KEY_ERROR_ZH.to_owned());
    }
    if !is_valid_update_url(&candidate.target.payload_url) {
        return Err("更新包下载地址无效：仅支持 HTTPS 地址（本地回环地址除外）。".to_owned());
    }

    let version = candidate.manifest.version.clone();
    let updates_dir = config.resolve_updates_dir();
    let downloads_dir = updates_dir.join("downloads");
    tokio::fs::create_dir_all(&downloads_dir)
        .await
        .map_err(|err| format!("创建更新缓存目录失败：{err}"))?;

    let nonce = STAGING_NONCE.fetch_add(1, AtomicOrdering::Relaxed);
    let safe_ver = sanitize_version_for_path(&version)?;
    let part_path = downloads_dir.join(format!(
        ".payload-{safe_ver}-{}-{nonce}.zip.part",
        std::process::id()
    ));

    let client = build_http_client(
        &config.current_version,
        candidate.proxy_url.as_deref(),
        &candidate.target.payload_url,
        PAYLOAD_READ_TIMEOUT,
    )?;

    let response = client
        .get(&candidate.target.payload_url)
        .send()
        .await
        .map_err(|err| format!("下载更新包失败：{err}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "下载更新包失败：服务器返回状态码 {}",
            response.status().as_u16()
        ));
    }

    let expected_size = candidate.target.payload_size;
    let total_bytes = response.content_length().or(Some(expected_size));
    let mut part_guard = TempPartGuard::new(part_path.clone());
    let mut part_file = tokio::fs::File::create(&part_path)
        .await
        .map_err(|err| format!("创建临时下载文件失败：{err}"))?;

    let mut hasher = Sha256::new();
    let mut downloaded_bytes: u64 = 0;
    let mut last_emitted_bytes: u64 = 0;
    let mut last_emitted_at = Instant::now();
    let mut emitted_once = false;

    let mut stream = response.bytes_stream();
    let download_res: Result<(), String> = async {
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| format!("读取更新包数据流失败：{err}"))?;
            downloaded_bytes = downloaded_bytes
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| "更新包大小溢出，已中止下载。".to_owned())?;
            if downloaded_bytes > expected_size {
                return Err(format!(
                    "更新包大小超出清单声明（实际超过 {expected_size} 字节），已中止下载。"
                ));
            }
            hasher.update(&chunk);
            part_file
                .write_all(&chunk)
                .await
                .map_err(|err| format!("写入临时更新包失败：{err}"))?;

            // Throttle non-final progress by elapsed interval AND reserve queue headroom so
            // terminal/lifecycle events are never dropped under UI stalls.
            let should_emit = !emitted_once || last_emitted_at.elapsed() >= PROGRESS_EMIT_INTERVAL;
            if should_emit
                && tx_events.len() < UPDATE_EVENT_QUEUE_CAPACITY - TERMINAL_EVENT_HEADROOM
            {
                emitted_once = true;
                last_emitted_bytes = downloaded_bytes;
                last_emitted_at = Instant::now();
                emit_event(
                    tx_events,
                    waker_slot,
                    UpdateEvent::DownloadProgress {
                        version: version.clone(),
                        downloaded_bytes,
                        total_bytes,
                    },
                );
            }
        }
        part_file
            .flush()
            .await
            .map_err(|err| format!("刷新临时更新包失败：{err}"))?;
        part_file
            .sync_all()
            .await
            .map_err(|err| format!("同步临时更新包到磁盘失败：{err}"))?;
        Ok(())
    }
    .await;

    drop(part_file);
    download_res?;

    if downloaded_bytes != last_emitted_bytes
        && tx_events.len() < UPDATE_EVENT_QUEUE_CAPACITY - (TERMINAL_EVENT_HEADROOM / 2)
    {
        emit_event(
            tx_events,
            waker_slot,
            UpdateEvent::DownloadProgress {
                version: version.clone(),
                downloaded_bytes,
                total_bytes,
            },
        );
    }

    emit_event(
        tx_events,
        waker_slot,
        UpdateEvent::Verifying {
            version: version.clone(),
        },
    );

    if downloaded_bytes != expected_size {
        return Err(format!(
            "更新包大小校验失败（期望 {expected_size} 字节，实际 {downloaded_bytes} 字节），已中止更新。"
        ));
    }

    let actual_sha = hex::encode(hasher.finalize());
    let expected_sha = candidate.target.payload_sha256.to_ascii_lowercase();
    if actual_sha != expected_sha {
        return Err("更新包 SHA-256 完整性校验失败，已中止更新。".to_owned());
    }

    // Perform zip-slip validation, atomic staging extraction, and atomic active-release.json
    // update inside `spawn_blocking` so Tokio async workers are never stalled by sync disk I/O.
    let stage_version = version.clone();
    let stage_updates_dir = updates_dir.clone();
    let stage_part_path = part_path.clone();
    let stage_res = tokio::task::spawn_blocking(move || {
        extract_and_activate_release(&stage_part_path, &stage_updates_dir, &stage_version)
    })
    .await
    .map_err(|err| format!("后台解压任务异常终止：{err}"))?;

    let _ = tokio::fs::remove_file(&part_path).await;
    part_guard.disarm();
    stage_res?;
    Ok(version)
}

/// Validates every entry in `zip_path` for path traversal / symlinks, enforces a strict real
/// decompressed byte budget (`MAX_UNCOMPRESSED_ARCHIVE_BYTES`), extracts atomically into
/// `<updates_dir>/versions/<version>/`, and atomically writes `<updates_dir>/active-release.json`
/// preserving `previous_version` and setting `pending_health_check = true`, `boot_attempts = 0`.
pub fn extract_and_activate_release(
    zip_path: &Path,
    updates_dir: &Path,
    version: &str,
) -> Result<PathBuf, String> {
    extract_and_activate_release_with_budget(
        zip_path,
        updates_dir,
        version,
        MAX_UNCOMPRESSED_ARCHIVE_BYTES,
    )
}

/// Inner implementation of [`extract_and_activate_release`] accepting an explicit uncompressed
/// byte budget (serialized across concurrent callers via `STAGING_MUTEX`).
pub fn extract_and_activate_release_with_budget(
    zip_path: &Path,
    updates_dir: &Path,
    version: &str,
    max_uncompressed_bytes: u64,
) -> Result<PathBuf, String> {
    let _staging_lock = STAGING_MUTEX.lock();

    let safe_ver = sanitize_version_for_path(version)?;
    let versions_dir = updates_dir.join("versions");
    fs::create_dir_all(&versions_dir).map_err(|err| format!("创建版本目录失败：{err}"))?;

    let file = File::open(zip_path).map_err(|err| format!("打开更新压缩包失败：{err}"))?;
    let mut archive =
        ZipArchive::new(file).map_err(|err| format!("更新压缩包格式无效或已损坏：{err}"))?;

    // Pass 1: strictly inspect EVERY entry before creating any staging files.
    let mut total_uncompressed: u64 = 0;
    let mut regular_file_count: usize = 0;
    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|err| format!("读取压缩包条目失败：{err}"))?;
        validate_zip_entry_safe(&entry)?;
        if !entry.is_dir() {
            regular_file_count += 1;
            total_uncompressed = total_uncompressed
                .checked_add(entry.size())
                .ok_or_else(|| "更新压缩包解压体积异常，已拒绝解压。".to_owned())?;
            if total_uncompressed > max_uncompressed_bytes {
                return Err("更新压缩包解压体积超出安全上限，已拒绝解压。".to_owned());
            }
        }
    }
    if regular_file_count == 0 {
        return Err("更新压缩包为空，已拒绝更新。".to_owned());
    }

    // Pass 2: extract cleanly into a private sibling staging directory while enforcing a real
    // decompressed byte budget via `io::Read::take` (defending against forged zip headers).
    let nonce = STAGING_NONCE.fetch_add(1, AtomicOrdering::Relaxed);
    let staging_dir = versions_dir.join(format!(
        ".staging-{safe_ver}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&staging_dir).map_err(|err| format!("创建暂存目录失败：{err}"))?;

    let extract_result = (|| -> Result<(), String> {
        let mut remaining_budget = max_uncompressed_bytes;
        for idx in 0..archive.len() {
            let mut entry = archive
                .by_index(idx)
                .map_err(|err| format!("读取压缩包条目失败：{err}"))?;
            let rel_path = validate_zip_entry_safe(&entry)?;
            let dest_path = staging_dir.join(&rel_path);
            if entry.is_dir() {
                fs::create_dir_all(&dest_path)
                    .map_err(|err| format!("创建解压子目录失败：{err}"))?;
                continue;
            }
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent).map_err(|err| format!("创建解压父目录失败：{err}"))?;
            }
            let declared_size = entry.size();
            let mut out_file =
                File::create(&dest_path).map_err(|err| format!("写入解压文件失败：{err}"))?;
            let mut limited = io::Read::take(&mut entry, remaining_budget.saturating_add(1));
            let written = io::copy(&mut limited, &mut out_file)
                .map_err(|err| format!("解压文件内容失败：{err}"))?;
            if written > remaining_budget || written > declared_size {
                return Err("更新压缩包实际解压体积超出安全上限，已拒绝解压。".to_owned());
            }
            remaining_budget -= written;
            out_file
                .sync_all()
                .map_err(|err| format!("同步解压文件失败：{err}"))?;

            #[cfg(unix)]
            apply_unix_extracted_permissions(&dest_path, entry.unix_mode())?;
        }
        Ok(())
    })();

    if let Err(err) = extract_result {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    // Pass 3: atomically promote `.staging-<ver>-...` -> `versions/<ver>/`.
    let target_dir = versions_dir.join(&safe_ver);
    let backup_dir = if target_dir.exists() {
        let old_dir = versions_dir.join(format!(".old-{safe_ver}-{}-{nonce}", std::process::id()));
        fs::rename(&target_dir, &old_dir).map_err(|err| {
            let _ = fs::remove_dir_all(&staging_dir);
            format!("备份已有版本目录失败：{err}")
        })?;
        Some(old_dir)
    } else {
        None
    };

    if let Err(err) = fs::rename(&staging_dir, &target_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        if let Some(old_dir) = backup_dir {
            let _ = fs::rename(&old_dir, &target_dir);
        }
        return Err(format!("提交新版本目录失败：{err}"));
    }

    if let Some(old_dir) = backup_dir {
        let _ = fs::remove_dir_all(&old_dir);
    }

    // Pass 4: atomically update `<updates_dir>/active-release.json`.
    write_active_release_atomic(updates_dir, version)?;

    Ok(target_dir)
}

fn validate_zip_entry_safe<R: io::Read>(
    entry: &zip::read::ZipFile<'_, R>,
) -> Result<PathBuf, String> {
    if entry.is_symlink() {
        return Err("更新压缩包包含符号链接条目，已拒绝解压。".to_owned());
    }
    if let Some(mode) = entry.unix_mode()
        && (mode & 0o170000) == 0o120000
    {
        return Err("更新压缩包包含符号链接条目，已拒绝解压。".to_owned());
    }

    let raw_name = entry.name();
    if raw_name.is_empty()
        || raw_name.starts_with('/')
        || raw_name.starts_with('\\')
        || raw_name.contains('\0')
        || raw_name.contains(':')
    {
        return Err("更新压缩包包含非法绝对路径或保留字符，已拒绝解压。".to_owned());
    }

    for segment in raw_name.split(['/', '\\']) {
        if segment == ".." {
            return Err("更新压缩包包含上级目录越界路径，已拒绝解压。".to_owned());
        }
    }

    let Some(enclosed) = entry.enclosed_name() else {
        return Err("更新压缩包包含路径越界条目，已拒绝解压。".to_owned());
    };
    if enclosed.as_os_str().is_empty() {
        return Err("更新压缩包包含空路径条目，已拒绝解压。".to_owned());
    }
    for comp in enclosed.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("更新压缩包包含路径越界条目，已拒绝解压。".to_owned());
            }
        }
    }
    Ok(enclosed)
}

#[cfg(unix)]
fn apply_unix_extracted_permissions(path: &Path, unix_mode: Option<u32>) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let is_shared_lib = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("so") || ext.eq_ignore_ascii_case("dylib"));
    let is_exec = unix_mode.is_some_and(|mode| (mode & 0o111) != 0);
    if is_shared_lib || is_exec {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|err| format!("设置动态库可执行权限失败：{err}"))?;
    }
    Ok(())
}

/// Atomically updates `<updates_dir>/active-release.json` preserving `previous_version`, setting
/// `active_version = Some(new_version)`, `pending_health_check = true`, and `boot_attempts = 0`.
pub fn write_active_release_atomic(
    updates_dir: &Path,
    new_version: &str,
) -> Result<ActiveReleaseState, String> {
    let active_path = updates_dir.join("active-release.json");
    let mut state = match fs::read_to_string(&active_path) {
        Ok(raw) => serde_json::from_str::<ActiveReleaseState>(&raw).unwrap_or_default(),
        Err(_) => ActiveReleaseState::default(),
    };

    if let Some(current_active) = state.active_version.as_deref()
        && !versions_match(current_active, new_version)
    {
        state.previous_version = Some(current_active.to_owned());
    }
    state.schema_version = ACTIVE_RELEASE_SCHEMA_VERSION;
    state.active_version = Some(new_version.to_owned());
    state.pending_health_check = true;
    state.boot_attempts = 0;
    state
        .failed_versions
        .retain(|failed| !versions_match(failed, new_version));
    state.updated_at_epoch_secs = now_unix_secs();

    let mut json = serde_json::to_vec_pretty(&state)
        .map_err(|err| format!("序列化更新状态文件失败：{err}"))?;
    json.push(b'\n');
    atomic_write_private(&active_path, &json)
        .map_err(|err| format!("原子写入更新状态文件失败：{err}"))?;

    Ok(state)
}

/// Confirms a healthy post-boot startup on disk and prunes obsolete `versions/<old>/` directories.
///
/// - Reads `<updates_dir>/active-release.json`; returns default outcome if absent.
/// - When `pending_health_check == true`, atomically clears `pending_health_check = false` and
///   `boot_attempts = 0` via sibling temp file + atomic `rename`, then deletes stale version
///   directories under `<updates_dir>/versions/` while retaining `active_version`,
///   `previous_version`, and dot-prefixed temporary staging entries.
pub fn confirm_boot_health_and_prune(
    updates_dir: &Path,
) -> Result<BootHealthConfirmOutcome, String> {
    let active_path = updates_dir.join("active-release.json");
    let raw = match fs::read_to_string(&active_path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(BootHealthConfirmOutcome::default());
        }
        Err(err) => return Err(format!("读取更新状态文件失败：{err}")),
    };

    let mut state = serde_json::from_str::<ActiveReleaseState>(&raw)
        .map_err(|err| format!("解析更新状态文件失败：{err}"))?;

    if !state.pending_health_check {
        return Ok(BootHealthConfirmOutcome {
            confirmed: false,
            active_version: state.active_version,
            previous_version: state.previous_version,
            pruned_versions: Vec::new(),
        });
    }

    state.schema_version = ACTIVE_RELEASE_SCHEMA_VERSION;
    state.pending_health_check = false;
    state.boot_attempts = 0;
    state.updated_at_epoch_secs = now_unix_secs();

    let mut json = serde_json::to_vec_pretty(&state)
        .map_err(|err| format!("序列化更新状态文件失败：{err}"))?;
    json.push(b'\n');
    atomic_write_private(&active_path, &json)
        .map_err(|err| format!("原子写入更新状态文件失败：{err}"))?;

    let pruned_versions = prune_obsolete_version_dirs(
        &updates_dir.join("versions"),
        state.active_version.as_deref(),
        state.previous_version.as_deref(),
    );

    Ok(BootHealthConfirmOutcome {
        confirmed: true,
        active_version: state.active_version,
        previous_version: state.previous_version,
        pruned_versions,
    })
}

fn prune_obsolete_version_dirs(
    versions_dir: &Path,
    active_version: Option<&str>,
    previous_version: Option<&str>,
) -> Vec<String> {
    let Ok(entries) = fs::read_dir(versions_dir) else {
        return Vec::new();
    };
    let mut pruned = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let keep_active = active_version.is_some_and(|v| v.trim() == name);
        let keep_previous = previous_version.is_some_and(|v| v.trim() == name);
        if keep_active || keep_previous {
            continue;
        }
        if path.is_dir() && fs::remove_dir_all(&path).is_ok() {
            pruned.push(name);
        }
    }
    pruned.sort();
    pruned
}

fn sanitize_version_for_path(version: &str) -> Result<String, String> {
    let trimmed = version.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.contains(':')
    {
        return Err("更新版本号包含非法路径字符。".to_owned());
    }
    Ok(trimmed.to_owned())
}

fn build_http_client(
    current_version: &str,
    proxy_url: Option<&str>,
    target_url: &str,
    read_timeout: Duration,
) -> Result<reqwest::Client, String> {
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECT_HOPS {
            return attempt.error("重定向次数超过安全上限");
        }
        let target = attempt.url();
        let target_str = target.as_str();
        let from_https = attempt.previous().iter().any(|u| u.scheme() == "https");
        let is_https = target.scheme() == "https";
        let is_loopback = is_loopback_http_url(target_str);
        if (from_https && !is_https && !is_loopback) || (!is_https && !is_loopback) {
            return attempt.error("已拒绝重定向至非 HTTPS 地址");
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .user_agent(format!("Vard/{current_version}"))
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .read_timeout(read_timeout)
        .redirect(redirect_policy);

    if let Some(proxy_str) = proxy_url {
        let redacted = redact_url_credentials(proxy_str);
        let proxy = reqwest::Proxy::all(proxy_str)
            .map_err(|_| format!("无效的代理地址「{redacted}」，请检查代理配置。"))?;
        builder = builder.no_proxy().proxy(proxy);
    } else if is_loopback_http_url(target_url) {
        // Bypass host environment proxies for local loopback test endpoints when no explicit
        // proxy override is configured.
        builder = builder.no_proxy();
    }

    builder
        .build()
        .map_err(|err| format!("初始化网络客户端失败：{err}"))
}

async fn fetch_bounded_bytes(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|err| format!("网络请求失败：{err}"))?;
    if !response.status().is_success() {
        return Err(format!("服务器返回状态码 {}", response.status().as_u16()));
    }
    if let Some(len) = response.content_length()
        && len > max_bytes as u64
    {
        return Err(format!("响应内容超出大小上限（{max_bytes} 字节）"));
    }
    let mut out = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|err| format!("读取响应流失败：{err}"))?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("响应内容超出大小上限（{max_bytes} 字节）"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn emit_event(
    tx: &Sender<UpdateEvent>,
    waker_slot: &Arc<Mutex<Option<Waker>>>,
    event: UpdateEvent,
) {
    // Red Line #3 & #4: strictly non-blocking bounded try_send.
    let _ = tx.try_send(event);
    if let Some(waker) = waker_slot.lock().as_ref() {
        waker();
    }
}

fn versions_match(a: &str, b: &str) -> bool {
    match compare_versions(a, b) {
        Ok(Ordering::Equal) => true,
        _ => a.trim() == b.trim(),
    }
}

fn default_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn ed25519_verify_accepts_valid_signature_and_rejects_tampering() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate keypair");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse keypair");
        let pubkey: [u8; 32] = pair.public_key().as_ref().try_into().expect("32-byte pub");

        let manifest = br#"{"schema_version":1,"version":"0.2.0"}"#;
        let sig = pair.sign(manifest);
        let sig_b64 = format!("{}\n", BASE64_STANDARD.encode(sig.as_ref()));

        assert!(verify_manifest_signature(manifest, &sig_b64, &pubkey).is_ok());

        // Tamper 1 byte -> must fail
        let tampered = br#"{"schema_version":1,"version":"0.2.1"}"#;
        assert!(verify_manifest_signature(tampered, &sig_b64, &pubkey).is_err());

        // Bad base64 / wrong length -> must fail
        assert!(verify_manifest_signature(manifest, "not-valid-base64!!!", &pubkey).is_err());
        assert!(
            verify_manifest_signature(manifest, &BASE64_STANDARD.encode([0u8; 32]), &pubkey)
                .is_err()
        );
    }

    #[test]
    fn derive_signature_url_preserves_query_string() {
        assert_eq!(
            derive_signature_url("https://example.com/releases/latest.json"),
            "https://example.com/releases/latest.json.sig"
        );
        assert_eq!(
            derive_signature_url("https://example.com/latest.json?token=abc"),
            "https://example.com/latest.json.sig?token=abc"
        );
    }

    #[test]
    fn decode_ed25519_public_key_supports_raw_base64_hex_and_spki_pem() {
        let raw = [0x42u8; 32];
        let b64 = BASE64_STANDARD.encode(raw);
        let hex_str = hex::encode(raw);
        let mut spki = Vec::with_capacity(44);
        spki.extend_from_slice(&ED25519_SPKI_PREFIX);
        spki.extend_from_slice(&raw);
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            BASE64_STANDARD.encode(&spki)
        );

        assert_eq!(decode_ed25519_public_key(&b64).unwrap(), raw);
        assert_eq!(decode_ed25519_public_key(&hex_str).unwrap(), raw);
        assert_eq!(decode_ed25519_public_key(&pem).unwrap(), raw);
    }
}
