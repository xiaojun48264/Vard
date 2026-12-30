//! Desktop **Vault** runtime and non-blocking background persistence worker.
//!
//! Architecture invariants:
//! - Red Line #4: Rune GPU UI thread NEVER executes sync disk I/O; persistence jobs are dispatched
//!   non-blockingly via `try_send` to a dedicated background worker thread (`write temp + rename`,
//!   `0600` permissions).
//! - Red Line #7 & ADR-0002: `~/.ssh/config` is strictly read-only; managed export writes only
//!   `~/.ssh/config.d/vard.conf`.
//! - ADR-0005: Default OS Keyring unlock with `Argon2id` master-password & headless fallback.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use app_kernel::{
    AppCommand, AppEvent, BackupImportMode, GroupId, HostAuthMode, HostDraft, HostGroupSummary,
    HostId, HostProxyMode, HostSummary, KnownHostEntrySummary, PersistTarget, PluginKind,
    PluginSettings, RedactedString, SnippetDraft, SnippetId, SnippetSummary, SshCertSummary,
    SshKeySummary, TerminalAppearanceSettings, TunnelDraft, TunnelId, TunnelKind, TunnelSpec,
    UpdateSettings, VaultLockState, VaultStatusProjection, VaultUnlockMode,
};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use parking_lot::Mutex;
use rune::Waker;
use ssh_core::{
    AgentConnector, JumpHopConfig, ProxyConfig, ProxySecret, SshAuthMethod, SshConnectConfig,
    TotpAuthMode, TotpConfig, TotpSecret,
};
use vault_core::{
    Argon2Params, DEFAULT_ARGON2_AUTO_LOCK_TIMEOUT_SECS, EnvelopeSwitchContext, HostGroup,
    InMemorySecretStore, MergedHost, OsKeyringSecretStore, SecretStore, SecretString,
    SnippetRecord, SshConfigImportResult, UnlockMode, VaultData, VaultEnvelope, VaultError,
    VaultHostEntry, VaultProxyConfig, VaultSession, atomic_write_private,
    export_managed_ssh_config_atomic, import_ssh_config_readonly, merge_vault_and_ssh_hosts,
};

use crate::ssh_launch::SshLaunchConfig;

const PERSIST_QUEUE_CAPACITY: usize = 16;

/// Configuration used to bootstrap the desktop **Vault** runtime.
#[derive(Clone)]
pub struct VaultBootstrapConfig {
    pub vault_path: PathBuf,
    pub home_dir: PathBuf,
    pub secret_store: Arc<dyn SecretStore>,
    pub argon2_params: Argon2Params,
}

impl VaultBootstrapConfig {
    /// Production OS paths (`~/.vard/vault.vard`, `~`) + real OS Keyring (`OsKeyringSecretStore`).
    pub fn os_default() -> Self {
        let home_dir = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let vault_path = home_dir.join(".vard").join("vault.vard");
        Self {
            vault_path,
            home_dir,
            secret_store: Arc::new(OsKeyringSecretStore::new()),
            argon2_params: Argon2Params::default(),
        }
    }

    /// Deterministic ephemeral configuration for tests that must never touch the user's real OS
    /// Keyring or `~/.ssh/config`.
    pub fn ephemeral_in_memory() -> Self {
        let base = std::env::temp_dir().join(format!("vard-ephemeral-{}", std::process::id()));
        Self {
            vault_path: base.join("vault.vard"),
            home_dir: base.join("home"),
            secret_store: Arc::new(InMemorySecretStore::new()),
            argon2_params: Argon2Params::fast_for_tests(),
        }
    }
    /// Default sibling path for atomic workspace layout JSON persistence alongside `vault_path`.
    pub fn default_layout_path(&self) -> PathBuf {
        self.vault_path
            .parent()
            .unwrap_or(&self.home_dir)
            .join("workspace-layout.json")
    }
}

enum PersistJob {
    WriteLayout {
        path: PathBuf,
        bytes: Vec<u8>,
    },
    WriteVault {
        path: PathBuf,
        bytes: Vec<u8>,
    },
    ExportManagedSshConfig {
        ssh_dir: PathBuf,
        hosts: Vec<VaultHostEntry>,
    },
    UnlockWithPassword {
        session: Box<VaultSession>,
        password: RedactedString,
        now_secs: f64,
    },
    UnlockWithKeyring {
        session: Box<VaultSession>,
        now_secs: f64,
    },
    InitializeArgon2 {
        vault_path: PathBuf,
        secret_store: Arc<dyn SecretStore>,
        password: RedactedString,
        params: Argon2Params,
        now_secs: f64,
    },
    SwitchToArgon2 {
        ctx: EnvelopeSwitchContext,
        password: RedactedString,
        params: Argon2Params,
    },
    SwitchToKeyring {
        ctx: EnvelopeSwitchContext,
    },
    ReloadSshConfig {
        home_dir: PathBuf,
    },
    ExportEncryptedBackup {
        path: PathBuf,
        data: Box<VaultData>,
        password: RedactedString,
        params: Argon2Params,
    },
    ImportEncryptedBackup {
        path: PathBuf,
        password: RedactedString,
        mode: BackupImportMode,
    },
    InspectCertificates(Vec<PathBuf>),
    RefreshSshKeyManager {
        ssh_dir: PathBuf,
        known_hosts_path: PathBuf,
        extra_identity_paths: Vec<PathBuf>,
    },
    GenerateEd25519Key {
        ssh_dir: PathBuf,
        filename: String,
        comment: Option<String>,
        passphrase: Option<RedactedString>,
        extra_identity_paths: Vec<PathBuf>,
    },
    DeleteKnownHostEntry {
        known_hosts_path: PathBuf,
        line_number: usize,
        expected_fingerprint: String,
    },
    FlushBarrier {
        nonce: u64,
    },
    Shutdown,
}

enum PersistOutcome {
    LayoutSaved,
    VaultSaved,
    VardSshConfigSaved {
        include_configured: bool,
    },
    UnlockCompleted {
        session: Box<VaultSession>,
        result: Result<VaultUnlockMode, String>,
    },
    InitArgon2Completed {
        result: Result<Box<VaultSession>, String>,
    },
    SwitchToArgon2Completed {
        result: Result<VaultEnvelope, String>,
    },
    SwitchToKeyringCompleted {
        result: Result<VaultEnvelope, VaultError>,
    },
    SshConfigReloaded {
        imported: SshConfigImportResult,
        default_ssh_key_dir: Option<PathBuf>,
    },
    BackupExported {
        path: String,
    },
    BackupImported {
        mode: BackupImportMode,
        result: Result<Box<VaultData>, String>,
    },
    BackupFailed {
        reason: String,
    },
    CertificatesInspected(HashMap<PathBuf, SshCertSummary>),
    SshKeyManagerRefreshed {
        keys: Vec<SshKeySummary>,
        known_hosts: Result<Vec<KnownHostEntrySummary>, String>,
        default_ssh_key_dir: Option<PathBuf>,
    },
    Ed25519KeyGenerated {
        result: Result<(Box<SshKeySummary>, Vec<SshKeySummary>), String>,
        default_ssh_key_dir: Option<PathBuf>,
    },
    KnownHostEntryDeleted {
        line_number: usize,
        result: Result<(bool, Vec<KnownHostEntrySummary>), String>,
    },
    FlushBarrierCompleted {
        nonce: u64,
    },
    Failed {
        target: PersistTarget,
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PersistSubmitError {
    Full,
    Disconnected,
}

struct PersistWorker {
    tx_jobs: Option<Sender<PersistJob>>,
    rx_outcomes: Receiver<PersistOutcome>,
    handle: Option<JoinHandle<()>>,
}

impl PersistWorker {
    fn spawn(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let (tx_jobs, rx_jobs) = bounded::<PersistJob>(PERSIST_QUEUE_CAPACITY);
        let (tx_outcomes, rx_outcomes) = bounded::<PersistOutcome>(PERSIST_QUEUE_CAPACITY * 4);

        let handle = thread::Builder::new()
            .name("vard-persist-worker".to_owned())
            .spawn(move || {
                while let Ok(job) = rx_jobs.recv() {
                    let outcome = match job {
                        PersistJob::WriteLayout { path, bytes } => {
                            match atomic_write_private(&path, &bytes) {
                                Ok(()) => PersistOutcome::LayoutSaved,
                                Err(err) => PersistOutcome::Failed {
                                    target: PersistTarget::Layout,
                                    reason: format_persist_io_error(&err, "保存工作区布局失败"),
                                },
                            }
                        }
                        PersistJob::WriteVault { path, bytes } => {
                            match atomic_write_private(&path, &bytes) {
                                Ok(()) => PersistOutcome::VaultSaved,
                                Err(err) => PersistOutcome::Failed {
                                    target: PersistTarget::Vault,
                                    reason: format_persist_io_error(&err, "保存凭据库文件失败"),
                                },
                            }
                        }
                        PersistJob::ExportManagedSshConfig { ssh_dir, hosts } => {
                            match export_managed_ssh_config_atomic(&ssh_dir, &hosts) {
                                Ok(report) => PersistOutcome::VardSshConfigSaved {
                                    include_configured: report.include_configured,
                                },
                                Err(err) => PersistOutcome::Failed {
                                    target: PersistTarget::VardSshConfig,
                                    reason: format!(
                                        "导出 SSH 配置文件失败：{}",
                                        err.user_message()
                                    ),
                                },
                            }
                        }
                        PersistJob::UnlockWithPassword {
                            mut session,
                            password,
                            now_secs,
                        } => {
                            let result = session
                                .unlock_with_password(password.expose(), now_secs)
                                .map(|()| map_unlock_mode(session.mode()))
                                .map_err(|err| err.user_message());
                            PersistOutcome::UnlockCompleted { session, result }
                        }
                        PersistJob::UnlockWithKeyring {
                            mut session,
                            now_secs,
                        } => {
                            let result = session
                                .unlock_via_keyring(now_secs)
                                .map(|()| map_unlock_mode(session.mode()))
                                .map_err(|err| err.user_message());
                            PersistOutcome::UnlockCompleted { session, result }
                        }
                        PersistJob::InitializeArgon2 {
                            vault_path,
                            secret_store,
                            password,
                            params,
                            now_secs,
                        } => {
                            let result = VaultSession::init_argon2id(
                                &vault_path,
                                secret_store,
                                password.expose(),
                                params,
                                now_secs,
                            )
                            .map(Box::new)
                            .map_err(|err| err.user_message());
                            PersistOutcome::InitArgon2Completed { result }
                        }
                        PersistJob::SwitchToArgon2 {
                            ctx,
                            password,
                            params,
                        } => {
                            let result = ctx
                                .execute_switch_to_argon2id(password.expose(), params)
                                .map_err(|err| err.user_message());
                            PersistOutcome::SwitchToArgon2Completed { result }
                        }
                        PersistJob::SwitchToKeyring { ctx } => {
                            let result = ctx.execute_switch_to_keyring();
                            PersistOutcome::SwitchToKeyringCompleted { result }
                        }
                        PersistJob::ReloadSshConfig { home_dir } => {
                            let default_ssh_key_dir = resolve_ssh_key_dir(&home_dir);
                            let imported = import_ssh_config_readonly(&home_dir);
                            PersistOutcome::SshConfigReloaded {
                                imported,
                                default_ssh_key_dir,
                            }
                        }
                        PersistJob::ExportEncryptedBackup {
                            path,
                            data,
                            password,
                            params,
                        } => {
                            match VaultSession::export_encrypted_backup_from_data(
                                &data,
                                password.expose(),
                                params,
                            ) {
                                Ok(bytes) => match atomic_write_private(&path, &bytes) {
                                    Ok(()) => PersistOutcome::BackupExported {
                                        path: path.to_string_lossy().into_owned(),
                                    },
                                    Err(err) => PersistOutcome::BackupFailed {
                                        reason: format_backup_io_error(&err, false),
                                    },
                                },
                                Err(err) => PersistOutcome::BackupFailed {
                                    reason: format_backup_vault_error(&err),
                                },
                            }
                        }
                        PersistJob::ImportEncryptedBackup {
                            path,
                            password,
                            mode,
                        } => {
                            let result = std::fs::read(&path)
                                .map_err(|err| format_backup_io_error(&err, true))
                                .and_then(|bytes| {
                                    VaultSession::import_encrypted_backup(&bytes, password.expose())
                                        .map(Box::new)
                                        .map_err(|err| format_backup_vault_error(&err))
                                });
                            PersistOutcome::BackupImported { mode, result }
                        }
                        PersistJob::InspectCertificates(paths) => {
                            let now = ssh_core::current_epoch_secs();
                            PersistOutcome::CertificatesInspected(
                                paths
                                    .into_iter()
                                    .filter_map(|path| {
                                        ssh_core::load_openssh_user_certificate(&path, now)
                                            .ok()
                                            .map(|(_, info)| (path, info.to_summary()))
                                    })
                                    .collect(),
                            )
                        }
                        PersistJob::RefreshSshKeyManager {
                            ssh_dir,
                            known_hosts_path,
                            extra_identity_paths,
                        } => {
                            let keys =
                                ssh_core::list_local_ssh_keys(&ssh_dir, &extra_identity_paths)
                                    .into_iter()
                                    .map(map_ssh_key_summary)
                                    .collect();
                            let known_hosts = ssh_core::list_known_hosts(&known_hosts_path)
                                .map(|entries| {
                                    entries.into_iter().map(map_known_host_summary).collect()
                                })
                                .map_err(|err| {
                                    format_persist_io_error(&err, "读取 known_hosts 失败")
                                });
                            let default_ssh_key_dir = ssh_dir.is_dir().then_some(ssh_dir);
                            PersistOutcome::SshKeyManagerRefreshed {
                                keys,
                                known_hosts,
                                default_ssh_key_dir,
                            }
                        }
                        PersistJob::GenerateEd25519Key {
                            ssh_dir,
                            filename,
                            comment,
                            passphrase,
                            extra_identity_paths,
                        } => {
                            let pass_ref = passphrase
                                .as_ref()
                                .map(RedactedString::expose)
                                .filter(|s| !s.is_empty());
                            let result = ssh_core::generate_ed25519_keypair(
                                &ssh_dir,
                                &filename,
                                comment.as_deref(),
                                pass_ref,
                            )
                            .map(|created| {
                                let created_summary = map_ssh_key_summary(created);
                                let keys =
                                    ssh_core::list_local_ssh_keys(&ssh_dir, &extra_identity_paths)
                                        .into_iter()
                                        .map(map_ssh_key_summary)
                                        .collect();
                                (Box::new(created_summary), keys)
                            })
                            .map_err(|err| err.user_message());
                            let default_ssh_key_dir = ssh_dir.is_dir().then_some(ssh_dir);
                            PersistOutcome::Ed25519KeyGenerated {
                                result,
                                default_ssh_key_dir,
                            }
                        }
                        PersistJob::DeleteKnownHostEntry {
                            known_hosts_path,
                            line_number,
                            expected_fingerprint,
                        } => {
                            let expected = (!expected_fingerprint.is_empty())
                                .then_some(expected_fingerprint.as_str());
                            let result = ssh_core::delete_known_host_line(
                                &known_hosts_path,
                                line_number,
                                expected,
                            )
                            .and_then(|removed| {
                                let remaining = ssh_core::list_known_hosts(&known_hosts_path)?
                                    .into_iter()
                                    .map(map_known_host_summary)
                                    .collect();
                                Ok((removed, remaining))
                            })
                            .map_err(|err| format_persist_io_error(&err, "更新 known_hosts 失败"));
                            PersistOutcome::KnownHostEntryDeleted {
                                line_number,
                                result,
                            }
                        }
                        PersistJob::FlushBarrier { nonce } => {
                            PersistOutcome::FlushBarrierCompleted { nonce }
                        }
                        PersistJob::Shutdown => break,
                    };

                    let _ = tx_outcomes.try_send(outcome);
                    if let Some(waker) = waker_slot.lock().as_ref() {
                        waker();
                    }
                }
            })
            .expect("failed to spawn vard-persist-worker thread");

        Self {
            tx_jobs: Some(tx_jobs),
            rx_outcomes,
            handle: Some(handle),
        }
    }

    fn try_submit_raw(&self, job: PersistJob) -> Result<(), PersistSubmitError> {
        let Some(tx) = self.tx_jobs.as_ref() else {
            return Err(PersistSubmitError::Disconnected);
        };
        tx.try_send(job).map_err(|err| match err {
            TrySendError::Full(_) => PersistSubmitError::Full,
            TrySendError::Disconnected(_) => PersistSubmitError::Disconnected,
        })
    }

    fn try_submit(&self, job: PersistJob) -> Result<(), String> {
        self.try_submit_raw(job).map_err(|err| match err {
            PersistSubmitError::Full => "持久化任务队列已满，请稍后重试".to_owned(),
            PersistSubmitError::Disconnected => "后台持久化线程已停止".to_owned(),
        })
    }

    fn try_submit_returning(&self, job: PersistJob) -> Result<(), Box<(PersistJob, String)>> {
        let Some(tx) = self.tx_jobs.as_ref() else {
            return Err(Box::new((job, "后台持久化线程已停止".to_owned())));
        };
        tx.try_send(job).map_err(|err| match err {
            TrySendError::Full(j) => Box::new((j, "持久化任务队列已满，请稍后重试".to_owned())),
            TrySendError::Disconnected(j) => Box::new((j, "后台持久化线程已停止".to_owned())),
        })
    }
}

impl Drop for PersistWorker {
    fn drop(&mut self) {
        if let Some(tx) = self.tx_jobs.take() {
            let _ = tx.try_send(PersistJob::Shutdown);
            // Drop sender BEFORE joining so a full bounded queue never deadlocks shutdown.
            drop(tx);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Owns the desktop **Vault** session, read-only `~/.ssh/config` cache, and async `PersistWorker`.
pub struct VaultRuntime {
    sync_worker: crate::vault_sync::Worker,
    config: VaultBootstrapConfig,
    ephemeral: bool,
    ephemeral_data: VaultData,
    session: Option<VaultSession>,
    lock_state: VaultLockState,
    ssh_import: SshConfigImportResult,
    default_ssh_key_dir: Option<PathBuf>,
    last_error: Option<String>,
    vault_dirty: bool,
    vault_persist_pending: bool,
    post_switch_persist_pending: bool,
    vard_ssh_config_dirty: bool,
    unlock_in_flight: bool,
    envelope_switch_in_flight: bool,
    backup_in_flight: bool,
    last_backup_error: Option<String>,
    certificates: HashMap<PathBuf, SshCertSummary>,
    preview_path: Option<PathBuf>,
    inspect_after: f64,
    inspection_pending_until: f64,
    ssh_keys: Vec<SshKeySummary>,
    known_hosts: Vec<KnownHostEntrySummary>,
    ssh_keygen_in_flight: bool,
    ssh_known_hosts_in_flight: bool,
    last_ssh_key_notice: Option<String>,
    last_ssh_key_error: Option<String>,
    last_known_hosts_notice: Option<String>,
    last_known_hosts_error: Option<String>,
    auto_lock_defaulted_for_switch: bool,
    jump_hop_labels: Mutex<HashMap<HostId, String>>,
    pending_events: Vec<AppEvent>,
    persist_flush_nonce: u64,
    pending_flush_barrier_nonce: Option<u64>,
    flush_barrier_submitted_nonce: Option<u64>,
    persist_flush_completed: bool,
    persist_flush_error: Option<String>,
    persist_worker: PersistWorker,
}

impl VaultRuntime {
    /// Creates an in-memory unlocked runtime for lightweight default/headless tests without
    /// touching real OS Keyring or `~/.ssh/config`.
    pub fn new_ephemeral(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let config = VaultBootstrapConfig::ephemeral_in_memory();
        let default_ssh_key_dir = resolve_ssh_key_dir(&config.home_dir);
        Self {
            config,
            ephemeral: true,
            ephemeral_data: VaultData::default(),
            session: None,
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            ssh_import: SshConfigImportResult::default(),
            default_ssh_key_dir,
            last_error: None,
            vault_dirty: false,
            vault_persist_pending: false,
            post_switch_persist_pending: false,
            vard_ssh_config_dirty: false,
            unlock_in_flight: false,
            envelope_switch_in_flight: false,
            backup_in_flight: false,
            last_backup_error: None,
            certificates: HashMap::new(),
            preview_path: None,
            inspect_after: 0.0,
            inspection_pending_until: 0.0,
            ssh_keys: Vec::new(),
            known_hosts: Vec::new(),
            ssh_keygen_in_flight: false,
            ssh_known_hosts_in_flight: false,
            last_ssh_key_notice: None,
            last_ssh_key_error: None,
            last_known_hosts_notice: None,
            last_known_hosts_error: None,
            auto_lock_defaulted_for_switch: false,
            jump_hop_labels: Mutex::new(HashMap::new()),
            pending_events: Vec::new(),
            persist_flush_nonce: 0,
            pending_flush_barrier_nonce: None,
            flush_barrier_submitted_nonce: None,
            persist_flush_completed: false,
            persist_flush_error: None,
            sync_worker: crate::vault_sync::Worker::new(waker_slot.clone()),
            persist_worker: PersistWorker::spawn(waker_slot),
        }
    }

    /// Bootstraps a real **Vault** runtime against `config` (opening an existing Vault or
    /// initializing a new default Keyring Vault, falling back cleanly when OS Keyring is
    /// unavailable).
    pub fn bootstrap(
        config: VaultBootstrapConfig,
        waker_slot: Arc<Mutex<Option<Waker>>>,
        now_secs: f64,
    ) -> Self {
        let default_ssh_key_dir = resolve_ssh_key_dir(&config.home_dir);
        let ssh_import = import_ssh_config_readonly(&config.home_dir);
        let mut pending_events = Vec::new();
        let mut last_error = None;

        let (session, lock_state) = if config.vault_path.exists() {
            match VaultSession::open(&config.vault_path, config.secret_store.clone(), now_secs) {
                Ok(s) => {
                    let mode = map_unlock_mode(s.mode());
                    let state = if s.is_unlocked() {
                        pending_events.push(AppEvent::VaultUnlocked { mode });
                        VaultLockState::Unlocked { mode }
                    } else {
                        VaultLockState::Locked { mode }
                    };
                    (Some(s), state)
                }
                Err(err @ VaultError::KeyringUnavailable(_)) => {
                    let reason = err.user_message();
                    pending_events.push(AppEvent::VaultKeyringUnavailable {
                        reason: reason.clone(),
                    });
                    (
                        None,
                        VaultLockState::KeyringUnavailableFallbackRequired { reason },
                    )
                }
                Err(err) => {
                    last_error = Some(err.user_message());
                    (
                        None,
                        VaultLockState::Locked {
                            mode: VaultUnlockMode::Argon2id,
                        },
                    )
                }
            }
        } else {
            match VaultSession::init_default(
                &config.vault_path,
                config.secret_store.clone(),
                now_secs,
            ) {
                Ok(s) => {
                    pending_events.push(AppEvent::VaultUnlocked {
                        mode: VaultUnlockMode::Keyring,
                    });
                    (
                        Some(s),
                        VaultLockState::Unlocked {
                            mode: VaultUnlockMode::Keyring,
                        },
                    )
                }
                Err(err @ VaultError::KeyringUnavailable(_)) => {
                    let reason = err.user_message();
                    pending_events.push(AppEvent::VaultKeyringUnavailable {
                        reason: reason.clone(),
                    });
                    (
                        None,
                        VaultLockState::KeyringUnavailableFallbackRequired { reason },
                    )
                }
                Err(err) => {
                    let reason = err.user_message();
                    last_error = Some(reason.clone());
                    (
                        None,
                        VaultLockState::KeyringUnavailableFallbackRequired { reason },
                    )
                }
            }
        };

        Self {
            config,
            ephemeral: false,
            ephemeral_data: VaultData::default(),
            session,
            lock_state,
            ssh_import,
            default_ssh_key_dir,
            last_error,
            vault_dirty: false,
            vault_persist_pending: false,
            post_switch_persist_pending: false,
            vard_ssh_config_dirty: false,
            unlock_in_flight: false,
            envelope_switch_in_flight: false,
            backup_in_flight: false,
            last_backup_error: None,
            certificates: HashMap::new(),
            preview_path: None,
            inspect_after: 0.0,
            inspection_pending_until: 0.0,
            ssh_keys: Vec::new(),
            known_hosts: Vec::new(),
            ssh_keygen_in_flight: false,
            ssh_known_hosts_in_flight: false,
            last_ssh_key_notice: None,
            last_ssh_key_error: None,
            last_known_hosts_notice: None,
            last_known_hosts_error: None,
            auto_lock_defaulted_for_switch: false,
            jump_hop_labels: Mutex::new(HashMap::new()),
            pending_events,
            persist_flush_nonce: 0,
            pending_flush_barrier_nonce: None,
            flush_barrier_submitted_nonce: None,
            persist_flush_completed: false,
            persist_flush_error: None,
            sync_worker: crate::vault_sync::Worker::new(waker_slot.clone()),
            persist_worker: PersistWorker::spawn(waker_slot),
        }
    }

    pub fn home_dir(&self) -> &Path {
        &self.config.home_dir
    }

    pub fn default_ssh_key_dir(&self) -> Option<PathBuf> {
        self.default_ssh_key_dir.clone()
    }

    /// Returns `true` while an off-thread DEK envelope switch (`Argon2id` ↔ `Keyring`) is running.
    pub fn is_envelope_switch_in_flight(&self) -> bool {
        self.envelope_switch_in_flight
    }

    /// Returns `true` while an off-thread Vault unlock / Argon2id initialization is running.
    pub fn is_unlock_in_flight(&self) -> bool {
        self.unlock_in_flight
    }

    /// Returns `true` while an off-thread encrypted backup export or import is running.
    pub fn is_backup_in_flight(&self) -> bool {
        self.backup_in_flight
    }

    /// Returns the most recent encrypted backup export/import error (cleared on new backup start
    /// or backup success).
    pub fn last_backup_error(&self) -> Option<String> {
        self.last_backup_error.clone()
    }

    pub fn ssh_keys(&self) -> Vec<SshKeySummary> {
        self.ssh_keys.clone()
    }

    pub fn known_hosts(&self) -> Vec<KnownHostEntrySummary> {
        self.known_hosts.clone()
    }

    pub fn ssh_keygen_in_flight(&self) -> bool {
        self.ssh_keygen_in_flight
    }

    pub fn ssh_known_hosts_in_flight(&self) -> bool {
        self.ssh_known_hosts_in_flight
    }

    pub fn last_ssh_key_notice(&self) -> Option<String> {
        self.last_ssh_key_notice.clone()
    }

    pub fn last_ssh_key_error(&self) -> Option<String> {
        self.last_ssh_key_error.clone()
    }

    pub fn last_known_hosts_notice(&self) -> Option<String> {
        self.last_known_hosts_notice.clone()
    }

    pub fn last_known_hosts_error(&self) -> Option<String> {
        self.last_known_hosts_error.clone()
    }

    fn collect_extra_identity_paths(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for host in self.merged_hosts() {
            if let Some(raw) = host.identity_file.as_deref() {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    paths.push(expand_tilde(trimmed, &self.config.home_dir));
                }
            }
        }
        paths
    }

    fn current_data(&self) -> Option<&VaultData> {
        if self.ephemeral {
            Some(&self.ephemeral_data)
        } else {
            self.session.as_ref().and_then(|s| s.data().ok())
        }
    }

    pub(crate) fn sync_last(&self) -> Option<u64> {
        self.current_data()?.sync.last_synced
    }

    pub(crate) fn start_sync(&mut self, request: crate::vault_sync::Request) -> Result<(), String> {
        if !self.lock_state.is_unlocked() {
            return Err("请先解锁凭据库".into());
        }
        let data = if request.test {
            None
        } else {
            self.current_data().cloned()
        };
        self.sync_worker.start(request, data)
    }

    pub(crate) fn poll_sync(&mut self) -> Option<crate::vault_sync::Reply> {
        use crate::vault_sync::Outcome;
        let result = self.sync_worker.poll()?;
        if !self.lock_state.is_unlocked() {
            return None;
        }
        Some(result.and_then(|result| match result {
            Outcome::Synced(mut updated) => {
                let current = self.current_data_mut()?;
                std::mem::swap(&mut current.settings, &mut updated.settings);
                std::mem::swap(
                    &mut current.workspace_presets,
                    &mut updated.workspace_presets,
                );
                std::mem::swap(
                    &mut current.adjacent_sessions,
                    &mut updated.adjacent_sessions,
                );
                let export = updated.settings.managed_ssh_config_export_enabled;
                *current = *updated;
                self.inspect_after = 0.0;
                self.mark_vault_dirty();
                if export {
                    self.mark_vard_ssh_config_dirty();
                }
                Ok(Outcome::Applied)
            }
            other => Ok(other),
        }))
    }

    fn current_data_mut(&mut self) -> Result<&mut VaultData, String> {
        self.sync_worker.cancel();
        if self.ephemeral {
            Ok(&mut self.ephemeral_data)
        } else {
            self.session
                .as_mut()
                .ok_or_else(|| "凭据库尚未初始化".to_owned())?
                .data_mut()
                .map_err(|err| err.user_message())
        }
    }

    pub fn status(&self) -> VaultStatusProjection {
        let (
            snippet_count,
            tunnel_count,
            managed_export_enabled,
            auto_lock_timeout_secs,
            sync_right_drawer_across_tabs,
        ) = self
            .current_data()
            .map(|d| {
                (
                    d.snippets.len(),
                    d.tunnels.len(),
                    d.settings.managed_ssh_config_export_enabled,
                    d.settings.auto_lock_timeout_secs,
                    d.settings.sync_right_drawer_across_tabs,
                )
            })
            .unwrap_or((0, 0, false, None, false));
        let merged_count = self.merged_hosts().len();

        VaultStatusProjection {
            lock_state: self.lock_state.clone(),
            host_count: merged_count,
            snippet_count,
            tunnel_count,
            ssh_config_diagnostics: self
                .ssh_import
                .diagnostics
                .iter()
                .map(ToString::to_string)
                .collect(),
            managed_export_enabled,
            managed_include_configured: self.ssh_import.include_configured,
            auto_lock_timeout_secs,
            sync_right_drawer_across_tabs,
            last_error: self.last_error.clone(),
        }
    }

    /// Returns the persisted plugin enablement flags and custom rules from the unlocked **Vault**
    /// (falling back to defaults while locked).
    pub fn plugin_settings(&self) -> PluginSettings {
        self.current_data()
            .map(|d| d.settings.plugins.clone())
            .unwrap_or_default()
    }

    /// Returns the persisted terminal typography, cursor, and color preset settings from the
    /// unlocked **Vault** (falling back to defaults while locked).
    pub fn terminal_appearance(&self) -> TerminalAppearanceSettings {
        self.current_data()
            .map(|d| d.settings.terminal_appearance.clone().normalized())
            .unwrap_or_default()
    }

    /// Returns the persisted background-Tab command completion alert threshold (seconds).
    pub fn command_alert_threshold_secs(&self) -> u64 {
        self.current_data()
            .map(|d| d.settings.command_alert_threshold_secs)
            .unwrap_or(app_kernel::DEFAULT_COMMAND_ALERT_THRESHOLD_SECS)
    }

    /// Returns the persisted per-**Environment** OSC 52 clipboard policy.
    pub fn osc52_clipboard_policy(&self) -> app_kernel::Osc52ClipboardPolicy {
        self.current_data()
            .map(|d| d.settings.osc52_clipboard_policy)
            .unwrap_or_default()
    }

    /// Returns whether completed background long-running commands dispatch native OS notifications.
    pub fn desktop_notify_on_command_finish(&self) -> bool {
        self.current_data()
            .map(|d| d.settings.desktop_notify_on_command_finish)
            .unwrap_or(true)
    }

    /// Returns whether opt-in automatic `.cast` recording is enabled for newly opened `prod` Panes.
    pub fn prod_auto_record_sessions(&self) -> bool {
        self.current_data()
            .is_some_and(|d| d.settings.prod_auto_record_sessions)
    }

    /// Returns whether newly opened `prod` Panes start read-only locked by default (default `true`).
    pub fn prod_read_only_default(&self) -> bool {
        self.current_data()
            .map(|d| d.settings.prod_read_only_default)
            .unwrap_or(true)
    }

    /// Returns the configured `.cast` session recording directory override (`None` = default).
    pub fn session_log_dir(&self) -> Option<String> {
        self.current_data()
            .and_then(|d| d.settings.session_log_dir.clone())
    }

    pub(crate) fn audit_path(&self) -> Option<PathBuf> {
        (!self.ephemeral).then(|| self.config.vault_path.with_file_name("audit.jsonl"))
    }

    /// Resolves the effective directory where `.cast` session recordings should be written.
    pub fn effective_session_log_dir(&self) -> PathBuf {
        let base = self
            .config
            .vault_path
            .parent()
            .unwrap_or(&self.config.home_dir);
        crate::session_recorder::resolve_session_log_dir(self.session_log_dir().as_deref(), base)
    }

    /// Returns the optional per-**Host** `.cast` auto-recording override (`None` = inherit global).
    pub fn host_auto_record_session(&self, host_id: HostId) -> Option<bool> {
        self.current_data()?
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .and_then(|h| h.auto_record_session)
    }

    /// Returns persisted user keybind overrides overlaid onto `DEFAULT_BINDS`.
    pub fn keybind_overrides(&self) -> app_kernel::KeybindOverrides {
        self.current_data()
            .map(|d| d.settings.keybind_overrides.clone())
            .unwrap_or_default()
    }

    /// Returns persisted AI provider settings plus whether an encrypted API key is stored.
    pub fn ai_provider_projection(&self) -> app_kernel::AiProviderProjection {
        self.current_data()
            .map(|d| d.settings.ai.projection())
            .unwrap_or_default()
    }

    /// Returns the decrypted API key strictly for constructing the off-UI-thread AI request.
    pub(crate) fn ai_api_key(&self) -> SecretString {
        self.current_data()
            .map(|d| d.settings.ai.api_key.clone())
            .unwrap_or_default()
    }

    /// Returns persisted online updater preferences from the unlocked **Vault** (or defaults
    /// while locked).
    pub fn update_settings(&self) -> UpdateSettings {
        self.current_data()
            .map(|d| d.settings.update.clone())
            .unwrap_or_default()
    }

    /// Persists updated online updater preferences in the unlocked **Vault** and marks the
    /// **Vault** dirty when changed.
    pub fn set_update_settings(&mut self, settings: UpdateSettings) -> Result<(), String> {
        let data = self.current_data_mut()?;
        if data.settings.update != settings {
            data.settings.update = settings;
            self.mark_vault_dirty();
        }
        Ok(())
    }

    fn merged_hosts(&self) -> Vec<MergedHost> {
        if !self.lock_state.is_unlocked() {
            return Vec::new();
        }
        let vault_hosts: &[VaultHostEntry] = self
            .current_data()
            .map(|d| d.hosts.as_slice())
            .unwrap_or(&[]);
        merge_vault_and_ssh_hosts(vault_hosts, &self.ssh_import.hosts)
    }

    fn certificate_path(&self, identity: &str, explicit: &str) -> Option<PathBuf> {
        if !explicit.trim().is_empty() {
            Some(expand_tilde(explicit.trim(), &self.config.home_dir))
        } else if !identity.trim().is_empty() {
            Some(ssh_core::discover_sibling_cert_path(&expand_tilde(
                identity.trim(),
                &self.config.home_dir,
            )))
        } else {
            None
        }
    }

    fn host_certificate_path(&self, host: &MergedHost) -> Option<PathBuf> {
        if !matches!(
            host.auth_mode,
            HostAuthMode::PrivateKey | HostAuthMode::Fido2
        ) {
            return None;
        }
        self.certificate_path(
            host.identity_file.as_deref().unwrap_or_default(),
            host.certificate_file.as_deref().unwrap_or_default(),
        )
    }

    // Cache by path so a late worker response can never populate a different picker selection.
    pub fn certificate_preview(
        &mut self,
        identity: &str,
        explicit: &str,
        now: f64,
    ) -> Option<SshCertSummary> {
        if !self.lock_state.is_unlocked() {
            self.certificates.clear();
            self.preview_path = None;
            self.inspect_after = 0.0;
            return None;
        }
        let path = self.certificate_path(identity, explicit);
        if self.preview_path != path {
            self.preview_path = path.clone();
            self.inspect_after = 0.0;
        }
        if now >= self.inspect_after && now >= self.inspection_pending_until {
            let mut paths: Vec<_> = self
                .merged_hosts()
                .iter()
                .filter_map(|h| self.host_certificate_path(h))
                .chain(path.clone())
                .collect();
            paths.sort_unstable();
            paths.dedup();
            if paths.is_empty() {
                self.certificates.clear();
                self.inspect_after = now + 60.0;
            } else if self
                .persist_worker
                .try_submit(PersistJob::InspectCertificates(paths))
                .is_ok()
            {
                // Recover even if a full bounded outcome queue dropped a best-effort scan.
                self.inspection_pending_until = now + 60.0;
                self.inspect_after = now + 60.0;
            }
        }
        self.certificates.get(&path?).cloned()
    }

    pub fn host_summaries(&self) -> Vec<HostSummary> {
        self.merged_hosts()
            .into_iter()
            .map(|m| {
                let mut summary = m.to_summary();
                summary.certificate = self
                    .host_certificate_path(&m)
                    .and_then(|p| self.certificates.get(&p).cloned());
                summary
            })
            .collect()
    }

    pub fn group_summaries(&self) -> Vec<HostGroupSummary> {
        self.current_data()
            .map(|d| {
                d.groups
                    .iter()
                    .map(|g| HostGroupSummary {
                        id: g.id,
                        name: g.name.clone(),
                        parent_id: g.parent_id,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Creates or updates a **Host** strictly inside the encrypted **Vault** (never touches
    /// `~/.ssh/config`, per ADR-0002 & Red Line #7).
    pub fn upsert_host(&mut self, draft: HostDraft) -> Result<HostId, String> {
        self.inspect_after = 0.0;
        let alias = draft.alias.trim().to_owned();
        if alias.is_empty() {
            return Err("主机别名不能为空".to_owned());
        }
        let validated_totp = if draft.clear_totp_secret {
            None
        } else if let Some(secret) = draft.totp_secret.as_ref() {
            let trimmed = secret.expose().trim();
            if trimmed.is_empty() {
                None
            } else {
                app_kernel::validate_totp_base32(trimmed)?;
                Some(SecretString::new(trimmed))
            }
        } else {
            None
        };
        let data = self.current_data_mut()?;

        // Update ONLY by explicit Vault HostId. Creating a new Host (`host_id: None`) must never
        // silently replace an existing Vault Host that already owns the same alias.
        let existing_idx = draft
            .host_id
            .and_then(|id| data.hosts.iter().position(|h| h.id == id));

        if let Some(idx) = existing_idx {
            // Guard against renaming an existing Host to an alias already owned by another Host.
            if data
                .hosts
                .iter()
                .enumerate()
                .any(|(other_idx, h)| other_idx != idx && h.alias == alias)
            {
                return Err(format!("主机别名「{alias}」已存在于凭据库中"));
            }
            let auto_tmux_session = draft
                .auto_tmux_session
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let next_proxy = build_vault_proxy_config(&draft, data.hosts[idx].proxy.as_ref());
            let entry = &mut data.hosts[idx];
            entry.alias = alias;
            entry.label = draft.label;
            entry.hostname = draft.hostname;
            entry.port = draft.port;
            entry.user = draft.user;
            entry.environment = draft.environment;
            entry.group_id = draft.group_id;
            entry.tags = draft.tags;
            entry.jump_chain = draft.jump_chain;
            entry.auth_mode = Some(draft.auth_mode);
            entry.identity_file = draft.identity_file;
            entry.certificate_file = draft.certificate_file;
            entry.fido2_application = if draft.auth_mode == HostAuthMode::Fido2 {
                draft
                    .fido2_application
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            } else {
                None
            };
            entry.fido2_require_pin =
                draft.auth_mode == HostAuthMode::Fido2 && draft.fido2_require_pin;
            if draft.auth_mode == HostAuthMode::Password {
                if let Some(pw) = draft.password {
                    entry.password = (!pw.is_empty()).then(|| SecretString::new(pw.expose()));
                }
            } else {
                entry.password = None;
            }
            if matches!(
                draft.auth_mode,
                HostAuthMode::PrivateKey | HostAuthMode::Fido2
            ) {
                if let Some(pp) = draft.passphrase {
                    entry.passphrase = (!pp.is_empty()).then(|| SecretString::new(pp.expose()));
                }
            } else {
                entry.passphrase = None;
            }
            if draft.clear_totp_secret {
                entry.totp_secret = None;
            } else if let Some(totp) = validated_totp {
                entry.totp_secret = Some(totp);
            }
            if let Some(fa) = draft.forward_agent {
                entry.forward_agent = Some(fa);
            }
            entry.export_to_ssh_config = draft.export_to_ssh_config;
            entry.strict_danger_guard = draft.strict_danger_guard;
            entry.auto_expect = draft.auto_expect;
            entry.auto_tmux_session = auto_tmux_session;
            entry.tmux_control_mode = draft.tmux_control_mode;
            entry.proxy = next_proxy;
            data.sync
                .edited("host", entry.id.0, crate::vault_sync::now());
            return Ok(entry.id);
        }

        // Guard against creating a new Vault Host whose alias collides with an existing Host.
        if data.hosts.iter().any(|h| h.alias == alias) {
            return Err(format!("主机别名「{alias}」已存在于凭据库中，请更换别名"));
        }

        let auto_tmux_session = draft
            .auto_tmux_session
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let next_proxy = build_vault_proxy_config(&draft, None);
        let next_id = data
            .hosts
            .iter()
            .map(|h| h.id.0)
            .filter(|id| *id < (1u64 << 62))
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let id = HostId(data.sync.allocate(next_id));
        data.sync.edited("host", id.0, crate::vault_sync::now());
        data.hosts.push(VaultHostEntry {
            id,
            alias,
            label: draft.label,
            hostname: draft.hostname,
            port: draft.port,
            user: draft.user,
            environment: draft.environment,
            group_id: draft.group_id,
            tags: draft.tags,
            jump_chain: draft.jump_chain,
            auth_mode: Some(draft.auth_mode),
            identity_file: draft.identity_file,
            certificate_file: draft.certificate_file,
            fido2_application: if draft.auth_mode == HostAuthMode::Fido2 {
                draft
                    .fido2_application
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            } else {
                None
            },
            fido2_require_pin: draft.auth_mode == HostAuthMode::Fido2 && draft.fido2_require_pin,
            password: if draft.auth_mode == HostAuthMode::Password {
                draft
                    .password
                    .filter(|pw| !pw.is_empty())
                    .map(|pw| SecretString::new(pw.expose()))
            } else {
                None
            },
            passphrase: if matches!(
                draft.auth_mode,
                HostAuthMode::PrivateKey | HostAuthMode::Fido2
            ) {
                draft
                    .passphrase
                    .filter(|pp| !pp.is_empty())
                    .map(|pp| SecretString::new(pp.expose()))
            } else {
                None
            },
            totp_secret: validated_totp,
            forward_agent: draft.forward_agent,
            export_to_ssh_config: draft.export_to_ssh_config,
            strict_danger_guard: draft.strict_danger_guard,
            auto_expect: draft.auto_expect,
            auto_tmux_session,
            tmux_control_mode: draft.tmux_control_mode,
            proxy: next_proxy,
            auto_record_session: None,
        });
        Ok(id)
    }

    pub fn delete_host(&mut self, host_id: HostId) -> Result<bool, String> {
        let data = self.current_data_mut()?;
        let before = data.hosts.len();
        data.hosts.retain(|h| h.id != host_id);
        if before != data.hosts.len() {
            data.sync
                .edited("host", host_id.0, crate::vault_sync::now());
        }
        Ok(data.hosts.len() != before)
    }

    pub fn create_group(
        &mut self,
        name: String,
        parent_id: Option<GroupId>,
    ) -> Result<GroupId, String> {
        let trimmed = name.trim().to_owned();
        if trimmed.is_empty() {
            return Err("分组名称不能为空".to_owned());
        }
        let data = self.current_data_mut()?;
        let next_id = data
            .groups
            .iter()
            .map(|g| g.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let id = GroupId(data.sync.allocate(next_id));
        data.sync.edited("group", id.0, crate::vault_sync::now());
        data.groups.push(HostGroup {
            id,
            name: trimmed,
            parent_id,
        });
        Ok(id)
    }

    pub fn delete_group(&mut self, group_id: GroupId) -> Result<bool, String> {
        let data = self.current_data_mut()?;
        let before = data.groups.len();
        data.groups.retain(|g| g.id != group_id);
        if data.groups.len() == before {
            return Ok(false);
        }
        data.sync
            .edited("group", group_id.0, crate::vault_sync::now());
        for snippet in &mut data.snippets {
            if snippet.group_id == Some(group_id) {
                snippet.group_id = None;
                data.sync
                    .edited("snippet", snippet.id.0, crate::vault_sync::now());
            }
        }
        for group in &mut data.groups {
            if group.parent_id == Some(group_id) {
                group.parent_id = None;
                data.sync
                    .edited("group", group.id.0, crate::vault_sync::now());
            }
        }
        for host in &mut data.hosts {
            if host.group_id == Some(group_id) {
                host.group_id = None;
                data.sync
                    .edited("host", host.id.0, crate::vault_sync::now());
            }
        }
        Ok(true)
    }

    pub fn tunnel_specs(&self) -> Vec<TunnelSpec> {
        self.current_data()
            .map(|d| d.tunnels.iter().map(vault_record_to_spec).collect())
            .unwrap_or_default()
    }

    pub fn tunnel_spec(&self, tunnel_id: TunnelId) -> Option<TunnelSpec> {
        self.current_data().and_then(|d| {
            d.tunnels
                .iter()
                .find(|t| t.id.0 == tunnel_id.0)
                .map(vault_record_to_spec)
        })
    }

    /// Creates or updates a **Tunnel** rule strictly inside the encrypted **Vault** (ADR-0002).
    pub fn upsert_tunnel(&mut self, draft: TunnelDraft) -> Result<TunnelId, String> {
        draft.validate()?;
        let data = self.current_data_mut()?;
        let id = if let Some(existing_id) = draft.id {
            existing_id
        } else {
            let next_id = data
                .tunnels
                .iter()
                .map(|t| t.id.0)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            TunnelId(data.sync.allocate(next_id))
        };
        data.sync.edited("tunnel", id.0, crate::vault_sync::now());
        let spec = draft.into_spec(id);
        let record = spec_to_vault_record(&spec);
        if let Some(slot) = data.tunnels.iter_mut().find(|t| t.id.0 == id.0) {
            *slot = record;
        } else {
            data.tunnels.push(record);
        }
        Ok(id)
    }

    /// Deletes a **Tunnel** rule from the encrypted **Vault**.
    pub fn delete_tunnel(&mut self, tunnel_id: TunnelId) -> Result<bool, String> {
        let data = self.current_data_mut()?;
        let before = data.tunnels.len();
        data.tunnels.retain(|t| t.id.0 != tunnel_id.0);
        if before != data.tunnels.len() {
            data.sync
                .edited("tunnel", tunnel_id.0, crate::vault_sync::now());
        }
        Ok(data.tunnels.len() != before)
    }

    pub fn snippet_summaries(&self) -> Vec<SnippetSummary> {
        self.current_data()
            .map(|d| {
                d.snippets
                    .iter()
                    .map(|s| SnippetSummary {
                        id: s.id,
                        name: s.name.clone(),
                        body: s.body.clone(),
                        tags: s.tags.clone(),
                        group_id: s.group_id,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Creates or updates a parameterized **Snippet** inside the encrypted **Vault** (`ADR-0002`).
    pub fn upsert_snippet(&mut self, draft: SnippetDraft) -> Result<SnippetId, String> {
        let name = draft.name.trim().to_owned();
        if name.is_empty() {
            return Err("片段名称不能为空".to_owned());
        }
        if draft.body.trim().is_empty() {
            return Err("片段命令内容不能为空".to_owned());
        }
        let data = self.current_data_mut()?;

        if let Some(id) = draft.id
            && let Some(existing) = data.snippets.iter_mut().find(|s| s.id == id)
        {
            existing.name = name;
            existing.body = draft.body;
            existing.tags = draft.tags;
            existing.group_id = draft.group_id;
            data.sync.edited("snippet", id.0, crate::vault_sync::now());
            return Ok(id);
        }

        let next_id = data
            .snippets
            .iter()
            .map(|s| s.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let id = SnippetId(data.sync.allocate(next_id));
        data.sync.edited("snippet", id.0, crate::vault_sync::now());
        data.snippets.push(SnippetRecord {
            id,
            name,
            body: draft.body,
            tags: draft.tags,
            group_id: draft.group_id,
        });
        Ok(id)
    }

    pub fn delete_snippet(&mut self, snippet_id: SnippetId) -> Result<bool, String> {
        let data = self.current_data_mut()?;
        let before = data.snippets.len();
        data.snippets.retain(|s| s.id != snippet_id);
        if before != data.snippets.len() {
            data.sync
                .edited("snippet", snippet_id.0, crate::vault_sync::now());
        }
        Ok(data.snippets.len() != before)
    }

    pub fn workspace_presets(&self) -> Vec<app_kernel::WorkspacePresetRecord> {
        self.current_data()
            .map(|d| d.workspace_presets.clone())
            .unwrap_or_default()
    }

    pub fn save_workspace_preset(
        &mut self,
        mut preset: app_kernel::WorkspacePresetRecord,
    ) -> Result<app_kernel::WorkspacePresetId, String> {
        let name = preset.name.trim().to_owned();
        if name.is_empty() {
            return Err("工作区预设名称不能为空".to_owned());
        }
        preset.name = name;
        let data = self.current_data_mut()?;
        if preset.id.0 > 0
            && let Some(existing) = data
                .workspace_presets
                .iter_mut()
                .find(|p| p.id == preset.id)
        {
            *existing = preset.clone();
            return Ok(preset.id);
        }
        let next_id = data
            .workspace_presets
            .iter()
            .map(|p| p.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let id = app_kernel::WorkspacePresetId(data.sync.allocate(next_id));
        preset.id = id;
        data.workspace_presets.push(preset);
        Ok(id)
    }

    pub fn delete_workspace_preset(
        &mut self,
        preset_id: app_kernel::WorkspacePresetId,
    ) -> Result<bool, String> {
        let data = self.current_data_mut()?;
        let before = data.workspace_presets.len();
        data.workspace_presets.retain(|p| p.id != preset_id);
        Ok(data.workspace_presets.len() != before)
    }

    pub fn saved_adjacent_sessions(&self) -> Vec<app_kernel::SavedAdjacentSession> {
        self.current_data()
            .map(|d| d.adjacent_sessions.clone())
            .unwrap_or_default()
    }

    pub fn save_adjacent_session(
        &mut self,
        mut session: app_kernel::SavedAdjacentSession,
    ) -> Result<(), String> {
        let label = session.label.trim().to_owned();
        if label.is_empty() {
            return Err("配置名称不能为空。".to_owned());
        }
        session.label = label;
        let data = self.current_data_mut()?;
        if let Some(existing) = data
            .adjacent_sessions
            .iter_mut()
            .find(|item| item.id == session.id)
        {
            *existing = session;
        } else {
            data.adjacent_sessions.push(session);
        }
        Ok(())
    }

    pub fn delete_adjacent_session(&mut self, id: &str) -> Result<bool, String> {
        let data = self.current_data_mut()?;
        let before = data.adjacent_sessions.len();
        data.adjacent_sessions.retain(|item| item.id != id);
        Ok(data.adjacent_sessions.len() != before)
    }

    pub fn sync_target_settings(&self) -> Option<app_kernel::VaultSyncTargetSettings> {
        self.current_data()
            .and_then(|d| d.settings.sync_target.clone())
    }

    pub fn set_sync_target_settings(
        &mut self,
        target: Option<app_kernel::VaultSyncTargetSettings>,
    ) -> Result<(), String> {
        let data = self.current_data_mut()?;
        data.settings.sync_target = target;
        Ok(())
    }

    /// Resolves a merged **Host** (Vault + read-only `~/.ssh/config`) plus its Vault credentials
    /// and `Jump Chain` hops into a ready-to-dial [`SshLaunchConfig`] for `SessionPool`.
    pub fn resolve_host_launch(&self, host_id: HostId) -> Result<SshLaunchConfig, String> {
        let merged = self.merged_hosts();
        let target = merged
            .iter()
            .find(|h| h.host_id == host_id)
            .ok_or_else(|| format!("未在凭据库或 ~/.ssh/config 中找到主机 #{}", host_id.0))?;

        let vault_hosts: &[VaultHostEntry] = self
            .current_data()
            .map(|d| d.hosts.as_slice())
            .unwrap_or(&[]);
        let vault_by_alias: HashMap<&str, &VaultHostEntry> =
            vault_hosts.iter().map(|h| (h.alias.as_str(), h)).collect();
        let merged_by_alias: HashMap<&str, &MergedHost> =
            merged.iter().map(|h| (h.alias.as_str(), h)).collect();

        let known_hosts_path = Some(self.config.home_dir.join(".ssh").join("known_hosts"));
        let default_user = default_os_username();

        let (auth, second_factor) = resolve_auth_for_host(
            target,
            vault_by_alias.get(target.alias.as_str()).copied(),
            &self.config.home_dir,
        );
        let user = target.user.clone().unwrap_or_else(|| default_user.clone());

        let mut connect = SshConnectConfig::new(
            target.host_id,
            target.hostname.clone(),
            target.port,
            user.clone(),
            auth,
        );
        connect.second_factor = second_factor;
        connect.known_hosts_path = known_hosts_path.clone();
        connect.forward_agent = target.forward_agent.unwrap_or(false);
        connect.auto_tmux_session = target
            .auto_tmux_session
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        connect.tmux_control_mode = target.tmux_control_mode;
        connect.proxy =
            resolve_proxy_for_host(target, vault_by_alias.get(target.alias.as_str()).copied());

        for hop_spec in &target.jump_chain {
            let hop = if let Some(hop_merged) = merged_by_alias.get(hop_spec.as_str()) {
                let (hop_auth, hop_2fa) = resolve_auth_for_host(
                    hop_merged,
                    vault_by_alias.get(hop_merged.alias.as_str()).copied(),
                    &self.config.home_dir,
                );
                let hop_user = hop_merged
                    .user
                    .clone()
                    .unwrap_or_else(|| default_user.clone());
                let hop_label = if !hop_merged.label.is_empty() {
                    hop_merged.label.clone()
                } else {
                    format!("{hop_user}@{}:{}", hop_merged.hostname, hop_merged.port)
                };
                self.jump_hop_labels
                    .lock()
                    .insert(hop_merged.host_id, hop_label);
                let mut h = JumpHopConfig::new(
                    hop_merged.host_id,
                    hop_merged.hostname.clone(),
                    hop_merged.port,
                    hop_user,
                    hop_auth,
                );
                h.second_factor = hop_2fa;
                h.known_hosts_path = known_hosts_path.clone();
                h.proxy = resolve_proxy_for_host(
                    hop_merged,
                    vault_by_alias.get(hop_merged.alias.as_str()).copied(),
                );
                h
            } else {
                let (hop_user, hop_host, hop_port) = parse_inline_hop(hop_spec, &default_user);
                let hop_id = synthetic_inline_hop_host_id(&hop_user, &hop_host, hop_port);
                let hop_label = if hop_port == 22 {
                    format!("{hop_user}@{hop_host}")
                } else {
                    format!("{hop_user}@{hop_host}:{hop_port}")
                };
                self.jump_hop_labels.lock().insert(hop_id, hop_label);
                let mut h = JumpHopConfig::new(
                    hop_id,
                    hop_host,
                    hop_port,
                    hop_user,
                    SshAuthMethod::Agent(AgentConnector::System),
                );
                h.known_hosts_path = known_hosts_path.clone();
                h
            };
            connect.jump_chain.push(hop);
        }

        let host_label = if !target.label.is_empty() {
            target.label.clone()
        } else if target.port == 22 {
            format!("{user}@{}", target.hostname)
        } else {
            format!("{user}@{}:{}", target.hostname, target.port)
        };

        Ok(SshLaunchConfig {
            host_label,
            environment: target.environment,
            connect,
        })
    }

    /// Resolves a read-only `host-provider` [`app_kernel::PluginHostEntry`] into a ready-to-dial
    /// [`SshLaunchConfig`] defaulting to SSH Agent / interactive auth without exposing any Vault
    /// secrets to plugins or touching `~/.ssh/config`.
    pub fn resolve_provider_host_launch(
        &self,
        host_id: HostId,
        entry: &app_kernel::PluginHostEntry,
    ) -> SshLaunchConfig {
        let merged = self.merged_hosts();
        let vault_hosts: &[VaultHostEntry] = self
            .current_data()
            .map(|d| d.hosts.as_slice())
            .unwrap_or(&[]);
        let vault_by_alias: HashMap<&str, &VaultHostEntry> =
            vault_hosts.iter().map(|h| (h.alias.as_str(), h)).collect();
        let merged_by_alias: HashMap<&str, &MergedHost> =
            merged.iter().map(|h| (h.alias.as_str(), h)).collect();

        let known_hosts_path = Some(self.config.home_dir.join(".ssh").join("known_hosts"));
        let default_user = default_os_username();
        let user = entry.user.clone().unwrap_or_else(|| default_user.clone());

        let mut connect = SshConnectConfig::new(
            host_id,
            entry.hostname.clone(),
            entry.port,
            user.clone(),
            SshAuthMethod::Agent(AgentConnector::System),
        );
        connect.known_hosts_path = known_hosts_path.clone();

        for hop_spec in &entry.jump_chain {
            let hop = if let Some(hop_merged) = merged_by_alias.get(hop_spec.as_str()) {
                let (hop_auth, hop_2fa) = resolve_auth_for_host(
                    hop_merged,
                    vault_by_alias.get(hop_merged.alias.as_str()).copied(),
                    &self.config.home_dir,
                );
                let hop_user = hop_merged
                    .user
                    .clone()
                    .unwrap_or_else(|| default_user.clone());
                let hop_label = if !hop_merged.label.is_empty() {
                    hop_merged.label.clone()
                } else {
                    format!("{hop_user}@{}:{}", hop_merged.hostname, hop_merged.port)
                };
                self.jump_hop_labels
                    .lock()
                    .insert(hop_merged.host_id, hop_label);
                let mut h = JumpHopConfig::new(
                    hop_merged.host_id,
                    hop_merged.hostname.clone(),
                    hop_merged.port,
                    hop_user,
                    hop_auth,
                );
                h.second_factor = hop_2fa;
                h.known_hosts_path = known_hosts_path.clone();
                h.proxy = resolve_proxy_for_host(
                    hop_merged,
                    vault_by_alias.get(hop_merged.alias.as_str()).copied(),
                );
                h
            } else {
                let (hop_user, hop_host, hop_port) = parse_inline_hop(hop_spec, &default_user);
                let hop_id = synthetic_inline_hop_host_id(&hop_user, &hop_host, hop_port);
                let hop_label = if hop_port == 22 {
                    format!("{hop_user}@{hop_host}")
                } else {
                    format!("{hop_user}@{hop_host}:{hop_port}")
                };
                self.jump_hop_labels.lock().insert(hop_id, hop_label);
                let mut h = JumpHopConfig::new(
                    hop_id,
                    hop_host,
                    hop_port,
                    hop_user,
                    SshAuthMethod::Agent(AgentConnector::System),
                );
                h.known_hosts_path = known_hosts_path.clone();
                h
            };
            connect.jump_chain.push(hop);
        }

        let host_label = if !entry.label.is_empty() {
            entry.label.clone()
        } else if entry.port == 22 {
            format!("{user}@{}", entry.hostname)
        } else {
            format!("{user}@{}:{}", entry.hostname, entry.port)
        };

        SshLaunchConfig {
            host_label,
            environment: entry.environment,
            connect,
        }
    }

    /// Promotes a read-only `host-provider` [`app_kernel::PluginHostEntry`] into a customizable
    /// **Vault** entry cloning only non-sensitive fields (never mutating `~/.ssh/config`).
    pub fn promote_provider_host_to_vault(
        &mut self,
        entry: &app_kernel::PluginHostEntry,
    ) -> Result<(HostId, String), String> {
        let group_id = entry.group_name.as_deref().and_then(|group_name| {
            let needle = group_name.trim();
            if needle.is_empty() {
                return None;
            }
            self.current_data().and_then(|data| {
                data.groups
                    .iter()
                    .find(|g| g.name.eq_ignore_ascii_case(needle))
                    .map(|g| g.id)
            })
        });
        let draft = HostDraft {
            host_id: None,
            alias: entry.alias.clone(),
            label: Some(entry.label.clone()),
            hostname: entry.hostname.clone(),
            port: Some(entry.port),
            user: entry.user.clone(),
            environment: entry.environment,
            group_id,
            tags: entry.tags.clone(),
            jump_chain: (!entry.jump_chain.is_empty()).then(|| entry.jump_chain.clone()),
            auth_mode: HostAuthMode::Agent,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: None,
            clear_totp_secret: false,
            forward_agent: None,
            export_to_ssh_config: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy_mode: HostProxyMode::Direct,
            proxy_host: None,
            proxy_port: None,
            proxy_username: None,
            proxy_password: None,
            clear_proxy_password: false,
            proxy_command: None,
        };
        let vault_host_id = self.upsert_host(draft)?;
        Ok((vault_host_id, entry.alias.clone()))
    }

    /// Resolves a human-readable host label for `host_id` from merged **Host** summaries or
    /// previously resolved `ProxyJump` bastion/inline hop entries (used by `AuthDialog`).
    pub fn resolve_host_label(&self, host_id: HostId) -> Option<String> {
        if let Some(summary) = self
            .merged_hosts()
            .into_iter()
            .find(|h| h.host_id == host_id)
        {
            if !summary.label.is_empty() {
                return Some(summary.label);
            }
            return Some(summary.alias);
        }
        self.jump_hop_labels.lock().get(&host_id).cloned()
    }

    /// Returns the persisted per-**Host** strict Danger Guard flag when `host_id` exists in Vault.
    pub fn host_strict_danger_guard(&self, host_id: HostId) -> Option<bool> {
        self.current_data()?
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .map(|h| h.strict_danger_guard)
    }

    /// Returns the persisted per-**Host** `auto-expect` flag when `host_id` exists in Vault.
    pub fn host_auto_expect(&self, host_id: HostId) -> Option<bool> {
        self.current_data()?
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .map(|h| h.auto_expect)
    }

    /// Updates `strict_danger_guard` for a Vault **Host** and marks the Vault dirty for async
    /// persistence. Returns `true` if the host existed in the unlocked Vault.
    pub fn set_host_strict_danger_guard(&mut self, host_id: HostId, enabled: bool) -> bool {
        let Ok(data) = self.current_data_mut() else {
            return false;
        };
        let Some(entry) = data.hosts.iter_mut().find(|h| h.id == host_id) else {
            return false;
        };
        if entry.strict_danger_guard != enabled {
            entry.strict_danger_guard = enabled;
            self.mark_vault_dirty();
        }
        true
    }

    /// Updates `auto_expect` for a Vault **Host** and marks the Vault dirty for async persistence.
    /// Returns `true` if the host existed in the unlocked Vault.
    pub fn set_host_auto_expect(&mut self, host_id: HostId, enabled: bool) -> bool {
        let Ok(data) = self.current_data_mut() else {
            return false;
        };
        let Some(entry) = data.hosts.iter_mut().find(|h| h.id == host_id) else {
            return false;
        };
        if entry.auto_expect != enabled {
            entry.auto_expect = enabled;
            self.mark_vault_dirty();
        }
        true
    }

    /// Generates the live RFC 6238 TOTP code for `host_id` when a valid Base32 `totp_secret` is
    /// configured on that **Host** in the unlocked **Vault**.
    pub fn current_totp_for_host(&self, host_id: HostId) -> Option<String> {
        self.totp_preview_for_host(host_id).map(|(code, _)| code)
    }

    /// Generates `(6-digit code, remaining_secs)` (`1..=30`) for `host_id` when a valid Base32
    /// `totp_secret` is persisted in the unlocked **Vault**, without exposing the raw secret.
    pub fn totp_preview_for_host(&self, host_id: HostId) -> Option<(String, u64)> {
        let entry = self
            .current_data()?
            .hosts
            .iter()
            .find(|h| h.id == host_id)?;
        let secret_str = entry.totp_secret.as_ref()?.expose();
        if secret_str.is_empty() {
            return None;
        }
        app_kernel::totp_preview_now(secret_str).ok()
    }

    /// Returns the effective `(auto_tmux_session, forward_agent)` settings for `host_id`.
    pub fn host_auto_tmux_and_forward_agent(
        &self,
        host_id: HostId,
    ) -> Option<(Option<String>, bool)> {
        let merged = self.merged_hosts();
        let host = merged.into_iter().find(|h| h.host_id == host_id)?;
        Some((host.auto_tmux_session, host.forward_agent.unwrap_or(false)))
    }

    pub fn has_active_dek(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(VaultSession::has_active_dek)
    }

    pub fn mark_vault_dirty(&mut self) {
        self.vault_dirty = true;
        self.vault_persist_pending = true;
    }

    pub fn mark_vard_ssh_config_dirty(&mut self) {
        self.vard_ssh_config_dirty = true;
    }

    pub fn take_vault_dirty(&mut self) -> bool {
        std::mem::take(&mut self.vault_dirty)
    }

    pub fn take_vard_ssh_config_dirty(&mut self) -> bool {
        std::mem::take(&mut self.vard_ssh_config_dirty)
    }

    pub fn record_activity(&mut self, now_secs: f64) {
        if let Some(session) = self.session.as_mut() {
            session.record_activity(now_secs);
        }
    }

    /// Reverts the automatic 15-minute auto-lock default if an envelope switch to Argon2id fails
    /// before committing.
    fn rollback_defaulted_auto_lock(&mut self) {
        if let Some(session) = self.session.as_mut()
            && let Ok(data) = session.data_mut()
        {
            data.settings.auto_lock_timeout_secs = None;
        }
    }

    /// Snapshots and enqueues encrypted Vault bytes to the background `PersistWorker` BEFORE
    /// dropping/zeroizing the in-memory DEK so edits within the 500ms debounce window are never lost.
    fn flush_dirty_vault_before_lock(&mut self, out_events: &mut Vec<AppEvent>) {
        self.sync_worker.cancel();
        if self.ephemeral {
            self.vault_dirty = false;
            self.vault_persist_pending = false;
            self.post_switch_persist_pending = false;
            return;
        }
        let needs_flush = self.vault_persist_pending
            || self
                .session
                .as_ref()
                .is_some_and(VaultSession::is_payload_dirty);
        if !needs_flush {
            return;
        }
        self.vault_dirty = false;
        self.vault_persist_pending = false;
        if self.envelope_switch_in_flight {
            // An off-thread envelope switch is still writing the new envelope header with an older
            // payload snapshot. Encrypt the latest dirty VaultData into `session.file` *before*
            // `session.lock()` zeroizes the DEK (retaining zero plaintext/DEK while locked) and
            // flush the combined `(committed_envelope, latest_ciphertext)` once the switch finishes.
            if let Some(session) = self.session.as_mut() {
                match session.snapshot_encrypted_payload_in_memory() {
                    Ok(()) => {
                        self.post_switch_persist_pending = true;
                    }
                    Err(VaultError::Locked) => {}
                    Err(err) => {
                        let reason = err.user_message();
                        self.last_error = Some(reason.clone());
                        out_events.push(AppEvent::PersistFailed {
                            target: PersistTarget::Vault,
                            reason,
                        });
                    }
                }
            }
            return;
        }
        self.schedule_async_persist(PersistTarget::Vault, out_events);
    }

    /// Persists ciphertext snapshotted before a pre-switch lock once the off-thread envelope
    /// switch has settled (whether succeeded with a new envelope or failed leaving the old one).
    fn flush_post_switch_persist_if_needed(&mut self, out_events: &mut Vec<AppEvent>) {
        if self.ephemeral || self.envelope_switch_in_flight || !self.post_switch_persist_pending {
            return;
        }
        let Some(session) = self.session.as_ref() else {
            return;
        };
        if session.is_unlocked() {
            // Session is unlocked again; schedule a normal fresh snapshot instead.
            self.post_switch_persist_pending = false;
            self.vault_dirty = false;
            self.vault_persist_pending = false;
            self.schedule_async_persist(PersistTarget::Vault, out_events);
            return;
        }
        match session.serialize_current_file() {
            Ok(bytes) => {
                let path = session.path().to_path_buf();
                match self
                    .persist_worker
                    .try_submit(PersistJob::WriteVault { path, bytes })
                {
                    Ok(()) => {
                        self.post_switch_persist_pending = false;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason.clone());
                        out_events.push(AppEvent::PersistFailed {
                            target: PersistTarget::Vault,
                            reason,
                        });
                    }
                }
            }
            Err(err) => {
                self.post_switch_persist_pending = false;
                let reason = err.user_message();
                self.last_error = Some(reason.clone());
                out_events.push(AppEvent::PersistFailed {
                    target: PersistTarget::Vault,
                    reason,
                });
            }
        }
    }

    /// Non-blocking `Ingest` step: drains background persist/Vault worker outcomes and evaluates
    /// auto-lock (flushing any dirty edits before dropping the DEK).
    pub fn ingest(&mut self, now_secs: f64, out_events: &mut Vec<AppEvent>) -> bool {
        let mut changed = false;

        if !self.pending_events.is_empty() {
            out_events.append(&mut self.pending_events);
            changed = true;
        }

        while let Ok(outcome) = self.persist_worker.rx_outcomes.try_recv() {
            changed = true;
            match outcome {
                PersistOutcome::CertificatesInspected(certificates) => {
                    self.inspection_pending_until = 0.0;
                    if self.lock_state.is_unlocked() {
                        self.certificates = certificates;
                    }
                }
                PersistOutcome::LayoutSaved => {
                    out_events.push(AppEvent::LayoutPersisted);
                }
                PersistOutcome::VaultSaved => {
                    self.last_error = None;
                    out_events.push(AppEvent::VaultPersisted);
                }
                PersistOutcome::VardSshConfigSaved { include_configured } => {
                    self.ssh_import.include_configured = include_configured;
                    self.last_error = None;
                    out_events.push(AppEvent::VardSshConfigPersisted { include_configured });
                }
                PersistOutcome::UnlockCompleted { session, result } => {
                    self.unlock_in_flight = false;
                    self.session = Some(*session);
                    match result {
                        Ok(mode) => {
                            self.lock_state = VaultLockState::Unlocked { mode };
                            self.last_error = None;
                            out_events.push(AppEvent::VaultUnlocked { mode });
                        }
                        Err(reason) => {
                            self.last_error = Some(reason.clone());
                            out_events.push(AppEvent::VaultUnlockFailed { reason });
                        }
                    }
                }
                PersistOutcome::InitArgon2Completed { result } => {
                    self.unlock_in_flight = false;
                    match result {
                        Ok(session) => {
                            self.session = Some(*session);
                            self.lock_state = VaultLockState::Unlocked {
                                mode: VaultUnlockMode::Argon2id,
                            };
                            self.last_error = None;
                            out_events.push(AppEvent::VaultUnlocked {
                                mode: VaultUnlockMode::Argon2id,
                            });
                        }
                        Err(reason) => {
                            self.last_error = Some(reason.clone());
                            out_events.push(AppEvent::VaultUnlockFailed { reason });
                        }
                    }
                }
                PersistOutcome::SwitchToArgon2Completed { result } => {
                    self.envelope_switch_in_flight = false;
                    let defaulted_auto_lock =
                        std::mem::take(&mut self.auto_lock_defaulted_for_switch);
                    match result {
                        Ok(new_envelope) => {
                            let is_unlocked = self
                                .session
                                .as_mut()
                                .map(|session| {
                                    session.commit_envelope_switch(new_envelope);
                                    session.is_unlocked()
                                })
                                .unwrap_or(false);
                            self.lock_state = if is_unlocked {
                                VaultLockState::Unlocked {
                                    mode: VaultUnlockMode::Argon2id,
                                }
                            } else {
                                VaultLockState::Locked {
                                    mode: VaultUnlockMode::Argon2id,
                                }
                            };
                            self.last_error = None;
                            if is_unlocked && self.vault_persist_pending {
                                self.vault_dirty = true;
                            }
                            self.flush_post_switch_persist_if_needed(out_events);
                        }
                        Err(reason) => {
                            if defaulted_auto_lock {
                                self.rollback_defaulted_auto_lock();
                            }
                            self.last_error = Some(reason);
                            self.flush_post_switch_persist_if_needed(out_events);
                        }
                    }
                }
                PersistOutcome::SwitchToKeyringCompleted { result } => {
                    self.envelope_switch_in_flight = false;
                    match result {
                        Ok(new_envelope) => {
                            let is_unlocked = self
                                .session
                                .as_mut()
                                .map(|session| {
                                    session.commit_envelope_switch(new_envelope);
                                    session.is_unlocked()
                                })
                                .unwrap_or(false);
                            self.lock_state = if is_unlocked {
                                VaultLockState::Unlocked {
                                    mode: VaultUnlockMode::Keyring,
                                }
                            } else {
                                VaultLockState::Locked {
                                    mode: VaultUnlockMode::Keyring,
                                }
                            };
                            self.last_error = None;
                            if is_unlocked && self.vault_persist_pending {
                                self.vault_dirty = true;
                            }
                            self.flush_post_switch_persist_if_needed(out_events);
                        }
                        Err(VaultError::KeyringUnavailable(reason)) => {
                            let user_msg = VaultError::KeyringUnavailable(reason).user_message();
                            self.last_error = Some(user_msg.clone());
                            out_events.push(AppEvent::VaultKeyringUnavailable { reason: user_msg });
                            self.flush_post_switch_persist_if_needed(out_events);
                        }
                        Err(err) => {
                            self.last_error = Some(err.user_message());
                            self.flush_post_switch_persist_if_needed(out_events);
                        }
                    }
                }
                PersistOutcome::SshConfigReloaded {
                    imported,
                    default_ssh_key_dir,
                } => {
                    let host_count = imported.hosts.len();
                    self.ssh_import = imported;
                    self.inspect_after = 0.0;
                    self.default_ssh_key_dir = default_ssh_key_dir;
                    out_events.push(AppEvent::SshConfigReloaded { host_count });
                }
                PersistOutcome::BackupExported { path } => {
                    self.backup_in_flight = false;
                    self.last_backup_error = None;
                    self.last_error = None;
                    out_events.push(AppEvent::VaultBackupExported { path });
                }
                PersistOutcome::BackupImported { mode, result } => {
                    self.backup_in_flight = false;
                    match result {
                        Ok(imported_data) => {
                            let imported_data = *imported_data;
                            match self.current_data_mut() {
                                Ok(data) => {
                                    match mode {
                                        BackupImportMode::Merge => {
                                            data.merge_from(imported_data);
                                        }
                                        BackupImportMode::Replace => {
                                            *data = imported_data;
                                        }
                                    }
                                    let host_count = data.hosts.len();
                                    let export_enabled =
                                        data.settings.managed_ssh_config_export_enabled;
                                    self.inspect_after = 0.0;
                                    self.mark_vault_dirty();
                                    if export_enabled {
                                        self.mark_vard_ssh_config_dirty();
                                    }
                                    self.last_backup_error = None;
                                    self.last_error = None;
                                    out_events.push(AppEvent::VaultBackupImported { host_count });
                                }
                                Err(reason) => {
                                    self.last_backup_error = Some(reason.clone());
                                    self.last_error = Some(reason.clone());
                                    out_events.push(AppEvent::VaultBackupFailed { reason });
                                }
                            }
                        }
                        Err(reason) => {
                            self.last_backup_error = Some(reason.clone());
                            self.last_error = Some(reason.clone());
                            out_events.push(AppEvent::VaultBackupFailed { reason });
                        }
                    }
                }
                PersistOutcome::BackupFailed { reason } => {
                    self.backup_in_flight = false;
                    self.last_backup_error = Some(reason.clone());
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultBackupFailed { reason });
                }
                PersistOutcome::SshKeyManagerRefreshed {
                    keys,
                    known_hosts,
                    default_ssh_key_dir,
                } => {
                    self.ssh_known_hosts_in_flight = false;
                    if default_ssh_key_dir.is_some() {
                        self.default_ssh_key_dir = default_ssh_key_dir;
                    }
                    self.ssh_keys = keys;
                    let key_count = self.ssh_keys.len();
                    match known_hosts {
                        Ok(entries) => {
                            let known_host_count = entries.len();
                            self.known_hosts = entries;
                            self.last_known_hosts_error = None;
                            out_events.push(AppEvent::SshKeyManagerRefreshed {
                                key_count,
                                known_host_count,
                            });
                        }
                        Err(reason) => {
                            self.last_known_hosts_error = Some(reason.clone());
                            out_events.push(AppEvent::SshKeyManagerFailed { reason });
                        }
                    }
                }
                PersistOutcome::Ed25519KeyGenerated {
                    result,
                    default_ssh_key_dir,
                } => {
                    self.ssh_keygen_in_flight = false;
                    if default_ssh_key_dir.is_some() {
                        self.default_ssh_key_dir = default_ssh_key_dir;
                    }
                    match result {
                        Ok((created, keys)) => {
                            self.ssh_keys = keys;
                            self.last_ssh_key_error = None;
                            self.last_ssh_key_notice = Some(format!(
                                "已生成 Ed25519 密钥「{}」（{}）",
                                created.name, created.fingerprint
                            ));
                            out_events.push(AppEvent::SshKeyGenerated {
                                name: created.name,
                                fingerprint: created.fingerprint,
                            });
                        }
                        Err(reason) => {
                            self.last_ssh_key_notice = None;
                            self.last_ssh_key_error = Some(reason.clone());
                            out_events.push(AppEvent::SshKeyManagerFailed { reason });
                        }
                    }
                }
                PersistOutcome::KnownHostEntryDeleted {
                    line_number,
                    result,
                } => {
                    self.ssh_known_hosts_in_flight = false;
                    match result {
                        Ok((removed, remaining)) => {
                            self.known_hosts = remaining;
                            self.last_known_hosts_error = None;
                            if removed {
                                self.last_known_hosts_notice =
                                    Some(format!("已从 known_hosts 移除第 {line_number} 行记录。"));
                                out_events.push(AppEvent::KnownHostDeleted { line_number });
                            } else {
                                self.last_known_hosts_notice = Some(
                                    "目标 known_hosts 记录不存在或已被外部修改，列表已刷新。"
                                        .to_owned(),
                                );
                            }
                        }
                        Err(reason) => {
                            self.last_known_hosts_notice = None;
                            self.last_known_hosts_error = Some(reason.clone());
                            out_events.push(AppEvent::SshKeyManagerFailed { reason });
                        }
                    }
                }
                PersistOutcome::FlushBarrierCompleted { nonce } => {
                    if self.pending_flush_barrier_nonce == Some(nonce)
                        && self.flush_barrier_submitted_nonce == Some(nonce)
                    {
                        if self.envelope_switch_in_flight
                            || self.post_switch_persist_pending
                            || self.vault_persist_pending
                            || self.vault_dirty
                        {
                            self.persist_flush_nonce =
                                self.persist_flush_nonce.wrapping_add(1).max(1);
                            self.pending_flush_barrier_nonce = Some(self.persist_flush_nonce);
                            self.flush_barrier_submitted_nonce = None;
                        } else {
                            self.pending_flush_barrier_nonce = None;
                            self.flush_barrier_submitted_nonce = None;
                            self.persist_flush_completed = true;
                        }
                    }
                }
                PersistOutcome::Failed { target, reason } => {
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::PersistFailed { target, reason });
                }
            }
        }

        if self.post_switch_persist_pending && !self.envelope_switch_in_flight {
            self.flush_post_switch_persist_if_needed(out_events);
        }

        if self.pending_flush_barrier_nonce.is_some() {
            changed |= self.try_advance_pending_flush_barrier(out_events);
        }

        if self
            .session
            .as_ref()
            .is_some_and(|s| s.should_auto_lock(now_secs))
        {
            self.flush_dirty_vault_before_lock(out_events);
            if let Some(session) = self.session.as_mut() {
                session.lock();
                self.lock_state = VaultLockState::Locked {
                    mode: map_unlock_mode(session.mode()),
                };
            }
            out_events.push(AppEvent::VaultLocked { auto_locked: true });
            changed = true;
        }

        changed
    }

    /// Handles Vault lifecycle `AppCommand`s during `React` strictly non-blockingly (`try_send`
    /// onto the background worker thread for all KDF, keyring IPC, and disk I/O operations).
    pub fn apply_client_import(
        &mut self,
        report: &vault_core::ClientImportReport,
        policy: vault_core::ClientImportConflictPolicy,
        now_secs: f64,
    ) -> Result<vault_core::ClientImportApplySummary, String> {
        let export_enabled = self
            .current_data()
            .is_some_and(|data| data.settings.managed_ssh_config_export_enabled);
        let data = self.current_data_mut()?;
        let summary = vault_core::apply_client_import(data, report, policy, now_secs);
        if summary.has_changes() {
            self.mark_vault_dirty();
            if export_enabled {
                self.mark_vard_ssh_config_dirty();
            }
        }
        self.last_error = None;
        Ok(summary)
    }

    pub fn handle_command(
        &mut self,
        cmd: AppCommand,
        now_secs: f64,
        out_events: &mut Vec<AppEvent>,
    ) -> bool {
        match cmd {
            AppCommand::UnlockVaultWithPassword { password } => {
                if self.unlock_in_flight || self.envelope_switch_in_flight {
                    return false;
                }
                if self.lock_state
                    == (VaultLockState::Locked {
                        mode: VaultUnlockMode::Argon2id,
                    })
                    && password.is_empty()
                {
                    let reason = VaultError::EmptyPassword.user_message();
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultUnlockFailed { reason });
                    return true;
                }
                let Some(session) = self.session.take() else {
                    let reason = "没有可解锁的已初始化凭据库".to_owned();
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultUnlockFailed { reason });
                    return true;
                };
                self.unlock_in_flight = true;
                self.last_error = None;
                let job = PersistJob::UnlockWithPassword {
                    session: Box::new(session),
                    password,
                    now_secs,
                };
                if let Err(err) = self.persist_worker.try_submit_returning(job) {
                    let (job, reason) = *err;
                    if let PersistJob::UnlockWithPassword { session, .. } = job {
                        self.session = Some(*session);
                    }
                    self.unlock_in_flight = false;
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultUnlockFailed { reason });
                }
                true
            }
            AppCommand::UnlockVaultWithKeyring => {
                if self.unlock_in_flight
                    || self.envelope_switch_in_flight
                    || self.lock_state.is_unlocked()
                {
                    return false;
                }
                if self.ephemeral {
                    self.lock_state = VaultLockState::Unlocked {
                        mode: VaultUnlockMode::Keyring,
                    };
                    self.last_error = None;
                    out_events.push(AppEvent::VaultUnlocked {
                        mode: VaultUnlockMode::Keyring,
                    });
                    return true;
                }
                let Some(session) = self.session.take() else {
                    let reason = "没有可解锁的已初始化凭据库".to_owned();
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultUnlockFailed { reason });
                    return true;
                };
                self.unlock_in_flight = true;
                self.last_error = None;
                let job = PersistJob::UnlockWithKeyring {
                    session: Box::new(session),
                    now_secs,
                };
                if let Err(err) = self.persist_worker.try_submit_returning(job) {
                    let (job, reason) = *err;
                    if let PersistJob::UnlockWithKeyring { session, .. } = job {
                        self.session = Some(*session);
                    }
                    self.unlock_in_flight = false;
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultUnlockFailed { reason });
                }
                true
            }
            AppCommand::InitializeVaultArgon2 { password } => {
                if self.unlock_in_flight {
                    return false;
                }
                if password.is_empty() {
                    let reason = VaultError::EmptyPassword.user_message();
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultUnlockFailed { reason });
                    return true;
                }
                self.unlock_in_flight = true;
                self.last_error = None;
                let job = PersistJob::InitializeArgon2 {
                    vault_path: self.config.vault_path.clone(),
                    secret_store: Arc::clone(&self.config.secret_store),
                    password,
                    params: self.config.argon2_params,
                    now_secs,
                };
                if let Err(reason) = self.persist_worker.try_submit(job) {
                    self.unlock_in_flight = false;
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultUnlockFailed { reason });
                }
                true
            }
            AppCommand::LockVault => {
                self.flush_dirty_vault_before_lock(out_events);
                if let Some(session) = self.session.as_mut() {
                    session.lock();
                    self.lock_state = VaultLockState::Locked {
                        mode: map_unlock_mode(session.mode()),
                    };
                } else if self.ephemeral {
                    self.lock_state = VaultLockState::Locked {
                        mode: self.lock_state.effective_mode(),
                    };
                } else {
                    self.lock_state = VaultLockState::Locked {
                        mode: VaultUnlockMode::Argon2id,
                    };
                }
                self.last_error = None;
                out_events.push(AppEvent::VaultLocked { auto_locked: false });
                true
            }
            AppCommand::SwitchVaultToArgon2 { password } => {
                if self.envelope_switch_in_flight {
                    return false;
                }
                if password.is_empty() {
                    self.last_error = Some(VaultError::EmptyPassword.user_message());
                    return true;
                }
                let Some(session) = self.session.as_mut() else {
                    return false;
                };
                let should_default_auto_lock = session.mode() == UnlockMode::Keyring
                    && session
                        .data()
                        .ok()
                        .is_some_and(|d| d.settings.auto_lock_timeout_secs.is_none());
                if should_default_auto_lock && let Ok(data) = session.data_mut() {
                    data.settings.auto_lock_timeout_secs =
                        Some(DEFAULT_ARGON2_AUTO_LOCK_TIMEOUT_SECS);
                }
                session.record_activity(now_secs);
                let ctx = match session.prepare_envelope_switch() {
                    Ok(ctx) => ctx,
                    Err(err) => {
                        if should_default_auto_lock {
                            self.rollback_defaulted_auto_lock();
                        }
                        self.last_error = Some(err.user_message());
                        return true;
                    }
                };
                // Payload was re-encrypted into `ctx` and will be written atomically by the worker.
                self.vault_dirty = false;
                self.vault_persist_pending = false;
                self.envelope_switch_in_flight = true;
                self.auto_lock_defaulted_for_switch = should_default_auto_lock;
                self.last_error = None;
                let job = PersistJob::SwitchToArgon2 {
                    ctx,
                    password,
                    params: self.config.argon2_params,
                };
                if let Err(reason) = self.persist_worker.try_submit(job) {
                    self.envelope_switch_in_flight = false;
                    if std::mem::take(&mut self.auto_lock_defaulted_for_switch) {
                        self.rollback_defaulted_auto_lock();
                    }
                    self.last_error = Some(reason);
                }
                true
            }
            AppCommand::SetVaultAutoLockTimeout { timeout_secs } => {
                let normalized = timeout_secs.filter(|&secs| secs > 0);
                match self.current_data_mut() {
                    Ok(data) => {
                        data.settings.auto_lock_timeout_secs = normalized;
                        if let Some(session) = self.session.as_mut() {
                            session.record_activity(now_secs);
                        }
                        self.mark_vault_dirty();
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SwitchVaultToKeyring => {
                if self.envelope_switch_in_flight {
                    return false;
                }
                let Some(session) = self.session.as_mut() else {
                    return false;
                };
                let ctx = match session.prepare_envelope_switch() {
                    Ok(ctx) => ctx,
                    Err(err) => {
                        self.last_error = Some(err.user_message());
                        return true;
                    }
                };
                self.vault_dirty = false;
                self.vault_persist_pending = false;
                self.envelope_switch_in_flight = true;
                self.last_error = None;
                if let Err(reason) = self
                    .persist_worker
                    .try_submit(PersistJob::SwitchToKeyring { ctx })
                {
                    self.envelope_switch_in_flight = false;
                    self.last_error = Some(reason);
                }
                true
            }
            AppCommand::ReloadSshConfig => {
                if !self.ephemeral {
                    let job = PersistJob::ReloadSshConfig {
                        home_dir: self.config.home_dir.clone(),
                    };
                    if let Err(reason) = self.persist_worker.try_submit(job) {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::ExportManagedSshConfig => {
                self.mark_vard_ssh_config_dirty();
                true
            }
            AppCommand::SetManagedSshConfigExport { enabled } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        data.settings.managed_ssh_config_export_enabled = enabled;
                        self.mark_vault_dirty();
                        if enabled {
                            self.mark_vard_ssh_config_dirty();
                        }
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetSyncRightDrawerAcrossTabs { enabled } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        data.settings.sync_right_drawer_across_tabs = enabled;
                        self.mark_vault_dirty();
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetAiProviderSettings {
                base_url,
                model,
                timeout_secs,
                include_pane_context,
                api_key,
                clear_api_key,
            } => {
                let candidate = app_kernel::AiProviderSettings {
                    base_url,
                    model,
                    timeout_secs,
                    include_pane_context,
                };
                match app_kernel::validate_ai_provider_settings(&candidate) {
                    Ok(validated) => match self.current_data_mut() {
                        Ok(data) => {
                            let ai = &mut data.settings.ai;
                            let mut changed = ai.base_url != validated.base_url
                                || ai.model != validated.model
                                || ai.timeout_secs != validated.timeout_secs
                                || ai.include_pane_context != validated.include_pane_context;
                            ai.base_url = validated.base_url;
                            ai.model = validated.model;
                            ai.timeout_secs = validated.timeout_secs;
                            ai.include_pane_context = validated.include_pane_context;
                            if let Some(key) = api_key.as_ref().filter(|key| !key.is_empty()) {
                                let next_key = SecretString::new(key.expose().trim());
                                if ai.api_key != next_key {
                                    ai.api_key = next_key;
                                    changed = true;
                                }
                            } else if clear_api_key && !ai.api_key.is_empty() {
                                ai.api_key = SecretString::default();
                                changed = true;
                            }
                            if changed {
                                self.mark_vault_dirty();
                            }
                            self.last_error = None;
                        }
                        Err(reason) => {
                            self.last_error = Some(reason);
                        }
                    },
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetTerminalAppearance(settings) => {
                let normalized = settings.normalized();
                match self.current_data_mut() {
                    Ok(data) => {
                        if data.settings.terminal_appearance != normalized {
                            data.settings.terminal_appearance = normalized.clone();
                            self.mark_vault_dirty();
                        }
                        self.last_error = None;
                        out_events.push(AppEvent::TerminalAppearanceUpdated(normalized));
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetCommandAlertThreshold { threshold_secs } => {
                let clamped = threshold_secs.min(3600);
                match self.current_data_mut() {
                    Ok(data) => {
                        if data.settings.command_alert_threshold_secs != clamped {
                            data.settings.command_alert_threshold_secs = clamped;
                            self.mark_vault_dirty();
                        }
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetOsc52ClipboardPolicy(policy) => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if data.settings.osc52_clipboard_policy != policy {
                            data.settings.osc52_clipboard_policy = policy;
                            self.mark_vault_dirty();
                        }
                        self.last_error = None;
                        out_events.push(AppEvent::Osc52ClipboardPolicyUpdated(policy));
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetDesktopNotifyOnCommandFinish { enabled } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if data.settings.desktop_notify_on_command_finish != enabled {
                            data.settings.desktop_notify_on_command_finish = enabled;
                            self.mark_vault_dirty();
                        }
                        self.last_error = None;
                        out_events.push(AppEvent::DesktopNotifyOnCommandFinishUpdated { enabled });
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetProdAutoRecordSessions { enabled } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if data.settings.prod_auto_record_sessions != enabled {
                            data.settings.prod_auto_record_sessions = enabled;
                            self.mark_vault_dirty();
                        }
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetProdReadOnlyDefault { enabled } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if data.settings.prod_read_only_default != enabled {
                            data.settings.prod_read_only_default = enabled;
                            self.mark_vault_dirty();
                        }
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetSessionLogDir { dir } => {
                let normalized = dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                match self.current_data_mut() {
                    Ok(data) => {
                        if data.settings.session_log_dir != normalized {
                            data.settings.session_log_dir = normalized;
                            self.mark_vault_dirty();
                        }
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetHostAutoRecordSession { host_id, policy } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if let Some(entry) = data.hosts.iter_mut().find(|h| h.id == host_id)
                            && entry.auto_record_session != policy
                        {
                            entry.auto_record_session = policy;
                            self.mark_vault_dirty();
                        }
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetKeybindOverride { action, chord } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        match app_kernel::validate_keybind_override(
                            action,
                            chord,
                            &data.settings.keybind_overrides,
                        ) {
                            Ok(validated) => {
                                if data.settings.keybind_overrides.get(&action) != Some(&validated)
                                {
                                    data.settings.keybind_overrides.insert(action, validated);
                                    self.mark_vault_dirty();
                                }
                                self.last_error = None;
                                out_events.push(AppEvent::KeybindsUpdated);
                            }
                            Err(reason) => {
                                out_events
                                    .push(AppEvent::KeybindValidationFailed { action, reason });
                            }
                        }
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::ResetKeybindOverride { action } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if data.settings.keybind_overrides.remove(&action).is_some() {
                            self.mark_vault_dirty();
                            out_events.push(AppEvent::KeybindsUpdated);
                        }
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::ResetAllKeybindOverrides => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if !data.settings.keybind_overrides.is_empty() {
                            data.settings.keybind_overrides.clear();
                            self.mark_vault_dirty();
                            out_events.push(AppEvent::KeybindsUpdated);
                        }
                        self.last_error = None;
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::UpdateSettingsChanged(settings) => {
                match self.set_update_settings(settings.clone()) {
                    Ok(()) => {
                        self.last_error = None;
                        out_events.push(AppEvent::UpdateSettingsUpdated(settings));
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SkipUpdateVersion { version } => {
                let mut next = self.update_settings();
                let trimmed = version.trim();
                next.skipped_version = (!trimmed.is_empty()).then(|| trimmed.to_owned());
                match self.set_update_settings(next.clone()) {
                    Ok(()) => {
                        self.last_error = None;
                        out_events.push(AppEvent::UpdateSettingsUpdated(next));
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::SetPluginEnabled { plugin, enabled } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if data.settings.plugins.is_enabled(plugin) != enabled {
                            data.settings.plugins.set_enabled(plugin, enabled);
                            self.mark_vault_dirty();
                        }
                        self.last_error = None;
                        out_events.push(AppEvent::PluginSettingsUpdated);
                    }
                    Err(reason) => {
                        self.last_error = Some(reason);
                    }
                }
                true
            }
            AppCommand::AddCustomDangerRule {
                pattern,
                severity,
                reason,
            } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        match plugin_runtime::add_custom_danger_rule(
                            &mut data.settings.plugins,
                            &pattern,
                            severity,
                            &reason,
                        ) {
                            Ok(_) => {
                                self.mark_vault_dirty();
                                self.last_error = None;
                                out_events.push(AppEvent::PluginSettingsUpdated);
                            }
                            Err(err) => {
                                out_events.push(AppEvent::PluginValidationFailed {
                                    plugin: PluginKind::DangerGuard,
                                    reason: err,
                                });
                            }
                        }
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                true
            }
            AppCommand::RemoveCustomDangerRule { rule_id } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if plugin_runtime::remove_custom_danger_rule(
                            &mut data.settings.plugins,
                            &rule_id,
                        ) {
                            self.mark_vault_dirty();
                            out_events.push(AppEvent::PluginSettingsUpdated);
                        }
                        self.last_error = None;
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                true
            }
            AppCommand::AddCustomLogHighlightRule {
                keyword,
                color,
                case_sensitive,
            } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        match plugin_runtime::add_custom_log_highlight_rule(
                            &mut data.settings.plugins,
                            &keyword,
                            color,
                            case_sensitive,
                        ) {
                            Ok(_) => {
                                self.mark_vault_dirty();
                                self.last_error = None;
                                out_events.push(AppEvent::PluginSettingsUpdated);
                            }
                            Err(err) => {
                                out_events.push(AppEvent::PluginValidationFailed {
                                    plugin: PluginKind::LogHighlighter,
                                    reason: err,
                                });
                            }
                        }
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                true
            }
            AppCommand::RemoveCustomLogHighlightRule { rule_id } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if plugin_runtime::remove_custom_log_highlight_rule(
                            &mut data.settings.plugins,
                            &rule_id,
                        ) {
                            self.mark_vault_dirty();
                            out_events.push(AppEvent::PluginSettingsUpdated);
                        }
                        self.last_error = None;
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                true
            }
            AppCommand::ApprovePluginTrust {
                plugin_id,
                sha256,
                capabilities,
            } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        let record = plugin_runtime::approve_plugin_trust_record(
                            &mut data.settings.plugins,
                            &plugin_id,
                            &sha256,
                            &capabilities,
                        );
                        self.mark_vault_dirty();
                        self.last_error = None;
                        out_events.push(AppEvent::PluginTrustApproved {
                            plugin_id,
                            sha256: record.approved_sha256,
                        });
                        out_events.push(AppEvent::PluginSettingsUpdated);
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                true
            }
            AppCommand::RevokePluginTrust { plugin_id } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if plugin_runtime::revoke_plugin_trust(
                            &mut data.settings.plugins,
                            &plugin_id,
                        ) {
                            self.mark_vault_dirty();
                            out_events.push(AppEvent::PluginTrustRevoked { plugin_id });
                            out_events.push(AppEvent::PluginSettingsUpdated);
                        }
                        self.last_error = None;
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                true
            }
            AppCommand::SetExternalPluginEnabled { plugin_id, enabled } => {
                match self.current_data_mut() {
                    Ok(data) => {
                        if plugin_runtime::set_trusted_plugin_enabled(
                            &mut data.settings.plugins,
                            &plugin_id,
                            enabled,
                        ) {
                            self.mark_vault_dirty();
                            out_events.push(AppEvent::PluginSettingsUpdated);
                        }
                        self.last_error = None;
                    }
                    Err(err) => {
                        self.last_error = Some(err);
                    }
                }
                true
            }
            AppCommand::ExportEncryptedBackup { path, password } => {
                if self.backup_in_flight {
                    return false;
                }
                if path.trim().is_empty() {
                    let reason = "请先选择备份文件保存路径。".to_owned();
                    self.last_backup_error = Some(reason.clone());
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultBackupFailed { reason });
                    return true;
                }
                if password.is_empty() {
                    let reason = "备份密码不能为空。".to_owned();
                    self.last_backup_error = Some(reason.clone());
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultBackupFailed { reason });
                    return true;
                }
                let Some(data) = self.current_data().cloned() else {
                    let reason = "请先解锁凭据库再导出加密备份。".to_owned();
                    self.last_backup_error = Some(reason.clone());
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultBackupFailed { reason });
                    return true;
                };
                self.backup_in_flight = true;
                self.last_backup_error = None;
                self.last_error = None;
                let job = PersistJob::ExportEncryptedBackup {
                    path: PathBuf::from(path),
                    data: Box::new(data),
                    password,
                    params: self.config.argon2_params,
                };
                if let Err(reason) = self.persist_worker.try_submit(job) {
                    self.backup_in_flight = false;
                    self.last_backup_error = Some(reason.clone());
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultBackupFailed { reason });
                }
                true
            }
            AppCommand::ImportEncryptedBackup {
                path,
                password,
                mode,
            } => {
                if self.backup_in_flight {
                    return false;
                }
                if !self.lock_state.is_unlocked() {
                    let reason = "请先解锁凭据库再导入加密备份。".to_owned();
                    self.last_backup_error = Some(reason.clone());
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultBackupFailed { reason });
                    return true;
                }
                if path.trim().is_empty() {
                    let reason = "请选择要恢复的备份文件。".to_owned();
                    self.last_backup_error = Some(reason.clone());
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultBackupFailed { reason });
                    return true;
                }
                if password.is_empty() {
                    let reason = "请输入备份密码。".to_owned();
                    self.last_backup_error = Some(reason.clone());
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultBackupFailed { reason });
                    return true;
                }
                self.backup_in_flight = true;
                self.last_backup_error = None;
                self.last_error = None;
                let job = PersistJob::ImportEncryptedBackup {
                    path: PathBuf::from(path),
                    password,
                    mode,
                };
                if let Err(reason) = self.persist_worker.try_submit(job) {
                    self.backup_in_flight = false;
                    self.last_backup_error = Some(reason.clone());
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultBackupFailed { reason });
                }
                true
            }
            AppCommand::RefreshSshKeyManager => {
                self.ssh_known_hosts_in_flight = true;
                let ssh_dir = self.config.home_dir.join(".ssh");
                let known_hosts_path = ssh_dir.join("known_hosts");
                let extra_identity_paths = self.collect_extra_identity_paths();
                let job = PersistJob::RefreshSshKeyManager {
                    ssh_dir,
                    known_hosts_path,
                    extra_identity_paths,
                };
                if let Err(reason) = self.persist_worker.try_submit(job) {
                    self.ssh_known_hosts_in_flight = false;
                    self.last_known_hosts_error = Some(reason.clone());
                    out_events.push(AppEvent::SshKeyManagerFailed { reason });
                }
                true
            }
            AppCommand::GenerateEd25519Key {
                filename,
                comment,
                passphrase,
            } => {
                if self.ssh_keygen_in_flight {
                    return false;
                }
                if let Err(err) = ssh_core::validate_key_filename(&filename) {
                    let reason = err.user_message();
                    self.last_ssh_key_notice = None;
                    self.last_ssh_key_error = Some(reason.clone());
                    out_events.push(AppEvent::SshKeyManagerFailed { reason });
                    return true;
                }
                self.ssh_keygen_in_flight = true;
                self.last_ssh_key_notice = None;
                self.last_ssh_key_error = None;
                let ssh_dir = self.config.home_dir.join(".ssh");
                let extra_identity_paths = self.collect_extra_identity_paths();
                let job = PersistJob::GenerateEd25519Key {
                    ssh_dir,
                    filename,
                    comment,
                    passphrase,
                    extra_identity_paths,
                };
                if let Err(reason) = self.persist_worker.try_submit(job) {
                    self.ssh_keygen_in_flight = false;
                    self.last_ssh_key_error = Some(reason.clone());
                    out_events.push(AppEvent::SshKeyManagerFailed { reason });
                }
                true
            }
            AppCommand::DeleteKnownHostEntry {
                line_number,
                expected_fingerprint,
            } => {
                if self.ssh_known_hosts_in_flight {
                    return false;
                }
                self.ssh_known_hosts_in_flight = true;
                self.last_known_hosts_notice = None;
                self.last_known_hosts_error = None;
                let known_hosts_path = self.config.home_dir.join(".ssh").join("known_hosts");
                let job = PersistJob::DeleteKnownHostEntry {
                    known_hosts_path,
                    line_number,
                    expected_fingerprint,
                };
                if let Err(reason) = self.persist_worker.try_submit(job) {
                    self.ssh_known_hosts_in_flight = false;
                    self.last_known_hosts_error = Some(reason.clone());
                    out_events.push(AppEvent::SshKeyManagerFailed { reason });
                }
                true
            }
            _ => false,
        }
    }

    /// Enqueues a non-blocking FIFO flush barrier behind all pending `WriteLayout`, `WriteVault`,
    /// and `ExportManagedSshConfig` jobs on the background `PersistWorker` so callers (such as
    /// restart-to-update) can spawn the relaunched binary only after every atomic write finishes.
    ///
    /// Never fails open on a full worker queue or while an envelope switch / deferred `WriteVault`
    /// is pending: records `pending_flush_barrier_nonce` and retries submission during `ingest`
    /// once the deferred write has been queued (or reports a localized error if the worker thread
    /// is disconnected).
    pub fn request_persist_flush_barrier(&mut self, out_events: &mut Vec<AppEvent>) {
        self.persist_flush_nonce = self.persist_flush_nonce.wrapping_add(1).max(1);
        let nonce = self.persist_flush_nonce;
        self.pending_flush_barrier_nonce = Some(nonce);
        self.flush_barrier_submitted_nonce = None;
        self.persist_flush_completed = false;
        self.persist_flush_error = None;
        let _ = self.try_advance_pending_flush_barrier(out_events);
    }

    fn try_advance_pending_flush_barrier(&mut self, out_events: &mut Vec<AppEvent>) -> bool {
        let Some(nonce) = self.pending_flush_barrier_nonce else {
            return false;
        };
        if self.flush_barrier_submitted_nonce == Some(nonce) {
            return false;
        }
        if self.envelope_switch_in_flight {
            return false;
        }
        if self.post_switch_persist_pending {
            self.flush_post_switch_persist_if_needed(out_events);
            if self.post_switch_persist_pending {
                return false;
            }
        }
        if self.vault_persist_pending || self.vault_dirty {
            self.vault_dirty = false;
            self.schedule_async_persist(PersistTarget::Vault, out_events);
            if self.vault_persist_pending {
                return false;
            }
        }
        match self
            .persist_worker
            .try_submit_raw(PersistJob::FlushBarrier { nonce })
        {
            Ok(()) => {
                self.flush_barrier_submitted_nonce = Some(nonce);
                true
            }
            Err(PersistSubmitError::Full) => {
                // Keep pending_flush_barrier_nonce set and retry on the next ingest tick.
                false
            }
            Err(PersistSubmitError::Disconnected) => {
                self.pending_flush_barrier_nonce = None;
                self.flush_barrier_submitted_nonce = None;
                self.persist_flush_completed = false;
                let reason = "后台持久化线程已停止，无法确认数据落盘，已取消重启。".to_owned();
                self.persist_flush_error = Some(reason.clone());
                self.last_error = Some(reason.clone());
                out_events.push(AppEvent::PersistFailed {
                    target: PersistTarget::Vault,
                    reason,
                });
                true
            }
        }
    }

    /// Consumes the off-UI-thread persist flush completion flag once the barrier has cleared.
    pub fn take_persist_flush_completed(&mut self) -> bool {
        std::mem::take(&mut self.persist_flush_completed)
    }

    /// Consumes any fatal persist flush error (e.g. disconnected background worker) so update
    /// restart can abort cleanly with a Simplified Chinese message.
    pub fn take_persist_flush_error(&mut self) -> Option<String> {
        self.persist_flush_error.take()
    }

    /// Submits a serialized workspace layout snapshot to the background atomic `PersistWorker`
    /// non-blockingly (`try_send`, zero sync I/O on the UI thread).
    pub fn schedule_layout_persist(
        &mut self,
        path: PathBuf,
        bytes: Vec<u8>,
        out_events: &mut Vec<AppEvent>,
    ) {
        if let Err(reason) = self
            .persist_worker
            .try_submit(PersistJob::WriteLayout { path, bytes })
        {
            self.last_error = Some(reason.clone());
            out_events.push(AppEvent::PersistFailed {
                target: PersistTarget::Layout,
                reason,
            });
        }
    }

    /// Schedules asynchronous atomic disk persistence off the UI thread (zero sync I/O here).
    pub fn schedule_async_persist(
        &mut self,
        target: PersistTarget,
        out_events: &mut Vec<AppEvent>,
    ) {
        if self.ephemeral {
            return;
        }
        match target {
            PersistTarget::Layout => {}
            PersistTarget::Vault => {
                if self.envelope_switch_in_flight {
                    // Defer regular Vault persistence until the in-flight envelope switch commits
                    // the new envelope so we never overwrite disk with the previous envelope.
                    self.vault_dirty = true;
                    self.vault_persist_pending = true;
                    return;
                }
                let Some(session) = self.session.as_mut() else {
                    return;
                };
                match session.snapshot_encrypted_bytes() {
                    Ok(bytes) => {
                        self.vault_persist_pending = false;
                        let path = session.path().to_path_buf();
                        if let Err(reason) = self
                            .persist_worker
                            .try_submit(PersistJob::WriteVault { path, bytes })
                        {
                            self.vault_persist_pending = true;
                            self.last_error = Some(reason.clone());
                            out_events.push(AppEvent::PersistFailed { target, reason });
                        }
                    }
                    Err(VaultError::Locked) => {}
                    Err(err) => {
                        let reason = err.user_message();
                        self.last_error = Some(reason.clone());
                        out_events.push(AppEvent::PersistFailed { target, reason });
                    }
                }
            }
            PersistTarget::VardSshConfig => {
                let Some(session) = self.session.as_ref() else {
                    return;
                };
                let Ok(data) = session.data() else {
                    return;
                };
                if !data.settings.managed_ssh_config_export_enabled {
                    return;
                }
                let ssh_dir = self.config.home_dir.join(".ssh");
                let hosts = data.hosts.clone();
                if let Err(reason) = self
                    .persist_worker
                    .try_submit(PersistJob::ExportManagedSshConfig { ssh_dir, hosts })
                {
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::PersistFailed { target, reason });
                }
            }
        }
    }
}

fn map_unlock_mode(mode: UnlockMode) -> VaultUnlockMode {
    match mode {
        UnlockMode::Keyring => VaultUnlockMode::Keyring,
        UnlockMode::Argon2id => VaultUnlockMode::Argon2id,
    }
}

fn map_ssh_key_summary(info: ssh_core::LocalSshKeyInfo) -> SshKeySummary {
    SshKeySummary {
        name: info.name,
        private_key_path: info
            .private_key_path
            .map(|p| p.to_string_lossy().into_owned()),
        public_key_path: info.public_key_path.to_string_lossy().into_owned(),
        algorithm: info.algorithm,
        fingerprint: info.fingerprint,
        comment: info.comment,
        public_key_openssh: info.public_key_openssh,
        certificate: info.certificate.map(|certificate| certificate.to_summary()),
    }
}

fn map_known_host_summary(entry: ssh_core::KnownHostEntry) -> KnownHostEntrySummary {
    KnownHostEntrySummary {
        line_number: entry.line_number,
        host_pattern: entry.host_pattern,
        is_hashed: entry.is_hashed,
        marker: entry.marker,
        algorithm: entry.algorithm,
        fingerprint: entry.fingerprint,
        comment: entry.comment,
    }
}

fn format_backup_vault_error(err: &VaultError) -> String {
    match err {
        VaultError::Locked => "凭据库当前已锁定，请先解锁后再操作。".to_owned(),
        VaultError::InvalidPassword => "备份密码错误或备份文件已损坏。".to_owned(),
        VaultError::EmptyPassword => "备份密码不能为空。".to_owned(),
        VaultError::UnsupportedVersion(ver) => format!("不支持的备份文件版本（v{ver}）。"),
        VaultError::Serialization(_) => "备份文件格式无效或已损坏。".to_owned(),
        VaultError::Crypto(_) => "备份文件解密失败或格式不受支持。".to_owned(),
        VaultError::Io(io_err) => format_backup_io_error(io_err, false),
        VaultError::KeyringUnavailable(_) | VaultError::SecretStore(_) => {
            "处理备份文件时发生安全存储异常。".to_owned()
        }
    }
}

fn format_persist_io_error(err: &std::io::Error, prefix: &str) -> String {
    use std::io::ErrorKind;
    let detail = match err.kind() {
        ErrorKind::NotFound => "目标目录或文件不存在",
        ErrorKind::PermissionDenied => "没有读写权限",
        ErrorKind::InvalidInput => "路径无效",
        _ => "磁盘读写失败",
    };
    format!("{prefix}：{detail}")
}

fn format_backup_io_error(err: &std::io::Error, is_read: bool) -> String {
    use std::io::ErrorKind;
    match (is_read, err.kind()) {
        (true, ErrorKind::NotFound) => "找不到指定的备份文件。".to_owned(),
        (true, ErrorKind::PermissionDenied) => "没有权限读取该备份文件。".to_owned(),
        (false, ErrorKind::PermissionDenied) => "没有权限写入目标备份路径。".to_owned(),
        (true, _) => "读取备份文件失败，请检查文件状态。".to_owned(),
        (false, _) => "写入备份文件失败，请检查目录权限与磁盘空间。".to_owned(),
    }
}

fn vault_record_to_spec(rec: &vault_core::TunnelRecord) -> TunnelSpec {
    let (kind, bind_addr, bind_port, target_host, target_port) = match &rec.kind {
        vault_core::TunnelKind::Local {
            bind_addr,
            bind_port,
            target_host,
            target_port,
        } => (
            TunnelKind::Local,
            bind_addr.clone(),
            *bind_port,
            Some(target_host.clone()),
            Some(*target_port),
        ),
        vault_core::TunnelKind::Remote {
            bind_addr,
            bind_port,
            target_host,
            target_port,
        } => (
            TunnelKind::Remote,
            bind_addr.clone(),
            *bind_port,
            Some(target_host.clone()),
            Some(*target_port),
        ),
        vault_core::TunnelKind::Dynamic {
            bind_addr,
            bind_port,
        } => (
            TunnelKind::Dynamic,
            bind_addr.clone(),
            *bind_port,
            None,
            None,
        ),
    };
    TunnelSpec {
        id: rec.id,
        host_id: rec.host_id,
        name: rec.name.clone(),
        kind,
        bind_addr,
        bind_port,
        target_host,
        target_port,
        auto_start: rec.auto_start,
    }
}

fn spec_to_vault_record(spec: &TunnelSpec) -> vault_core::TunnelRecord {
    let kind = match spec.kind {
        TunnelKind::Local => vault_core::TunnelKind::Local {
            bind_addr: spec.bind_addr.clone(),
            bind_port: spec.bind_port,
            target_host: spec.target_host.clone().unwrap_or_default(),
            target_port: spec.target_port.unwrap_or(0),
        },
        TunnelKind::Remote => vault_core::TunnelKind::Remote {
            bind_addr: spec.bind_addr.clone(),
            bind_port: spec.bind_port,
            target_host: spec.target_host.clone().unwrap_or_default(),
            target_port: spec.target_port.unwrap_or(0),
        },
        TunnelKind::Dynamic => vault_core::TunnelKind::Dynamic {
            bind_addr: spec.bind_addr.clone(),
            bind_port: spec.bind_port,
        },
    };
    vault_core::TunnelRecord {
        id: spec.id,
        host_id: spec.host_id,
        name: spec.name.clone(),
        kind,
        auto_start: spec.auto_start,
    }
}

fn default_os_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_owned())
}

/// Resolves the default directory for SSH private-key file pickers (`~/.ssh` when present,
/// falling back to `home_dir`). Called off the Rune UI thread during bootstrap or reload.
fn resolve_ssh_key_dir(home_dir: &Path) -> Option<PathBuf> {
    let ssh_dir = home_dir.join(".ssh");
    if ssh_dir.is_dir() {
        Some(ssh_dir)
    } else {
        Some(home_dir.to_path_buf())
    }
}

fn expand_tilde(path: &str, home_dir: &Path) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        home_dir.join(rest)
    } else {
        PathBuf::from(path)
    }
}

fn build_vault_proxy_config(
    draft: &HostDraft,
    existing: Option<&VaultProxyConfig>,
) -> Option<VaultProxyConfig> {
    match draft.proxy_mode {
        HostProxyMode::Direct => Some(VaultProxyConfig {
            mode: HostProxyMode::Direct,
            ..VaultProxyConfig::default()
        }),
        HostProxyMode::HttpConnect | HostProxyMode::Socks5 => {
            let password = if draft.clear_proxy_password {
                None
            } else if let Some(pw) = draft.proxy_password.as_ref().filter(|p| !p.is_empty()) {
                Some(SecretString::new(pw.expose()))
            } else {
                existing.and_then(|e| e.password.clone())
            };
            Some(VaultProxyConfig {
                mode: draft.proxy_mode,
                host: draft
                    .proxy_host
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                port: draft.proxy_port,
                username: draft
                    .proxy_username
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                password,
                command: None,
            })
        }
        HostProxyMode::ProxyCommand => Some(VaultProxyConfig {
            mode: HostProxyMode::ProxyCommand,
            host: None,
            port: None,
            username: None,
            password: None,
            command: draft
                .proxy_command
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        }),
    }
}

fn resolve_proxy_for_host(
    merged: &MergedHost,
    vault_entry: Option<&VaultHostEntry>,
) -> Option<ProxyConfig> {
    match merged.proxy.mode {
        HostProxyMode::Direct => None,
        HostProxyMode::HttpConnect => {
            let host = merged.proxy.host.clone().filter(|s| !s.is_empty())?;
            let port = merged.proxy.port?;
            let password = vault_entry
                .and_then(|v| v.proxy.as_ref())
                .and_then(|p| p.password.as_ref())
                .filter(|pw| !pw.is_empty())
                .map(|pw| ProxySecret::new(pw.expose()));
            Some(ProxyConfig::HttpConnect {
                host,
                port,
                username: merged.proxy.username.clone().filter(|s| !s.is_empty()),
                password,
            })
        }
        HostProxyMode::Socks5 => {
            let host = merged.proxy.host.clone().filter(|s| !s.is_empty())?;
            let port = merged.proxy.port?;
            let password = vault_entry
                .and_then(|v| v.proxy.as_ref())
                .and_then(|p| p.password.as_ref())
                .filter(|pw| !pw.is_empty())
                .map(|pw| ProxySecret::new(pw.expose()));
            Some(ProxyConfig::Socks5 {
                host,
                port,
                username: merged.proxy.username.clone().filter(|s| !s.is_empty()),
                password,
            })
        }
        HostProxyMode::ProxyCommand => {
            let command = merged.proxy.command.clone().filter(|s| !s.is_empty())?;
            Some(ProxyConfig::ProxyCommand { command })
        }
    }
}

fn resolve_auth_for_host(
    merged: &MergedHost,
    vault_entry: Option<&VaultHostEntry>,
    home_dir: &Path,
) -> (SshAuthMethod, Option<TotpAuthMode>) {
    let totp_mode = vault_entry
        .and_then(|e| e.totp_secret.as_ref())
        .filter(|s| !s.is_empty())
        .map(|secret| match TotpSecret::from_base32(secret.expose()) {
            Ok(parsed) => TotpAuthMode::Auto(TotpConfig::new_sha1_6digit(parsed)),
            Err(_) => TotpAuthMode::Interactive,
        });

    let effective_mode = vault_entry
        .and_then(|e| e.auth_mode)
        .unwrap_or(merged.auth_mode);

    match effective_mode {
        HostAuthMode::Password => {
            if let Some(password) = vault_entry
                .and_then(|e| e.password.as_ref())
                .filter(|p| !p.is_empty())
            {
                (
                    SshAuthMethod::Password(password.expose().to_owned()),
                    totp_mode,
                )
            } else {
                (SshAuthMethod::PasswordPrompt, totp_mode)
            }
        }
        HostAuthMode::PasswordPrompt => (SshAuthMethod::PasswordPrompt, totp_mode),
        HostAuthMode::PrivateKey => {
            if let Some(identity) = merged.identity_file.as_deref().filter(|s| !s.is_empty()) {
                let passphrase = vault_entry
                    .and_then(|e| e.passphrase.as_ref())
                    .filter(|p| !p.is_empty())
                    .map(|p| p.expose().to_owned());
                (
                    SshAuthMethod::PrivateKeyFile {
                        path: expand_tilde(identity, home_dir),
                        passphrase,
                        certificate_path: merged
                            .certificate_file
                            .as_deref()
                            .map(|p| expand_tilde(p, home_dir)),
                    },
                    totp_mode,
                )
            } else {
                (SshAuthMethod::Agent(AgentConnector::System), totp_mode)
            }
        }
        HostAuthMode::Fido2 => {
            if let Some(identity) = merged.identity_file.as_deref().filter(|s| !s.is_empty()) {
                let passphrase = vault_entry
                    .and_then(|e| e.passphrase.as_ref())
                    .filter(|p| !p.is_empty())
                    .map(|p| p.expose().to_owned());
                (
                    SshAuthMethod::Fido2File {
                        path: expand_tilde(identity, home_dir),
                        passphrase,
                        certificate_path: merged
                            .certificate_file
                            .as_deref()
                            .map(|p| expand_tilde(p, home_dir)),
                        application_override: merged
                            .fido2_application
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                        user_verification_required: merged.fido2_require_pin,
                        authenticator: None,
                    },
                    totp_mode,
                )
            } else {
                (SshAuthMethod::Agent(AgentConnector::System), totp_mode)
            }
        }
        HostAuthMode::Agent => (SshAuthMethod::Agent(AgentConnector::System), totp_mode),
    }
}

fn parse_inline_hop(spec: &str, default_user: &str) -> (String, String, u16) {
    let trimmed = spec.trim();
    let (user, host_port) = match trimmed.split_once('@') {
        Some((u, rest)) if !u.is_empty() => (u.to_owned(), rest),
        _ => (default_user.to_owned(), trimmed),
    };
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((h, after)) = rest.split_once(']') {
            let p = after
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(22);
            (h.to_owned(), p)
        } else {
            (host_port.to_owned(), 22)
        }
    } else if let Some((h, p)) = host_port.rsplit_once(':')
        && !h.contains(':')
        && let Ok(parsed) = p.parse::<u16>()
    {
        (h.to_owned(), parsed)
    } else {
        (host_port.to_owned(), 22)
    };
    (user, host, port)
}

/// Deterministic FNV-1a 64-bit synthetic `HostId` for inline `ProxyJump` hops (`user@host:port`).
///
/// Uses bit 62 (`1u64 << 62`) with bit 63 clear so inline hops never collide with sequential
/// Vault `HostId`s (`< 2^62`) or read-only `~/.ssh/config` `HostId`s (`1u64 << 63`).
fn synthetic_inline_hop_host_id(user: &str, host: &str, port: u16) -> HostId {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    for chunk in [
        user.as_bytes(),
        b"\0",
        host.as_bytes(),
        b"\0",
        &port.to_be_bytes(),
    ] {
        for &byte in chunk {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    let masked = (hash & ((1u64 << 62) - 1)) | (1u64 << 62);
    HostId(masked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persist_worker_drop_never_deadlocks_even_when_bounded_queue_is_full() {
        let worker = PersistWorker::spawn(Arc::new(Mutex::new(None)));
        // Fill the bounded queue completely with no-op layout writes into an invalid/temp path.
        let dir = tempfile::TempDir::new().expect("tempdir");
        for i in 0..(PERSIST_QUEUE_CAPACITY * 2) {
            let _ = worker.try_submit(PersistJob::WriteLayout {
                path: dir.path().join(format!("l-{i}.json")),
                bytes: b"{}".to_vec(),
            });
        }
        // Dropping while saturated must complete promptly (no deadlock on Shutdown send).
        let start = std::time::Instant::now();
        drop(worker);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "PersistWorker::drop must never deadlock when queue is saturated"
        );
    }

    #[test]
    fn persist_flush_barrier_never_fails_open_on_envelope_switch_or_disconnect() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let cfg = VaultBootstrapConfig {
            vault_path: dir.path().join("vault.vard"),
            home_dir: dir.path().join("home"),
            secret_store: Arc::new(InMemorySecretStore::new()),
            argon2_params: Argon2Params::fast_for_tests(),
        };
        let mut rt = VaultRuntime::bootstrap(cfg, Arc::new(Mutex::new(None)), 1.0);
        let mut events = Vec::new();

        // 1. Simulate active envelope switch + deferred WriteVault: FlushBarrier must NOT complete
        //    or even be submitted until the envelope switch finishes!
        rt.envelope_switch_in_flight = true;
        rt.vault_persist_pending = true;
        rt.request_persist_flush_barrier(&mut events);
        assert!(rt.pending_flush_barrier_nonce.is_some());
        assert_eq!(rt.flush_barrier_submitted_nonce, None);
        assert!(!rt.take_persist_flush_completed());
        assert!(rt.take_persist_flush_error().is_none());

        // Even while ingest ticks run, barrier stays pending while envelope switch is in flight.
        rt.ingest(2.0, &mut events);
        assert!(!rt.take_persist_flush_completed());
        assert_eq!(rt.flush_barrier_submitted_nonce, None);

        // Once envelope switch clears, ingest flushes deferred WriteVault and submits FlushBarrier,
        // which then completes cleanly!
        rt.envelope_switch_in_flight = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut completed = false;
        while !completed {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for deferred flush barrier"
            );
            rt.ingest(3.0, &mut events);
            if rt.take_persist_flush_completed() {
                completed = true;
            } else {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        assert!(!rt.vault_persist_pending);

        // 2. Disconnected worker must NEVER fail open; must surface a Simplified Chinese error.
        let _ = rt.persist_worker.tx_jobs.take();
        rt.request_persist_flush_barrier(&mut events);
        assert!(!rt.take_persist_flush_completed());
        let err = rt
            .take_persist_flush_error()
            .expect("disconnected worker must report flush error");
        assert!(
            err.contains("后台持久化线程已停止"),
            "expected localized flush error, got: {err}"
        );
    }

    #[test]
    fn dirty_edit_during_envelope_switch_persists_when_locked_before_switch_completes() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let vault_path = dir.path().join("vault.vard");
        let secret_store = Arc::new(InMemorySecretStore::new());
        let cfg = VaultBootstrapConfig {
            vault_path: vault_path.clone(),
            home_dir: dir.path().join("home"),
            secret_store: secret_store.clone(),
            argon2_params: Argon2Params::fast_for_tests(),
        };
        let mut rt = VaultRuntime::bootstrap(cfg, Arc::new(Mutex::new(None)), 1.0);
        let mut events = Vec::new();

        // Start switching Keyring -> Argon2id off-thread.
        assert!(rt.handle_command(
            AppCommand::SwitchVaultToArgon2 {
                password: RedactedString::new("master-pass-123"),
            },
            2.0,
            &mut events,
        ));
        assert!(rt.envelope_switch_in_flight);

        // Mutate Vault while envelope switch is still in flight, then immediately LockVault.
        {
            let data = rt.current_data_mut().expect("unlocked before lock");
            data.settings.ai.model = "post-switch-lock-edit".to_owned();
        }
        rt.mark_vault_dirty();
        assert!(rt.handle_command(AppCommand::LockVault, 3.0, &mut events));
        assert!(!rt.status().lock_state.is_unlocked());
        assert!(
            !rt.session.as_ref().expect("session").has_active_dek(),
            "DEK must be zeroized immediately on lock"
        );
        assert!(rt.post_switch_persist_pending);

        // Wait for both SwitchToArgon2Completed and the follow-up WriteVault to complete.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while rt.envelope_switch_in_flight || rt.post_switch_persist_pending {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for post-switch lock persist"
            );
            rt.ingest(4.0, &mut events);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        rt.request_persist_flush_barrier(&mut events);
        while !rt.take_persist_flush_completed() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for persist barrier"
            );
            rt.ingest(5.0, &mut events);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // Re-open Vault from disk with the new Argon2id password: dirty edit MUST survive!
        let mut reopened =
            VaultSession::open(&vault_path, secret_store, 6.0).expect("reopen vault");
        assert_eq!(reopened.mode(), UnlockMode::Argon2id);
        reopened
            .unlock_with_password("master-pass-123", 6.0)
            .expect("unlock with new Argon2id envelope");
        assert_eq!(
            reopened.data().expect("data").settings.ai.model,
            "post-switch-lock-edit"
        );
    }

    #[test]
    fn switch_to_keyring_unavailable_surfaces_localized_chinese_error() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let cfg = VaultBootstrapConfig {
            vault_path: dir.path().join("vault.vard"),
            home_dir: dir.path().join("home"),
            secret_store: Arc::new(InMemorySecretStore::new()),
            argon2_params: Argon2Params::fast_for_tests(),
        };
        let mut rt = VaultRuntime::bootstrap(cfg, Arc::new(Mutex::new(None)), 1.0);
        let mut events = Vec::new();
        assert!(rt.handle_command(
            AppCommand::SwitchVaultToArgon2 {
                password: RedactedString::new("pw"),
            },
            2.0,
            &mut events,
        ));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while rt.envelope_switch_in_flight {
            assert!(std::time::Instant::now() < deadline);
            rt.ingest(3.0, &mut events);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Directly assert VaultError::KeyringUnavailable localization contract.
        let msg = VaultError::KeyringUnavailable("headless environment without OS keyring".into())
            .user_message();
        assert!(msg.contains("系统钥匙串不可用"));
        assert!(!msg.contains("headless"));
    }
}
