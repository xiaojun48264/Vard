//! Desktop **Vault** runtime and non-blocking background persistence worker.
//!
//! Architecture invariants:
//! - Red Line #4: Rune GPU UI thread NEVER executes sync disk I/O; persistence jobs are dispatched
//!   non-blockingly via `try_send` to a dedicated background worker thread (`write temp + rename`,
//!   `0600` permissions).
//! - Red Line #7 & ADR-0002: `~/.ssh/config` is strictly read-only; managed export writes only
//!   `~/.ssh/config.d/vard.conf`.
//! - ADR-0005: Default OS Keyring unlock with `Argon2id` master-password & headless fallback.

use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use app_kernel::{
    AppCommand, AppEvent, HostSummary, PersistTarget, VaultLockState, VaultStatusProjection,
    VaultUnlockMode,
};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use parking_lot::Mutex;
use rune::Waker;
use vault_core::{
    Argon2Params, InMemorySecretStore, OsKeyringSecretStore, SecretStore, SshConfigImportResult,
    UnlockMode, VaultError, VaultHostEntry, VaultSession, atomic_write_private,
    export_managed_ssh_config_atomic, import_ssh_config_readonly, merge_vault_and_ssh_hosts,
};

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
            .or_else(|| std::env::var_os("USERPROFILE"))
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
    Shutdown,
}

enum PersistOutcome {
    LayoutSaved,
    VaultSaved,
    VardSshConfigSaved {
        include_configured: bool,
    },
    Failed {
        target: PersistTarget,
        reason: String,
    },
}

struct PersistWorker {
    tx_jobs: Sender<PersistJob>,
    rx_outcomes: Receiver<PersistOutcome>,
    handle: Option<JoinHandle<()>>,
}

impl PersistWorker {
    fn spawn(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let (tx_jobs, rx_jobs) = bounded::<PersistJob>(PERSIST_QUEUE_CAPACITY);
        let (tx_outcomes, rx_outcomes) = bounded::<PersistOutcome>(PERSIST_QUEUE_CAPACITY * 2);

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
                                    reason: err.to_string(),
                                },
                            }
                        }
                        PersistJob::WriteVault { path, bytes } => {
                            match atomic_write_private(&path, &bytes) {
                                Ok(()) => PersistOutcome::VaultSaved,
                                Err(err) => PersistOutcome::Failed {
                                    target: PersistTarget::Vault,
                                    reason: err.to_string(),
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
                                    reason: err.to_string(),
                                },
                            }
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
            tx_jobs,
            rx_outcomes,
            handle: Some(handle),
        }
    }

    fn try_submit(&self, job: PersistJob) -> Result<(), String> {
        self.tx_jobs.try_send(job).map_err(|err| match err {
            TrySendError::Full(_) => "persist queue full".to_owned(),
            TrySendError::Disconnected(_) => "persist worker stopped".to_owned(),
        })
    }
}

impl Drop for PersistWorker {
    fn drop(&mut self) {
        let _ = self.tx_jobs.try_send(PersistJob::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Owns the desktop **Vault** session, read-only `~/.ssh/config` cache, and async `PersistWorker`.
pub struct VaultRuntime {
    config: VaultBootstrapConfig,
    ephemeral: bool,
    session: Option<VaultSession>,
    lock_state: VaultLockState,
    ssh_import: SshConfigImportResult,
    last_error: Option<String>,
    vault_dirty: bool,
    vard_ssh_config_dirty: bool,
    pending_events: Vec<AppEvent>,
    persist_worker: PersistWorker,
}

impl VaultRuntime {
    /// Creates an in-memory unlocked runtime for lightweight default/headless tests without
    /// touching real OS Keyring or `~/.ssh/config`.
    pub fn new_ephemeral(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let config = VaultBootstrapConfig::ephemeral_in_memory();
        Self {
            config,
            ephemeral: true,
            session: None,
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            ssh_import: SshConfigImportResult::default(),
            last_error: None,
            vault_dirty: false,
            vard_ssh_config_dirty: false,
            pending_events: Vec::new(),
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
                Err(VaultError::KeyringUnavailable(reason)) => {
                    pending_events.push(AppEvent::VaultKeyringUnavailable {
                        reason: reason.clone(),
                    });
                    (
                        None,
                        VaultLockState::KeyringUnavailableFallbackRequired { reason },
                    )
                }
                Err(err) => {
                    last_error = Some(err.to_string());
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
                Err(VaultError::KeyringUnavailable(reason)) => {
                    pending_events.push(AppEvent::VaultKeyringUnavailable {
                        reason: reason.clone(),
                    });
                    (
                        None,
                        VaultLockState::KeyringUnavailableFallbackRequired { reason },
                    )
                }
                Err(err) => {
                    let reason = err.to_string();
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
            session,
            lock_state,
            ssh_import,
            last_error,
            vault_dirty: false,
            vard_ssh_config_dirty: false,
            pending_events,
            persist_worker: PersistWorker::spawn(waker_slot),
        }
    }

    pub fn status(&self) -> VaultStatusProjection {
        let (host_count, snippet_count, tunnel_count, managed_export_enabled) = self
            .session
            .as_ref()
            .and_then(|s| s.data().ok())
            .map(|d| {
                (
                    d.hosts.len(),
                    d.snippets.len(),
                    d.tunnels.len(),
                    d.settings.managed_ssh_config_export_enabled,
                )
            })
            .unwrap_or((0, 0, 0, false));

        VaultStatusProjection {
            lock_state: self.lock_state.clone(),
            host_count: host_count + self.ssh_import.hosts.len(),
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
            last_error: self.last_error.clone(),
        }
    }

    pub fn host_summaries(&self) -> Vec<HostSummary> {
        let vault_hosts: &[VaultHostEntry] = self
            .session
            .as_ref()
            .and_then(|s| s.data().ok())
            .map(|d| d.hosts.as_slice())
            .unwrap_or(&[]);
        merge_vault_and_ssh_hosts(vault_hosts, &self.ssh_import.hosts)
            .into_iter()
            .map(|m| m.to_summary())
            .collect()
    }

    pub fn has_active_dek(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(VaultSession::has_active_dek)
    }

    pub fn mark_vault_dirty(&mut self) {
        self.vault_dirty = true;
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

    /// Non-blocking `Ingest` step: drains background persist outcomes and evaluates auto-lock.
    pub fn ingest(&mut self, now_secs: f64, out_events: &mut Vec<AppEvent>) -> bool {
        let mut changed = false;

        if !self.pending_events.is_empty() {
            out_events.append(&mut self.pending_events);
            changed = true;
        }

        while let Ok(outcome) = self.persist_worker.rx_outcomes.try_recv() {
            changed = true;
            match outcome {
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
                PersistOutcome::Failed { target, reason } => {
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::PersistFailed { target, reason });
                }
            }
        }

        if let Some(session) = self.session.as_mut()
            && session.check_auto_lock(now_secs)
        {
            self.lock_state = VaultLockState::Locked {
                mode: map_unlock_mode(session.mode()),
            };
            out_events.push(AppEvent::VaultLocked { auto_locked: true });
            changed = true;
        }

        changed
    }

    /// Handles Vault lifecycle `AppCommand`s during `React`.
    pub fn handle_command(
        &mut self,
        cmd: AppCommand,
        now_secs: f64,
        out_events: &mut Vec<AppEvent>,
    ) -> bool {
        match cmd {
            AppCommand::UnlockVaultWithPassword { password } => {
                let Some(session) = self.session.as_mut() else {
                    let reason = "no initialized vault available to unlock".to_owned();
                    self.last_error = Some(reason.clone());
                    out_events.push(AppEvent::VaultUnlockFailed { reason });
                    return true;
                };
                match session.unlock_with_password(password.expose(), now_secs) {
                    Ok(()) => {
                        let mode = map_unlock_mode(session.mode());
                        self.lock_state = VaultLockState::Unlocked { mode };
                        self.last_error = None;
                        out_events.push(AppEvent::VaultUnlocked { mode });
                    }
                    Err(err) => {
                        let reason = err.to_string();
                        self.last_error = Some(reason.clone());
                        out_events.push(AppEvent::VaultUnlockFailed { reason });
                    }
                }
                true
            }
            AppCommand::InitializeVaultArgon2 { password } => {
                match VaultSession::init_argon2id(
                    &self.config.vault_path,
                    self.config.secret_store.clone(),
                    password.expose(),
                    self.config.argon2_params,
                    now_secs,
                ) {
                    Ok(session) => {
                        self.session = Some(session);
                        self.lock_state = VaultLockState::Unlocked {
                            mode: VaultUnlockMode::Argon2id,
                        };
                        self.last_error = None;
                        out_events.push(AppEvent::VaultUnlocked {
                            mode: VaultUnlockMode::Argon2id,
                        });
                    }
                    Err(err) => {
                        let reason = err.to_string();
                        self.last_error = Some(reason.clone());
                        out_events.push(AppEvent::VaultUnlockFailed { reason });
                    }
                }
                true
            }
            AppCommand::LockVault => {
                if let Some(session) = self.session.as_mut() {
                    session.lock();
                    self.lock_state = VaultLockState::Locked {
                        mode: map_unlock_mode(session.mode()),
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
                let Some(session) = self.session.as_mut() else {
                    return false;
                };
                match session.switch_to_argon2id(password.expose(), self.config.argon2_params) {
                    Ok(()) => {
                        self.lock_state = VaultLockState::Unlocked {
                            mode: VaultUnlockMode::Argon2id,
                        };
                        self.last_error = None;
                    }
                    Err(err) => {
                        self.last_error = Some(err.to_string());
                    }
                }
                true
            }
            AppCommand::SwitchVaultToKeyring => {
                let Some(session) = self.session.as_mut() else {
                    return false;
                };
                match session.switch_to_keyring() {
                    Ok(()) => {
                        self.lock_state = VaultLockState::Unlocked {
                            mode: VaultUnlockMode::Keyring,
                        };
                        self.last_error = None;
                    }
                    Err(VaultError::KeyringUnavailable(reason)) => {
                        self.last_error = Some(reason.clone());
                        out_events.push(AppEvent::VaultKeyringUnavailable { reason });
                    }
                    Err(err) => {
                        self.last_error = Some(err.to_string());
                    }
                }
                true
            }
            AppCommand::ReloadSshConfig => {
                if !self.ephemeral {
                    self.ssh_import = import_ssh_config_readonly(&self.config.home_dir);
                }
                true
            }
            AppCommand::ExportManagedSshConfig => {
                self.mark_vard_ssh_config_dirty();
                true
            }
            _ => false,
        }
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
                let Some(session) = self.session.as_mut() else {
                    return;
                };
                match session.snapshot_encrypted_bytes() {
                    Ok(bytes) => {
                        let path = session.path().to_path_buf();
                        if let Err(reason) = self
                            .persist_worker
                            .try_submit(PersistJob::WriteVault { path, bytes })
                        {
                            self.last_error = Some(reason.clone());
                            out_events.push(AppEvent::PersistFailed { target, reason });
                        }
                    }
                    Err(VaultError::Locked) => {}
                    Err(err) => {
                        let reason = err.to_string();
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
