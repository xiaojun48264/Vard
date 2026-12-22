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
    AppCommand, AppEvent, GroupId, HostDraft, HostGroupSummary, HostId, HostSummary, PersistTarget,
    VaultLockState, VaultStatusProjection, VaultUnlockMode,
};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use parking_lot::Mutex;
use rune::Waker;
use ssh_core::{
    AgentConnector, JumpHopConfig, SshAuthMethod, SshConnectConfig, TotpAuthMode, TotpConfig,
    TotpSecret,
};
use vault_core::{
    Argon2Params, HostGroup, InMemorySecretStore, MergedHost, OsKeyringSecretStore, SecretStore,
    SecretString, SshConfigImportResult, UnlockMode, VaultData, VaultError, VaultHostEntry,
    VaultSession, atomic_write_private, export_managed_ssh_config_atomic,
    import_ssh_config_readonly, merge_vault_and_ssh_hosts,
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
    ephemeral_data: VaultData,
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
            ephemeral_data: VaultData::default(),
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
            ephemeral_data: VaultData::default(),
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

    pub fn home_dir(&self) -> &Path {
        &self.config.home_dir
    }

    fn current_data(&self) -> Option<&VaultData> {
        if self.ephemeral {
            Some(&self.ephemeral_data)
        } else {
            self.session.as_ref().and_then(|s| s.data().ok())
        }
    }

    fn current_data_mut(&mut self) -> Result<&mut VaultData, String> {
        if self.ephemeral {
            Ok(&mut self.ephemeral_data)
        } else {
            self.session
                .as_mut()
                .ok_or_else(|| "vault is not initialized".to_owned())?
                .data_mut()
                .map_err(|err| err.to_string())
        }
    }

    pub fn status(&self) -> VaultStatusProjection {
        let (snippet_count, tunnel_count, managed_export_enabled) = self
            .current_data()
            .map(|d| {
                (
                    d.snippets.len(),
                    d.tunnels.len(),
                    d.settings.managed_ssh_config_export_enabled,
                )
            })
            .unwrap_or((0, 0, false));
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
            last_error: self.last_error.clone(),
        }
    }

    fn merged_hosts(&self) -> Vec<MergedHost> {
        let vault_hosts: &[VaultHostEntry] = self
            .current_data()
            .map(|d| d.hosts.as_slice())
            .unwrap_or(&[]);
        merge_vault_and_ssh_hosts(vault_hosts, &self.ssh_import.hosts)
    }

    pub fn host_summaries(&self) -> Vec<HostSummary> {
        self.merged_hosts()
            .into_iter()
            .map(|m| m.to_summary())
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
        let alias = draft.alias.trim().to_owned();
        if alias.is_empty() {
            return Err("Host alias cannot be empty".to_owned());
        }
        let data = self.current_data_mut()?;

        // Update by explicit Vault HostId, or by matching existing Vault alias (prevents duplicate overrides).
        let existing_idx = draft
            .host_id
            .and_then(|id| data.hosts.iter().position(|h| h.id == id))
            .or_else(|| data.hosts.iter().position(|h| h.alias == alias));

        if let Some(idx) = existing_idx {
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
            if draft.identity_file.is_some() {
                entry.identity_file = draft.identity_file;
            }
            if let Some(pw) = draft.password {
                entry.password = (!pw.is_empty()).then(|| SecretString::new(pw.expose()));
            }
            entry.export_to_ssh_config = draft.export_to_ssh_config;
            return Ok(entry.id);
        }

        let next_id = data
            .hosts
            .iter()
            .map(|h| h.id.0)
            .filter(|id| *id < (1u64 << 63))
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let id = HostId(next_id);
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
            identity_file: draft.identity_file,
            password: draft
                .password
                .filter(|pw| !pw.is_empty())
                .map(|pw| SecretString::new(pw.expose())),
            passphrase: None,
            totp_secret: None,
            forward_agent: None,
            export_to_ssh_config: draft.export_to_ssh_config,
        });
        Ok(id)
    }

    pub fn delete_host(&mut self, host_id: HostId) -> Result<bool, String> {
        let data = self.current_data_mut()?;
        let before = data.hosts.len();
        data.hosts.retain(|h| h.id != host_id);
        Ok(data.hosts.len() != before)
    }

    pub fn create_group(
        &mut self,
        name: String,
        parent_id: Option<GroupId>,
    ) -> Result<GroupId, String> {
        let trimmed = name.trim().to_owned();
        if trimmed.is_empty() {
            return Err("Group name cannot be empty".to_owned());
        }
        let data = self.current_data_mut()?;
        let next_id = data
            .groups
            .iter()
            .map(|g| g.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let id = GroupId(next_id);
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
        for group in &mut data.groups {
            if group.parent_id == Some(group_id) {
                group.parent_id = None;
            }
        }
        for host in &mut data.hosts {
            if host.group_id == Some(group_id) {
                host.group_id = None;
            }
        }
        Ok(true)
    }

    /// Resolves a merged **Host** (Vault + read-only `~/.ssh/config`) plus its Vault credentials
    /// and `Jump Chain` hops into a ready-to-dial [`SshLaunchConfig`] for `SessionPool`.
    pub fn resolve_host_launch(&self, host_id: HostId) -> Result<SshLaunchConfig, String> {
        let merged = self.merged_hosts();
        let target = merged
            .iter()
            .find(|h| h.host_id == host_id)
            .ok_or_else(|| format!("host {} not found in Vault or ~/.ssh/config", host_id.0))?;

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

        for (idx, hop_spec) in target.jump_chain.iter().enumerate() {
            let hop = if let Some(hop_merged) = merged_by_alias.get(hop_spec.as_str()) {
                let (hop_auth, hop_2fa) = resolve_auth_for_host(
                    hop_merged,
                    vault_by_alias.get(hop_merged.alias.as_str()).copied(),
                    &self.config.home_dir,
                );
                let mut h = JumpHopConfig::new(
                    hop_merged.host_id,
                    hop_merged.hostname.clone(),
                    hop_merged.port,
                    hop_merged
                        .user
                        .clone()
                        .unwrap_or_else(|| default_user.clone()),
                    hop_auth,
                );
                h.second_factor = hop_2fa;
                h.known_hosts_path = known_hosts_path.clone();
                h
            } else {
                let (hop_user, hop_host, hop_port) = parse_inline_hop(hop_spec, &default_user);
                let mut h = JumpHopConfig::new(
                    HostId((1u64 << 62) | (idx as u64 + 1)),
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

fn default_os_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_owned())
}

fn expand_tilde(path: &str, home_dir: &Path) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        home_dir.join(rest)
    } else {
        PathBuf::from(path)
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

    if let Some(password) = vault_entry
        .and_then(|e| e.password.as_ref())
        .filter(|p| !p.is_empty())
    {
        return (
            SshAuthMethod::Password(password.expose().to_owned()),
            totp_mode,
        );
    }

    if let Some(identity) = merged.identity_file.as_deref().filter(|s| !s.is_empty()) {
        let passphrase = vault_entry
            .and_then(|e| e.passphrase.as_ref())
            .filter(|p| !p.is_empty())
            .map(|p| p.expose().to_owned());
        return (
            SshAuthMethod::PrivateKeyFile {
                path: expand_tilde(identity, home_dir),
                passphrase,
            },
            totp_mode,
        );
    }

    if let Some(totp) = totp_mode {
        return (SshAuthMethod::Totp(totp), None);
    }

    (SshAuthMethod::Agent(AgentConnector::System), None)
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
