use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, HostSummary, PaneId, PaneSummary, PersistTarget,
    PtySendResult, RedactedString, TabId, TerminalHost, VaultHost, VaultLockState,
    VaultStatusProjection, VaultUnlockMode, WorkspaceHost, WorkspaceSummary,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;
use vard_desktop::tick::{FrameCtx, TickHost, TickInput, run_tick};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{AppState, DesktopApp, DesktopHost, on_key, view};
use vault_core::{Argon2Params, InMemorySecretStore, SecretString, VaultHostEntry, VaultSession};
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeVaultTickHost {
    pane_id: PaneId,
    summary: PaneSummary,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    sent_pty: Vec<PtyOutbound>,
    layout_dirty: bool,
    vault_dirty: bool,
    vard_ssh_config_dirty: bool,
    persisted_targets: Vec<PersistTarget>,
    vault_status: VaultStatusProjection,
    auto_lock_at: Option<f64>,
    handled_vault_commands: Vec<AppCommand>,
}

impl FakeVaultTickHost {
    fn new(pane_id: PaneId, lock_state: VaultLockState) -> Self {
        Self {
            pane_id,
            summary: PaneSummary {
                pane_id,
                tab_id: TabId(1),
                host_id: HostId(1),
                host_label: "fake".to_owned(),
                environment: Environment::Dev,
                title: "shell".to_owned(),
                cwd: None,
                connected: true,
            },
            commands: VecDeque::new(),
            events: Vec::new(),
            sent_pty: Vec::new(),
            layout_dirty: false,
            vault_dirty: false,
            vard_ssh_config_dirty: false,
            persisted_targets: Vec::new(),
            vault_status: VaultStatusProjection {
                lock_state,
                host_count: 0,
                snippet_count: 0,
                tunnel_count: 0,
                ssh_config_diagnostics: Vec::new(),
                managed_export_enabled: true,
                managed_include_configured: false,
                last_error: None,
            },
            auto_lock_at: None,
            handled_vault_commands: Vec::new(),
        }
    }
}

impl TerminalHost for FakeVaultTickHost {
    fn take_dirty_snapshot(&mut self, _pane_id: PaneId) -> Option<RenderSnapshot> {
        None
    }
    fn drain_vt_events(&mut self, _pane_id: PaneId) -> Vec<VtEffectEvent> {
        Vec::new()
    }
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl WorkspaceHost for FakeVaultTickHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: TabId(1),
            focused_pane_id: Some(self.pane_id),
        }
    }
    fn focused_pane(&self) -> Option<PaneId> {
        Some(self.pane_id)
    }
    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        (pane_id == self.pane_id).then(|| self.summary.clone())
    }
    fn set_focused_pane(&mut self, _pane_id: PaneId) {}
    fn update_pane_title(&mut self, _pane_id: PaneId, _title: String) {}
    fn update_pane_cwd(&mut self, _pane_id: PaneId, _cwd: String) {}
    fn mark_layout_dirty(&mut self) {
        self.layout_dirty = true;
    }
}

impl VaultHost for FakeVaultTickHost {
    fn vault_status(&self) -> VaultStatusProjection {
        self.vault_status.clone()
    }
    fn host_summaries(&self) -> Vec<HostSummary> {
        Vec::new()
    }
    fn mark_vault_dirty(&mut self) {
        self.vault_dirty = true;
    }
    fn mark_vard_ssh_config_dirty(&mut self) {
        self.vard_ssh_config_dirty = true;
    }
}

impl app_kernel::MetricsHost for FakeVaultTickHost {
    fn drain_metrics_samples(&mut self) -> Vec<app_kernel::MetricsSample> {
        Vec::new()
    }
    fn focused_metrics_target(&self) -> Option<app_kernel::MetricsTarget> {
        None
    }
    fn queue_metrics_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_metrics_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeVaultTickHost {
    fn send_vt_control(&mut self, _pane_id: PaneId, _ctrl: VtControl) -> bool {
        true
    }
    fn try_send_pty(&mut self, _pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        self.sent_pty.push(outbound);
        PtySendResult::Sent
    }
    fn request_copy_selection(&mut self, _pane_id: PaneId, _start: GridPos, _end: GridPos) -> bool {
        false
    }
    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        Vec::new()
    }
    fn pop_command(&mut self) -> Option<AppCommand> {
        self.commands.pop_front()
    }
    fn take_layout_dirty(&mut self) -> bool {
        std::mem::take(&mut self.layout_dirty)
    }
    fn take_vault_dirty(&mut self) -> bool {
        std::mem::take(&mut self.vault_dirty)
    }
    fn take_vard_ssh_config_dirty(&mut self) -> bool {
        std::mem::take(&mut self.vard_ssh_config_dirty)
    }
    fn schedule_async_persist(&mut self) {
        self.persisted_targets.push(PersistTarget::Layout);
    }
    fn schedule_async_persist_target(&mut self, target: PersistTarget) {
        self.persisted_targets.push(target);
    }
    fn ingest_vault(&mut self, now_secs: f64) -> bool {
        if let Some(deadline) = self.auto_lock_at
            && now_secs >= deadline
            && self.vault_status.lock_state.is_unlocked()
        {
            self.vault_status.lock_state = VaultLockState::Locked {
                mode: VaultUnlockMode::Argon2id,
            };
            self.events
                .push(AppEvent::VaultLocked { auto_locked: true });
            return true;
        }
        false
    }
    fn handle_vault_command(&mut self, cmd: AppCommand, _now_secs: f64) -> bool {
        match &cmd {
            AppCommand::UnlockVaultWithPassword { password }
                if password.expose() == "open-sesame" =>
            {
                self.vault_status.lock_state = VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Argon2id,
                };
                self.events.push(AppEvent::VaultUnlocked {
                    mode: VaultUnlockMode::Argon2id,
                });
            }
            AppCommand::InitializeVaultArgon2 { .. } => {
                self.vault_status.lock_state = VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Argon2id,
                };
                self.events.push(AppEvent::VaultUnlocked {
                    mode: VaultUnlockMode::Argon2id,
                });
            }
            AppCommand::LockVault => {
                self.vault_status.lock_state = VaultLockState::Locked {
                    mode: VaultUnlockMode::Argon2id,
                };
                self.events
                    .push(AppEvent::VaultLocked { auto_locked: false });
            }
            _ => {}
        }
        self.handled_vault_commands.push(cmd);
        true
    }
}

#[test]
fn persist_phase_debounces_vault_dirty_and_vard_ssh_config_dirty_by_500ms() {
    let pane = PaneId(1);
    let mut state = AppState::new(pane);
    let mut host = FakeVaultTickHost::new(
        pane,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Keyring,
        },
    );

    // Dirty vault at t=0.10, dirty vard_ssh_config at t=0.20.
    host.mark_vault_dirty();
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.10,
            dark: true,
        },
    );
    assert!(host.persisted_targets.is_empty());

    host.mark_vard_ssh_config_dirty();
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.20,
            dark: true,
        },
    );
    assert!(host.persisted_targets.is_empty());

    // Re-dirty vault at t=0.45 -> resets vault debounce window to t=0.95, while vard_ssh_config flushes at t=0.70!
    host.mark_vault_dirty();
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.45,
            dark: true,
        },
    );
    assert!(host.persisted_targets.is_empty());

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.72,
            dark: true,
        },
    );
    assert_eq!(
        host.persisted_targets,
        vec![PersistTarget::VardSshConfig],
        "vard_ssh_config_dirty should flush after 500ms while reset vault_dirty waits"
    );

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.96,
            dark: true,
        },
    );
    assert_eq!(
        host.persisted_targets,
        vec![PersistTarget::VardSshConfig, PersistTarget::Vault],
        "vault_dirty should flush 500ms after its last dirty signal"
    );
}

#[test]
fn locked_vault_captures_unlock_password_without_leaking_keystrokes_to_pty() {
    let pane = PaneId(1);
    let mut state = AppState::new(pane);
    let mut host = FakeVaultTickHost::new(
        pane,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Argon2id,
        },
    );

    // Sync initial locked state in Ingest.
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.0,
            dark: true,
        },
    );
    assert!(!state.vault_status.lock_state.is_unlocked());

    // Type prefix, paste middle, and IME-commit suffix + Enter while Vault is locked.
    for ch in "open".chars() {
        state.push_input(TickInput::Key {
            key: TerminalKey::Text(ch.to_string()),
            mods: TerminalModifiers::NONE,
        });
    }
    state.push_input(TickInput::Paste("-ses\n".to_owned()));
    state.push_input(TickInput::ImePreedit {
        text: "ame".to_owned(),
        cursor_range: Some((0, 3)),
    });
    state.push_input(TickInput::ImeCommit("ame".to_owned()));
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.1,
            dark: true,
        },
    );

    assert!(
        host.sent_pty.is_empty(),
        "keystrokes, pastes, and IME commits while Vault is locked must NEVER leak to remote PTY"
    );
    assert!(
        state.terminal(pane).unwrap().ime_preedit().is_none(),
        "IME preedit while Vault is locked must not leak to terminal surface"
    );
    assert!(
        state.vault_status.lock_state.is_unlocked(),
        "submitting valid master password must unlock Vault"
    );
    assert!(
        state.vault_password_input.is_empty(),
        "password input buffer must be cleared immediately after submission"
    );
    assert!(
        host.handled_vault_commands
            .contains(&AppCommand::UnlockVaultWithPassword {
                password: RedactedString::new("open-sesame"),
            })
    );
}

#[test]
fn desktop_host_async_atomic_persist_and_unlock_lock_lifecycle_end_to_end() {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create .ssh");

    let original_ssh_config =
        "# Keep untouched\nHost imported-dev\n    HostName 10.1.2.3\n    User dev\n";
    let ssh_config_path = ssh_dir.join("config");
    std::fs::write(&ssh_config_path, original_ssh_config).expect("write ssh config");
    let original_ssh_bytes = std::fs::read(&ssh_config_path).expect("read original");

    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());

    // Pre-create an Argon2id-locked Vault on disk so DesktopHost boots in Locked state.
    {
        let mut seed = VaultSession::init_argon2id(
            &vault_path,
            store.clone(),
            "desktop-master-pw",
            Argon2Params::fast_for_tests(),
            0.0,
        )
        .expect("seed argon2 vault");
        let data = seed.data_mut().unwrap();
        data.settings.auto_lock_timeout_secs = Some(30);
        data.settings.managed_ssh_config_export_enabled = true;
        data.hosts.push(VaultHostEntry {
            id: HostId(7),
            alias: "prod-core".to_owned(),
            label: Some("Prod Core".to_owned()),
            hostname: "10.50.0.1".to_owned(),
            port: Some(2222),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec!["prod".to_owned()],
            jump_chain: Some(vec!["bastion".to_owned()]),
            identity_file: Some("~/.ssh/prod_id".to_owned()),
            password: Some(SecretString::new("TOP_SECRET_PASSWORD")),
            passphrase: None,
            totp_secret: Some(SecretString::new("SECRET_TOTP")),
            forward_agent: Some(false),
            export_to_ssh_config: true,
        });
        seed.save().expect("save seed");
    }

    let config = VaultBootstrapConfig {
        vault_path: vault_path.clone(),
        home_dir: home_dir.clone(),
        secret_store: store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let mut state = AppState::new(PaneId(1));
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, config);

    // 1. Boots locked (Argon2id mode), still imports read-only ~/.ssh/config safely.
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 1.0,
            dark: true,
        },
    );
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Argon2id
        }
    );

    // 2. Wrong password keeps Vault locked and records error.
    state.push_input(TickInput::Command(AppCommand::UnlockVaultWithPassword {
        password: RedactedString::new("wrong-pw"),
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 1.1,
            dark: true,
        },
    );
    assert!(!state.vault_status.lock_state.is_unlocked());
    assert!(state.vault_status.last_error.is_some());

    // 3. Correct password unlocks Vault and exposes merged Vault + ~/.ssh/config Host summaries.
    state.push_input(TickInput::Command(AppCommand::UnlockVaultWithPassword {
        password: RedactedString::new("desktop-master-pw"),
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.0,
            dark: true,
        },
    );
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Argon2id
        }
    );
    let summaries = host.host_summaries();
    assert!(summaries.iter().any(|h| h.alias == "prod-core"));
    assert!(summaries.iter().any(|h| h.alias == "imported-dev"));

    // 4. Mark vault_dirty + vard_ssh_config_dirty and drive past 500ms debounce to trigger
    //    background async atomic persistence off the UI thread.
    host.mark_vault_dirty();
    host.mark_vard_ssh_config_dirty();
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.1,
            dark: true,
        },
    );
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.7,
            dark: true,
        },
    );

    // Poll Ingest until background worker completes both atomic writes.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_vault_persisted = false;
    let mut saw_ssh_persisted = false;
    let mut t = 2.8;
    while Instant::now() < deadline && !(saw_vault_persisted && saw_ssh_persisted) {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        for ev in host.drain_events_for_test() {
            match ev {
                AppEvent::VaultPersisted => saw_vault_persisted = true,
                AppEvent::VardSshConfigPersisted { .. } => saw_ssh_persisted = true,
                _ => {}
            }
        }
        t += 0.05;
        std::thread::sleep(Duration::from_millis(10));
    }

    assert!(saw_vault_persisted, "expected async VaultPersisted event");
    assert!(
        saw_ssh_persisted,
        "expected async VardSshConfigPersisted event"
    );

    // Verify vard.conf was written atomically without secrets and ~/.ssh/config is byte-identical.
    let vard_conf_path = ssh_dir.join("config.d").join("vard.conf");
    assert!(vard_conf_path.exists());
    let vard_conf = std::fs::read_to_string(&vard_conf_path).expect("read vard.conf");
    assert!(vard_conf.contains("Host prod-core"));
    assert!(!vard_conf.contains("TOP_SECRET_PASSWORD"));
    assert!(!vard_conf.contains("SECRET_TOTP"));
    assert_eq!(
        std::fs::read(&ssh_config_path).expect("read ssh config"),
        original_ssh_bytes,
        "original ~/.ssh/config must stay byte-for-byte identical"
    );

    // 5. Auto-lock triggers deterministically after idle timeout (30s) and clears DEK.
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 35.0,
            dark: true,
        },
    );
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Locked {
            mode: VaultUnlockMode::Argon2id
        }
    );
    assert!(!host.vault_has_active_dek());
}

#[test]
fn headless_locked_vault_screen_renders_and_unlocks_into_terminal_workspace() {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::unavailable("headless CI"));

    let config = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store: store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 960.0;
    let win_h = 620.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);

    rt.state.step_tick_for_test(0.0);
    rt.frame(0.0);

    // Headless unavailable keyring boots into Argon2id fallback lock screen cleanly within bounds.
    let rect = rt
        .presented("vault-lock-screen")
        .expect("expected vault-lock-screen when keyring is unavailable")
        .0;
    let [x, y, w, h] = rect;
    assert!(x >= -0.5 && y >= -0.5 && x + w <= win_w + 0.5 && y + h <= win_h + 0.5);
    assert!(w > 0.0 && h > 0.0);

    // Type a new Argon2id master password and press Enter to initialize & unlock.
    for ch in "new-headless-pw".chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
    }
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });

    rt.state.step_tick_for_test(0.1);
    rt.frame(0.1);

    assert!(
        rt.state.app_state.vault_status.lock_state.is_unlocked(),
        "expected headless Argon2id fallback initialization to unlock desktop"
    );
    assert!(
        rt.presented(&feature_terminal_surface::pane_frame_key(PaneId(1)))
            .is_some(),
        "expected terminal workspace to render once Vault is unlocked"
    );
}
