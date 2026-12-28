use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostExplorerHost, HostId, HostSummary, PaneId, PaneSummary,
    PersistTarget, PtySendResult, RedactedString, TabId, TerminalHost, VaultHost, VaultLockState,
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
                auto_lock_timeout_secs: None,
                sync_right_drawer_across_tabs: false,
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

impl HostExplorerHost for FakeVaultTickHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SftpHost for FakeVaultTickHost {
    fn drain_sftp_events(&mut self) -> Vec<app_kernel::SftpEvent> {
        Vec::new()
    }

    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_sftp_event(&mut self, event: AppEvent) {
        self.events.push(event);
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

impl app_kernel::TunnelHost for FakeVaultTickHost {
    fn drain_tunnel_events(&mut self) -> Vec<app_kernel::TunnelEvent> {
        Vec::new()
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        None
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SnippetsHost for FakeVaultTickHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        Vec::new()
    }

    fn snippet_focused_pane(&self) -> Option<PaneId> {
        Some(PaneId(1))
    }

    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_snippet_event(&mut self, event: AppEvent) {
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
            auth_mode: None,
            identity_file: Some("~/.ssh/prod_id".to_owned()),
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: Some(SecretString::new("TOP_SECRET_PASSWORD")),
            passphrase: None,
            totp_secret: Some(SecretString::new("SECRET_TOTP")),
            forward_agent: Some(false),
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: None,
            auto_record_session: None,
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

    // 2. Wrong password runs off UI thread -> returns immediately and reports error in Ingest.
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
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t_unlock = 1.15;
    while Instant::now() < deadline && state.vault_status.last_error.is_none() {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t_unlock,
                dark: true,
            },
        );
        t_unlock += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!state.vault_status.lock_state.is_unlocked());
    assert!(state.vault_status.last_error.is_some());

    // 3. Correct password runs off UI thread -> unlocks in Ingest and exposes merged Host summaries.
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
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t_unlock = 2.02;
    while Instant::now() < deadline && !state.vault_status.lock_state.is_unlocked() {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t_unlock,
                dark: true,
            },
        );
        t_unlock += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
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
    // Flush queued Rune key events so `on_key` submits `InitializeVaultArgon2` non-blockingly.
    rt.frame(0.05);

    // Wait for off-thread Argon2id initialization to complete and drain in Phase 1 Ingest.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 0.1;
    while Instant::now() < deadline && !rt.state.app_state.vault_status.lock_state.is_unlocked() {
        rt.state.step_tick_for_test(t);
        rt.frame(t);
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    rt.settle_all();
    rt.frame(t + 0.02);

    assert!(
        rt.state.app_state.vault_status.lock_state.is_unlocked(),
        "expected headless Argon2id fallback initialization to unlock desktop"
    );
    assert!(
        rt.presented(&feature_terminal_surface::pane_frame_key(PaneId(1)))
            .is_some(),
        "expected terminal workspace to render once Vault is unlocked; keys={:?}",
        rt.elements()
            .iter()
            .filter_map(|e| e.key.as_deref())
            .collect::<Vec<_>>()
    );
}

#[test]
fn lock_and_auto_lock_flush_dirty_vault_edits_inside_debounce_window_before_dropping_dek() {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());

    {
        let mut seed = VaultSession::init_argon2id(
            &vault_path,
            store.clone(),
            "flush-lock-pw",
            Argon2Params::fast_for_tests(),
            0.0,
        )
        .expect("init argon2");
        seed.data_mut().unwrap().settings.auto_lock_timeout_secs = Some(20);
        seed.save().expect("save");
    }

    let config = VaultBootstrapConfig {
        vault_path: vault_path.clone(),
        home_dir,
        secret_store: store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut state = AppState::new(PaneId(1));
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, config);

    // Unlock asynchronously via worker.
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.0,
            dark: true,
        },
    );
    state.push_input(TickInput::Command(AppCommand::UnlockVaultWithPassword {
        password: RedactedString::new("flush-lock-pw"),
    }));
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 0.1;
    while Instant::now() < deadline && !state.vault_status.lock_state.is_unlocked() {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(state.vault_status.lock_state.is_unlocked());

    // 1. Add a Host (marks vault_dirty), tick once inside 500ms debounce window, then IMMEDIATELY LockVault!
    host.upsert_host(app_kernel::HostDraft {
        host_id: None,
        alias: "saved-before-manual-lock".to_owned(),
        label: Some("Saved Before Manual Lock".to_owned()),
        hostname: "10.1.1.1".to_owned(),
        port: Some(22),
        user: Some("ops".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        tags: Vec::new(),
        jump_chain: None,
        auth_mode: app_kernel::HostAuthMode::Agent,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: None,
        passphrase: None,
        totp_secret: None,
        clear_totp_secret: false,
        forward_agent: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy_mode: app_kernel::HostProxyMode::Direct,
        proxy_host: None,
        proxy_port: None,
        proxy_username: None,
        proxy_password: None,
        clear_proxy_password: false,
        proxy_command: None,
    })
    .expect("upsert host 1");
    host.mark_vault_dirty();
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 1.0,
            dark: true,
        },
    );

    // Still inside the 500ms debounce window (t = 1.1) -> LockVault MUST flush encrypted bytes before dropping DEK!
    state.push_input(TickInput::Command(AppCommand::LockVault));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 1.1,
            dark: true,
        },
    );
    assert!(!host.vault_has_active_dek());

    let mut persisted = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut poll_t = 1.15;
    while Instant::now() < deadline && !persisted {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: poll_t,
                dark: true,
            },
        );
        if host
            .drain_events_for_test()
            .contains(&AppEvent::VaultPersisted)
        {
            persisted = true;
        }
        poll_t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(persisted, "LockVault must flush dirty edits to disk");

    // Reopen from disk to prove edit was NOT lost!
    let mut check = VaultSession::open(&vault_path, store.clone(), 2.0).expect("open");
    check
        .unlock_with_password("flush-lock-pw", 2.0)
        .expect("unlock");
    assert!(
        check
            .data()
            .unwrap()
            .hosts
            .iter()
            .any(|h| h.alias == "saved-before-manual-lock"),
        "edit made within 500ms debounce before LockVault must survive on disk"
    );
    drop(check);

    // 2. Re-unlock, make another edit inside debounce window, then trigger idle auto-lock!
    state.push_input(TickInput::Command(AppCommand::UnlockVaultWithPassword {
        password: RedactedString::new("flush-lock-pw"),
    }));
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t2 = 3.0;
    while Instant::now() < deadline && !state.vault_status.lock_state.is_unlocked() {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t2,
                dark: true,
            },
        );
        t2 += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(state.vault_status.lock_state.is_unlocked());
    let _ = host.drain_events_for_test();

    host.upsert_host(app_kernel::HostDraft {
        host_id: None,
        alias: "saved-before-auto-lock".to_owned(),
        label: Some("Saved Before Auto Lock".to_owned()),
        hostname: "10.2.2.2".to_owned(),
        port: Some(22),
        user: Some("ops".to_owned()),
        environment: Environment::Staging,
        group_id: None,
        tags: Vec::new(),
        jump_chain: None,
        auth_mode: app_kernel::HostAuthMode::Agent,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: None,
        passphrase: None,
        totp_secret: None,
        clear_totp_secret: false,
        forward_agent: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy_mode: app_kernel::HostProxyMode::Direct,
        proxy_host: None,
        proxy_port: None,
        proxy_username: None,
        proxy_password: None,
        clear_proxy_password: false,
        proxy_command: None,
    })
    .expect("upsert host 2");
    host.mark_vault_dirty();
    // Jump directly past auto-lock timeout (20s) without flushing the 500ms debounce first.
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 30.0,
            dark: true,
        },
    );
    assert!(!host.vault_has_active_dek());

    let mut auto_persisted = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut poll_t = 30.05;
    while Instant::now() < deadline && !auto_persisted {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: poll_t,
                dark: true,
            },
        );
        if host
            .drain_events_for_test()
            .contains(&AppEvent::VaultPersisted)
        {
            auto_persisted = true;
        }
        poll_t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(auto_persisted, "auto-lock must flush dirty edits to disk");

    let mut check2 = VaultSession::open(&vault_path, store, 31.0).expect("open");
    check2
        .unlock_with_password("flush-lock-pw", 31.0)
        .expect("unlock");
    assert!(
        check2
            .data()
            .unwrap()
            .hosts
            .iter()
            .any(|h| h.alias == "saved-before-auto-lock"),
        "edit made before auto-lock must survive on disk"
    );
}

#[test]
fn opt_in_managed_export_and_encrypted_backup_commands_execute_off_thread_without_modifying_ssh_config()
 {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create .ssh");
    let ssh_config_path = ssh_dir.join("config");
    let original_ssh = "# User config\nHost existing\n  HostName 10.0.0.1\n";
    std::fs::write(&ssh_config_path, original_ssh).expect("write ssh config");

    let vault_path = dir.path().join("vault.vard");
    let backup_path = dir.path().join("backup.vard");
    let store = Arc::new(InMemorySecretStore::new());
    let config = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store: store,
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut state = AppState::new(PaneId(1));
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, config);
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.0,
            dark: true,
        },
    );
    assert!(!state.vault_status.managed_export_enabled);

    // Add a host and opt-in to managed `vard.conf` export via AppCommand.
    host.upsert_host(app_kernel::HostDraft {
        host_id: None,
        alias: "optin-prod".to_owned(),
        label: Some("Opt-In Prod".to_owned()),
        hostname: "10.99.0.1".to_owned(),
        port: Some(2222),
        user: Some("ops".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        tags: Vec::new(),
        jump_chain: None,
        auth_mode: app_kernel::HostAuthMode::Password,
        identity_file: Some("~/.ssh/id_prod".to_owned()),
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: Some(RedactedString::new("super-secret-pw")),
        passphrase: None,
        totp_secret: None,
        clear_totp_secret: false,
        forward_agent: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy_mode: app_kernel::HostProxyMode::Direct,
        proxy_host: None,
        proxy_port: None,
        proxy_username: None,
        proxy_password: None,
        clear_proxy_password: false,
        proxy_command: None,
    })
    .expect("upsert");

    state.push_input(TickInput::Command(AppCommand::SetManagedSshConfigExport {
        enabled: true,
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.1,
            dark: true,
        },
    );
    assert!(state.vault_status.managed_export_enabled);
    assert!(!state.vault_status.managed_include_configured);

    // Advance past 500ms debounce and wait for async VardSshConfigPersisted.
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.7,
            dark: true,
        },
    );
    let mut saw_export = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 0.75;
    while Instant::now() < deadline && !saw_export {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        for ev in host.drain_events_for_test() {
            if matches!(
                ev,
                AppEvent::VardSshConfigPersisted {
                    include_configured: false
                }
            ) {
                saw_export = true;
            }
        }
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_export, "expected async VardSshConfigPersisted");
    let vard_conf = std::fs::read_to_string(ssh_dir.join("config.d").join("vard.conf"))
        .expect("read vard.conf");
    assert!(vard_conf.contains("Host optin-prod"));
    assert!(!vard_conf.contains("super-secret-pw"));
    assert_eq!(
        std::fs::read_to_string(&ssh_config_path).expect("read ssh config"),
        original_ssh,
        "~/.ssh/config must NEVER be modified"
    );

    // Export encrypted backup off UI thread, delete host, then import encrypted backup off UI thread.
    state.push_input(TickInput::Command(AppCommand::ExportEncryptedBackup {
        path: backup_path.to_string_lossy().into_owned(),
        password: RedactedString::new("backup-pw-42"),
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 1.0,
            dark: true,
        },
    );
    let mut exported = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 1.05;
    while Instant::now() < deadline && !exported {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        if host
            .drain_events_for_test()
            .iter()
            .any(|e| matches!(e, AppEvent::VaultBackupExported { .. }))
        {
            exported = true;
        }
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(exported, "expected async VaultBackupExported");
    let backup_raw = std::fs::read_to_string(&backup_path).expect("read backup");
    assert!(!backup_raw.contains("super-secret-pw"));

    // Delete the Vault host, then restore via async ImportEncryptedBackup.
    let target_id = host
        .host_summaries()
        .into_iter()
        .find(|h| h.alias == "optin-prod")
        .unwrap()
        .host_id;
    assert!(host.delete_host(target_id).expect("delete"));
    assert!(
        !host
            .host_summaries()
            .iter()
            .any(|h| h.alias == "optin-prod")
    );

    state.push_input(TickInput::Command(AppCommand::ImportEncryptedBackup {
        path: backup_path.to_string_lossy().into_owned(),
        password: RedactedString::new("backup-pw-42"),
        mode: app_kernel::BackupImportMode::Replace,
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.0,
            dark: true,
        },
    );
    let mut imported = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 2.05;
    while Instant::now() < deadline && !imported {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        if host
            .drain_events_for_test()
            .iter()
            .any(|e| matches!(e, AppEvent::VaultBackupImported { host_count: 1 }))
        {
            imported = true;
        }
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(imported, "expected async VaultBackupImported");
    assert!(
        host.host_summaries()
            .iter()
            .any(|h| h.alias == "optin-prod")
    );
}

#[test]
fn off_thread_envelope_switch_flushes_dirty_edits_and_reload_ssh_config_completes_in_ingest() {
    let dir = TempDir::new().expect("tempdir");
    let home_dir = dir.path().join("home");
    let ssh_dir = home_dir.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create .ssh");
    let ssh_config_path = ssh_dir.join("config");
    std::fs::write(&ssh_config_path, "Host initial-ssh\n  HostName 10.0.0.1\n")
        .expect("write initial ssh config");

    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());
    let config = VaultBootstrapConfig {
        vault_path: vault_path.clone(),
        home_dir,
        secret_store: store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut state = AppState::new(PaneId(1));
    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, config);
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.0,
            dark: true,
        },
    );
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Keyring
        }
    );

    // 1. Mutate Vault inside 500ms debounce window (no save yet!), then SwitchVaultToArgon2 off-thread!
    host.upsert_host(app_kernel::HostDraft {
        host_id: None,
        alias: "dirty-before-switch".to_owned(),
        label: None,
        hostname: "10.33.0.1".to_owned(),
        port: Some(22),
        user: Some("ops".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        tags: Vec::new(),
        jump_chain: None,
        auth_mode: app_kernel::HostAuthMode::Agent,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: None,
        passphrase: None,
        totp_secret: None,
        clear_totp_secret: false,
        forward_agent: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy_mode: app_kernel::HostProxyMode::Direct,
        proxy_host: None,
        proxy_port: None,
        proxy_username: None,
        proxy_password: None,
        clear_proxy_password: false,
        proxy_command: None,
    })
    .expect("upsert");
    host.mark_vault_dirty();
    state.push_input(TickInput::Command(AppCommand::SwitchVaultToArgon2 {
        password: RedactedString::new("switched-pw-99"),
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.1,
            dark: true,
        },
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 0.15;
    while Instant::now() < deadline
        && state.vault_status.lock_state
            != (VaultLockState::Unlocked {
                mode: VaultUnlockMode::Argon2id,
            })
    {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Argon2id
        }
    );

    // Reopen from disk to prove the dirty edit was encrypted and persisted during envelope switch!
    let mut check = VaultSession::open(&vault_path, store.clone(), 1.0).expect("open argon2");
    check
        .unlock_with_password("switched-pw-99", 1.0)
        .expect("unlock switched");
    assert!(
        check
            .data()
            .unwrap()
            .hosts
            .iter()
            .any(|h| h.alias == "dirty-before-switch"),
        "off-thread SwitchVaultToArgon2 must flush dirty in-memory VaultData before writing file"
    );
    drop(check);

    // 2. Switch back to Keyring off-thread.
    state.push_input(TickInput::Command(AppCommand::SwitchVaultToKeyring));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 2.0,
            dark: true,
        },
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 2.05;
    while Instant::now() < deadline
        && state.vault_status.lock_state
            != (VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            })
    {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        state.vault_status.lock_state,
        VaultLockState::Unlocked {
            mode: VaultUnlockMode::Keyring
        }
    );

    // 3. Externally edit ~/.ssh/config and trigger off-thread ReloadSshConfig -> reflected in Ingest!
    std::fs::write(
        &ssh_config_path,
        "Host initial-ssh\n  HostName 10.0.0.1\n\nHost external-added\n  HostName 10.0.0.2\n",
    )
    .expect("update ssh config");
    state.push_input(TickInput::Command(AppCommand::ReloadSshConfig));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 3.0,
            dark: true,
        },
    );
    let mut reloaded = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 3.05;
    while Instant::now() < deadline && !reloaded {
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: t,
                dark: true,
            },
        );
        if host
            .drain_events_for_test()
            .iter()
            .any(|e| matches!(e, AppEvent::SshConfigReloaded { host_count: 2 }))
        {
            reloaded = true;
        }
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(reloaded, "expected off-thread SshConfigReloaded event");
    assert!(
        host.host_summaries()
            .iter()
            .any(|h| h.alias == "external-added")
    );
}
