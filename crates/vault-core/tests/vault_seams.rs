use std::sync::Arc;

use app_kernel::{Environment, HostId};
use tempfile::TempDir;
use vault_core::{
    Argon2Params, DEFAULT_KEYRING_ACCOUNT, DEFAULT_KEYRING_SERVICE, GroupId, HostGroup,
    InMemorySecretStore, SecretStore, SecretStoreError, SecretString, SnippetId, SnippetRecord,
    TunnelId, TunnelKind, TunnelRecord, UnlockMode, VaultError, VaultHostEntry, VaultSession,
};

fn sample_host() -> VaultHostEntry {
    VaultHostEntry {
        id: HostId(1),
        alias: "prod-web-01".to_owned(),
        label: Some("Production Web 01".to_owned()),
        hostname: "10.20.30.40".to_owned(),
        port: Some(2222),
        user: Some("deploy".to_owned()),
        environment: Environment::Prod,
        group_id: Some(GroupId(10)),
        tags: vec!["web".to_owned(), "critical".to_owned()],
        jump_chain: Some(vec!["bastion-eu".to_owned(), "jump-internal".to_owned()]),
        auth_mode: None,
        identity_file: Some("~/.ssh/prod_ed25519".to_owned()),
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: Some(SecretString::new("super-secret-prod-password")),
        passphrase: Some(SecretString::new("key-passphrase-999")),
        totp_secret: Some(SecretString::new("JBSWY3DPEHPK3PXP")),
        forward_agent: Some(false),
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: None,
        auto_record_session: None,
    }
}

#[test]
fn keyring_default_unlock_round_trips_encrypted_vault_without_plaintext_leak() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());

    let mut session = VaultSession::init_default(&vault_path, store.clone(), 1.0)
        .expect("default keyring init should succeed");
    assert_eq!(session.mode(), UnlockMode::Keyring);
    assert!(session.is_unlocked());

    {
        let data = session.data_mut().expect("unlocked data_mut");
        data.groups.push(HostGroup {
            id: GroupId(10),
            name: "Production".to_owned(),
            parent_id: None,
        });
        data.hosts.push(sample_host());
        data.snippets.push(SnippetRecord {
            id: SnippetId(1),
            name: "Tail Nginx".to_owned(),
            body: "tail -n {{lines}} /var/log/nginx/error.log".to_owned(),
            tags: vec!["logs".to_owned()],
            group_id: Some(GroupId(10)),
        });
        data.tunnels.push(TunnelRecord {
            id: TunnelId(1),
            host_id: HostId(1),
            name: "PG Local".to_owned(),
            kind: TunnelKind::Local {
                bind_addr: "127.0.0.1".to_owned(),
                bind_port: 15432,
                target_host: "127.0.0.1".to_owned(),
                target_port: 5432,
            },
            auto_start: true,
        });
    }

    session.save().expect("atomic vault save should succeed");
    assert!(vault_path.exists(), "vault file must exist after save");

    // Verify zero plaintext leakage of secrets or payload on disk.
    let raw_disk = std::fs::read_to_string(&vault_path).expect("read vault file");
    for secret in [
        "super-secret-prod-password",
        "key-passphrase-999",
        "JBSWY3DPEHPK3PXP",
        "10.20.30.40",
        "tail -n {{lines}}",
    ] {
        assert!(
            !raw_disk.contains(secret),
            "on-disk vault file must never contain plaintext `{secret}`"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&vault_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "vault file must enforce 0600 permissions");
    }

    drop(session);

    // Reload from disk seamlessly via OS Keyring adapter without any master password prompt.
    let reloaded = VaultSession::open(&vault_path, store, 2.0).expect("open vault");
    assert_eq!(reloaded.mode(), UnlockMode::Keyring);
    assert!(reloaded.is_unlocked());

    let data = reloaded.data().expect("reloaded data");
    assert_eq!(data.groups.len(), 1);
    assert_eq!(data.groups[0].name, "Production");
    assert_eq!(data.hosts.len(), 1);
    let host = &data.hosts[0];
    assert_eq!(host.alias, "prod-web-01");
    assert_eq!(host.environment, Environment::Prod);
    assert_eq!(
        host.jump_chain.as_deref(),
        Some(&["bastion-eu".to_owned(), "jump-internal".to_owned()][..])
    );
    assert_eq!(
        host.password.as_ref().map(SecretString::expose),
        Some("super-secret-prod-password")
    );
    assert_eq!(
        host.passphrase.as_ref().map(SecretString::expose),
        Some("key-passphrase-999")
    );
    assert_eq!(
        host.totp_secret.as_ref().map(SecretString::expose),
        Some("JBSWY3DPEHPK3PXP")
    );
    assert_eq!(data.snippets.len(), 1);
    assert_eq!(
        data.snippets[0].body,
        "tail -n {{lines}} /var/log/nginx/error.log"
    );
    assert_eq!(data.tunnels.len(), 1);
    assert!(matches!(
        data.tunnels[0].kind,
        TunnelKind::Local {
            bind_port: 15432,
            target_port: 5432,
            ..
        }
    ));

    // Debug output of SecretString must redact secrets.
    let dbg_str = format!("{host:?}");
    assert!(!dbg_str.contains("super-secret-prod-password"));
    assert!(!dbg_str.contains("JBSWY3DPEHPK3PXP"));

    // Keep imports used across slices.
    let _ = (Argon2Params::fast_for_tests(), VaultError::Locked);
}

#[test]
fn envelope_mode_switches_keyring_and_argon2id_header_only_and_rejects_wrong_password() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());

    let mut session =
        VaultSession::init_default(&vault_path, store.clone(), 0.0).expect("init keyring");
    session.data_mut().unwrap().hosts.push(sample_host());
    session.save().expect("save");

    let (nonce_before, ciphertext_before) = {
        let (n, c) = session.encrypted_payload_parts();
        (n.to_owned(), c.to_owned())
    };

    // Switch Keyring -> Argon2id: ONLY envelope header is rewritten, ciphertext stays identical.
    session
        .switch_to_argon2id(
            "Correct-Horse-Battery-Staple!",
            Argon2Params::fast_for_tests(),
        )
        .expect("switch to argon2id");
    assert_eq!(session.mode(), UnlockMode::Argon2id);
    assert_eq!(
        session.encrypted_payload_parts(),
        (nonce_before.as_str(), ciphertext_before.as_str()),
        "switching envelope mode must NOT re-encrypt payload records"
    );

    let disk_bytes_after_switch = std::fs::read(&vault_path).expect("read disk");
    drop(session);

    // Re-open in Argon2id mode starts locked.
    let mut locked = VaultSession::open(&vault_path, store.clone(), 10.0).expect("open argon2id");
    assert_eq!(locked.mode(), UnlockMode::Argon2id);
    assert!(!locked.is_unlocked());
    assert!(!locked.has_active_dek());
    assert!(matches!(locked.data(), Err(VaultError::Locked)));

    // Wrong master password rejects decryption and NEVER modifies on-disk file bytes.
    let err = locked
        .unlock_with_password("wrong-password", 11.0)
        .expect_err("wrong password must fail");
    assert!(matches!(err, VaultError::InvalidPassword));
    assert!(!locked.is_unlocked());
    assert_eq!(
        std::fs::read(&vault_path).expect("read disk after failed unlock"),
        disk_bytes_after_switch,
        "failed unlock must never corrupt or modify disk file"
    );

    // Correct password unlocks with lossless data.
    locked
        .unlock_with_password("Correct-Horse-Battery-Staple!", 12.0)
        .expect("correct password must unlock");
    assert!(locked.is_unlocked());
    assert_eq!(locked.data().unwrap().hosts[0].alias, "prod-web-01");
    assert_eq!(
        locked.data().unwrap().hosts[0]
            .totp_secret
            .as_ref()
            .map(SecretString::expose),
        Some("JBSWY3DPEHPK3PXP")
    );

    // Switch back Argon2id -> Keyring: again header-only rewrite!
    locked.switch_to_keyring().expect("switch back to keyring");
    assert_eq!(locked.mode(), UnlockMode::Keyring);
    assert_eq!(
        locked.encrypted_payload_parts(),
        (nonce_before.as_str(), ciphertext_before.as_str()),
        "switching back to Keyring must NOT re-encrypt payload records"
    );
    drop(locked);

    // Reload unlocks transparently via Keyring again.
    let reopened = VaultSession::open(&vault_path, store, 20.0).expect("reopen keyring");
    assert_eq!(reopened.mode(), UnlockMode::Keyring);
    assert!(reopened.is_unlocked());
    assert_eq!(reopened.data().unwrap().hosts[0].alias, "prod-web-01");
}

#[test]
fn auto_lock_timeout_and_manual_lock_clear_in_memory_dek() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());

    let mut session = VaultSession::init_argon2id(
        &vault_path,
        store,
        "master-pw-123",
        Argon2Params::fast_for_tests(),
        100.0,
    )
    .expect("init argon2id");

    session.data_mut().unwrap().settings.auto_lock_timeout_secs = Some(60);
    session.data_mut().unwrap().hosts.push(sample_host());
    session.save().expect("save");

    // Before timeout elapses: stays unlocked.
    assert!(!session.check_auto_lock(130.0));
    assert!(session.is_unlocked());
    assert!(session.has_active_dek());

    // Activity refreshes the idle timer.
    session.record_activity(150.0);
    assert!(!session.check_auto_lock(209.0));
    assert!(session.is_unlocked());

    // At 150 + 60 = 210s: auto-lock triggers and drops/zeroizes DEK + decrypted records.
    assert!(session.check_auto_lock(210.0));
    assert!(!session.is_unlocked());
    assert!(!session.has_active_dek());
    assert!(matches!(session.data(), Err(VaultError::Locked)));
    assert!(matches!(session.save(), Err(VaultError::Locked)));

    // Re-unlock with master password restores full state.
    session
        .unlock_with_password("master-pw-123", 215.0)
        .expect("re-unlock");
    assert!(session.is_unlocked());
    assert_eq!(session.data().unwrap().hosts[0].alias, "prod-web-01");

    // Manual lock immediately clears DEK.
    session.lock();
    assert!(!session.is_unlocked());
    assert!(!session.has_active_dek());
}

#[test]
fn headless_unavailable_keyring_triggers_argon2id_fallback() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault.vard");
    let unavailable_store = Arc::new(InMemorySecretStore::unavailable(
        "D-Bus Secret Service unavailable in headless session",
    ));

    let err = match VaultSession::init_default(&vault_path, unavailable_store.clone(), 0.0) {
        Ok(_) => panic!("init_default must fail when OS keyring is unavailable"),
        Err(err) => err,
    };
    assert!(
        matches!(err, VaultError::KeyringUnavailable(_)),
        "expected KeyringUnavailable, got {err:?}"
    );
    assert!(
        !vault_path.exists(),
        "failed keyring init must not write any file to disk"
    );

    // Fallback to Argon2id succeeds cleanly even with unavailable keyring.
    let mut fallback = VaultSession::init_argon2id(
        &vault_path,
        unavailable_store.clone(),
        "headless-master-pw",
        Argon2Params::fast_for_tests(),
        1.0,
    )
    .expect("argon2id fallback init should succeed");
    assert_eq!(fallback.mode(), UnlockMode::Argon2id);
    fallback.data_mut().unwrap().hosts.push(sample_host());
    fallback.save().expect("save fallback vault");
    drop(fallback);

    // Re-opening in headless environment starts locked and unlocks with master password.
    let mut reopened =
        VaultSession::open(&vault_path, unavailable_store, 2.0).expect("open argon2id vault");
    assert!(!reopened.is_unlocked());
    reopened
        .unlock_with_password("headless-master-pw", 3.0)
        .expect("unlock with password");
    assert_eq!(reopened.data().unwrap().hosts[0].alias, "prod-web-01");

    // Also verify: existing Keyring vault opened after keyring becomes unavailable reports KeyringUnavailable.
    let kr_path = dir.path().join("keyring-vault.vard");
    let toggle_store = Arc::new(InMemorySecretStore::new());
    let kr_session =
        VaultSession::init_default(&kr_path, toggle_store.clone(), 0.0).expect("init keyring");
    drop(kr_session);

    toggle_store.set_available(false);
    let err = match VaultSession::open(&kr_path, toggle_store, 5.0) {
        Ok(_) => panic!("opening keyring vault without keyring must fail"),
        Err(err) => err,
    };
    assert!(matches!(err, VaultError::KeyringUnavailable(_)));
}

#[test]
fn encrypted_backup_export_and_import_round_trip_without_keyring() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());

    let mut session = VaultSession::init_default(&vault_path, store, 0.0).expect("init keyring");
    session.data_mut().unwrap().hosts.push(sample_host());
    session.save().expect("save");

    let backup_bytes = session
        .export_encrypted_backup("backup-passphrase-2026", Argon2Params::fast_for_tests())
        .expect("export encrypted backup");

    let backup_text = String::from_utf8_lossy(&backup_bytes);
    assert!(
        !backup_text.contains("super-secret-prod-password"),
        "backup must never leak plaintext secrets"
    );
    assert!(
        !backup_text.contains("JBSWY3DPEHPK3PXP"),
        "backup must never leak plaintext TOTP seed"
    );

    // Wrong backup password is rejected cleanly.
    let err = VaultSession::import_encrypted_backup(&backup_bytes, "wrong-backup-pw")
        .expect_err("wrong backup password must fail");
    assert!(matches!(err, VaultError::InvalidPassword));

    // Correct backup password restores full VaultData on a clean machine without OS Keyring.
    let restored = VaultSession::import_encrypted_backup(&backup_bytes, "backup-passphrase-2026")
        .expect("valid backup import");
    assert_eq!(restored.hosts.len(), 1);
    assert_eq!(restored.hosts[0].alias, "prod-web-01");
    assert_eq!(
        restored.hosts[0]
            .password
            .as_ref()
            .map(SecretString::expose),
        Some("super-secret-prod-password")
    );
}

#[test]
fn switch_to_keyring_rolls_back_previous_keyring_secret_and_envelope_when_disk_write_fails() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());

    let mut session = VaultSession::init_argon2id(
        &vault_path,
        store.clone(),
        "master-pw-rollback",
        Argon2Params::fast_for_tests(),
        0.0,
    )
    .expect("init argon2id");
    session.data_mut().unwrap().hosts.push(sample_host());
    session.save().expect("save");

    // Force atomic_write_private(&vault_path) to fail by replacing the file with a non-empty directory.
    std::fs::remove_file(&vault_path).expect("remove vault file");
    std::fs::create_dir(&vault_path).expect("create blocking dir");
    std::fs::write(vault_path.join("blocker"), b"block").expect("write blocker");

    // Case A: no prior keyring secret -> failed switch must NOT leave an orphaned secret behind.
    let err = session
        .switch_to_keyring()
        .expect_err("disk write failure must fail switch_to_keyring");
    assert!(matches!(err, VaultError::Io(_)));
    assert_eq!(
        session.mode(),
        UnlockMode::Argon2id,
        "envelope mode must roll back on disk write failure"
    );
    assert!(
        matches!(
            store.get_secret(DEFAULT_KEYRING_SERVICE, DEFAULT_KEYRING_ACCOUNT),
            Err(SecretStoreError::NotFound { .. })
        ),
        "failed switch_to_keyring must delete newly written secret when none existed before"
    );

    // Case B: pre-existing keyring secret -> failed switch must restore the exact previous secret.
    let prior_secret = [0x5Au8; 32];
    store
        .set_secret(
            DEFAULT_KEYRING_SERVICE,
            DEFAULT_KEYRING_ACCOUNT,
            &prior_secret,
        )
        .expect("seed prior secret");
    let err = session
        .switch_to_keyring()
        .expect_err("disk write failure must fail switch_to_keyring");
    assert!(matches!(err, VaultError::Io(_)));
    assert_eq!(session.mode(), UnlockMode::Argon2id);
    let restored_secret = store
        .get_secret(DEFAULT_KEYRING_SERVICE, DEFAULT_KEYRING_ACCOUNT)
        .expect("previous keyring secret must be restored after failed disk write");
    assert_eq!(restored_secret.as_slice(), &prior_secret);
}

#[test]
fn switch_envelope_flushes_unsaved_in_memory_edits_so_disk_never_has_stale_ciphertext() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());

    let mut session =
        VaultSession::init_default(&vault_path, store.clone(), 0.0).expect("init keyring");

    // Mutate in-memory VaultData WITHOUT calling `save()`, then switch to Argon2id.
    session.data_mut().unwrap().hosts.push(sample_host());
    session
        .switch_to_argon2id("flush-on-switch-pw", Argon2Params::fast_for_tests())
        .expect("switch to argon2id");
    drop(session);

    let mut reopened = VaultSession::open(&vault_path, store.clone(), 1.0).expect("open argon2id");
    reopened
        .unlock_with_password("flush-on-switch-pw", 2.0)
        .expect("unlock");
    assert_eq!(
        reopened.data().unwrap().hosts.len(),
        1,
        "switch_to_argon2id must persist dirty in-memory edits instead of writing stale ciphertext"
    );
    assert_eq!(reopened.data().unwrap().hosts[0].alias, "prod-web-01");

    // Now mutate again WITHOUT calling `save()`, then switch back to Keyring.
    let mut second = sample_host();
    second.id = HostId(2);
    second.alias = "prod-db-02".to_owned();
    reopened.data_mut().unwrap().hosts.push(second);
    reopened.switch_to_keyring().expect("switch to keyring");
    drop(reopened);

    let reopened_kr = VaultSession::open(&vault_path, store, 3.0).expect("open keyring");
    assert_eq!(
        reopened_kr.data().unwrap().hosts.len(),
        2,
        "switch_to_keyring must persist dirty in-memory edits instead of writing stale ciphertext"
    );
    assert!(
        reopened_kr
            .data()
            .unwrap()
            .hosts
            .iter()
            .any(|h| h.alias == "prod-db-02")
    );
}

#[test]
fn vault_tunnel_id_is_unified_with_app_kernel_tunnel_id() {
    assert_eq!(
        std::any::TypeId::of::<vault_core::TunnelId>(),
        std::any::TypeId::of::<app_kernel::TunnelId>(),
        "vault_core::TunnelId must be a re-export of app_kernel::TunnelId"
    );
}

#[test]
fn vault_host_m4_policy_fields_deserialize_backwards_compatibly_and_round_trip_encrypted() {
    // 1. Legacy VaultHostEntry JSON without M4 policy fields must deserialize cleanly with defaults.
    let legacy_json = r#"{
        "id": 7,
        "alias": "legacy-prod",
        "label": "Legacy Prod",
        "hostname": "10.0.0.7",
        "port": 22,
        "user": "ops",
        "environment": "prod",
        "group_id": null,
        "tags": [],
        "jump_chain": null,
        "identity_file": null,
        "password": null,
        "passphrase": null,
        "totp_secret": null,
        "forward_agent": null,
        "export_to_ssh_config": true
    }"#;
    let legacy: VaultHostEntry =
        serde_json::from_str(legacy_json).expect("legacy VaultHostEntry JSON must deserialize");
    assert!(!legacy.strict_danger_guard);
    assert!(!legacy.auto_expect);
    assert_eq!(legacy.auto_tmux_session, None);

    // 2. New M4 policy fields must round-trip across encrypted save + reopen and MergedHost -> HostSummary.
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault-m4.vard");
    let store = Arc::new(InMemorySecretStore::new());

    let mut session = VaultSession::init_default(&vault_path, store.clone(), 0.0).expect("init");
    let mut entry = sample_host();
    entry.strict_danger_guard = true;
    entry.auto_expect = true;
    entry.auto_tmux_session = Some("prod-ops".to_owned());
    session.data_mut().unwrap().hosts.push(entry);
    session.save().expect("save");
    drop(session);

    let reopened = VaultSession::open(&vault_path, store, 1.0).expect("reopen");
    let reloaded = &reopened.data().unwrap().hosts[0];
    assert!(reloaded.strict_danger_guard);
    assert!(reloaded.auto_expect);
    assert_eq!(reloaded.auto_tmux_session.as_deref(), Some("prod-ops"));

    let merged = vault_core::merge_vault_and_ssh_hosts(&reopened.data().unwrap().hosts, &[]);
    let summary = merged[0].to_summary();
    assert!(summary.strict_danger_guard);
    assert!(summary.auto_expect);
    assert_eq!(summary.auto_tmux_session.as_deref(), Some("prod-ops"));
}

#[test]
fn vault_settings_sync_right_drawer_defaults_false_deserializes_legacy_and_round_trips() {
    // 1. Default is false (per-Tab right drawer isolation).
    let defaults = vault_core::VaultSettings::default();
    assert!(!defaults.sync_right_drawer_across_tabs);

    // 2. Legacy VaultSettings JSON without `sync_right_drawer_across_tabs` deserializes cleanly to false.
    let legacy_json = r#"{
        "auto_lock_timeout_secs": 900,
        "managed_ssh_config_export_enabled": true
    }"#;
    let legacy: vault_core::VaultSettings =
        serde_json::from_str(legacy_json).expect("legacy VaultSettings JSON must deserialize");
    assert_eq!(legacy.auto_lock_timeout_secs, Some(900));
    assert!(legacy.managed_ssh_config_export_enabled);
    assert!(!legacy.sync_right_drawer_across_tabs);

    // 3. Persisted encrypted save -> reopen round-trips `sync_right_drawer_across_tabs = true`.
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault-drawer-sync.vard");
    let store = Arc::new(InMemorySecretStore::new());

    let mut session = VaultSession::init_default(&vault_path, store.clone(), 0.0).expect("init");
    assert!(
        !session
            .data()
            .unwrap()
            .settings
            .sync_right_drawer_across_tabs
    );
    session
        .data_mut()
        .unwrap()
        .settings
        .sync_right_drawer_across_tabs = true;
    session.save().expect("save");
    drop(session);

    let reopened = VaultSession::open(&vault_path, store, 1.0).expect("reopen");
    assert!(
        reopened
            .data()
            .unwrap()
            .settings
            .sync_right_drawer_across_tabs,
        "sync_right_drawer_across_tabs must persist across encrypted Vault reopen"
    );
}

#[test]
fn vault_settings_prod_read_only_default_defaults_on_and_round_trips() {
    let defaults = vault_core::VaultSettings::default();
    assert!(
        defaults.prod_read_only_default,
        "prod_read_only_default must default to true (zero-trust default-on)"
    );
    let legacy: vault_core::VaultSettings =
        serde_json::from_str("{}").expect("empty VaultSettings JSON must deserialize");
    assert!(
        legacy.prod_read_only_default,
        "legacy VaultSettings JSON without prod_read_only_default must default to true"
    );
    let explicit: vault_core::VaultSettings =
        serde_json::from_str(r#"{"prod_read_only_default": false}"#).expect("explicit false");
    assert!(!explicit.prod_read_only_default);

    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault-prod-readonly.vard");
    let store = Arc::new(InMemorySecretStore::new());
    let mut session = VaultSession::init_default(&vault_path, store.clone(), 0.0).expect("init");
    assert!(session.data().unwrap().settings.prod_read_only_default);
    session.data_mut().unwrap().settings.prod_read_only_default = false;
    session.save().expect("save");
    drop(session);

    let reopened = VaultSession::open(&vault_path, store, 1.0).expect("reopen");
    assert!(
        !reopened.data().unwrap().settings.prod_read_only_default,
        "prod_read_only_default must persist across encrypted Vault reopen"
    );
}

#[test]
fn keyring_vault_defaults_auto_lock_off_and_honors_explicit_auto_lock_and_keyring_unlock() {
    assert_eq!(
        vault_core::VaultSettings::default().auto_lock_timeout_secs,
        None,
        "VaultSettings default auto_lock_timeout_secs must be None (Off) for Keyring mode"
    );

    let legacy_settings: vault_core::VaultSettings =
        serde_json::from_str("{}").expect("empty VaultSettings JSON must deserialize");
    assert_eq!(legacy_settings.auto_lock_timeout_secs, None);
    assert!(!legacy_settings.managed_ssh_config_export_enabled);

    let dir = TempDir::new().expect("tempdir");
    let keyring_path = dir.path().join("keyring-vault.vard");
    let store = Arc::new(InMemorySecretStore::new());

    let mut session =
        VaultSession::init_default(&keyring_path, store.clone(), 100.0).expect("init keyring");
    assert_eq!(
        session.data().unwrap().settings.auto_lock_timeout_secs,
        None,
        "new Keyring Vault must default to auto-lock Off"
    );
    assert!(
        !session.should_auto_lock(10_000.0),
        "Keyring Vault with auto-lock Off must never auto-lock"
    );

    // Explicitly enable idle auto-lock in Keyring mode.
    session.data_mut().unwrap().settings.auto_lock_timeout_secs = Some(45);
    session.data_mut().unwrap().hosts.push(sample_host());
    session.save().expect("save");

    assert!(!session.should_auto_lock(144.0));
    session.record_activity(120.0);
    assert!(!session.should_auto_lock(164.0));
    assert!(
        session.should_auto_lock(165.0),
        "Keyring Vault with explicit auto_lock_timeout_secs must trigger should_auto_lock"
    );
    assert!(session.check_auto_lock(165.0));
    assert!(!session.is_unlocked());
    assert!(!session.has_active_dek());

    // Unlock explicitly via OS Keyring restores data and refreshes activity timestamp.
    session
        .unlock_via_keyring(200.0)
        .expect("unlock_via_keyring must restore locked Keyring session");
    assert!(session.is_unlocked());
    assert!(session.has_active_dek());
    assert_eq!(session.data().unwrap().hosts[0].alias, "prod-web-01");
    assert!(!session.should_auto_lock(244.0));

    // Direct Argon2id initialization defaults to 15 minutes (900s).
    let argon2_path = dir.path().join("argon2-vault.vard");
    let argon2_session = VaultSession::init_argon2id(
        &argon2_path,
        store,
        "master-secret-pw",
        Argon2Params::fast_for_tests(),
        0.0,
    )
    .expect("init argon2id");
    assert_eq!(
        argon2_session
            .data()
            .unwrap()
            .settings
            .auto_lock_timeout_secs,
        Some(900),
        "new Argon2id Vault must default auto_lock_timeout_secs to 900s (15 min)"
    );
}

#[test]
fn vault_data_merge_from_remaps_colliding_ids_deduplicates_and_preserves_local_settings() {
    use vault_core::{VaultData, VaultSettings};

    let mut local = VaultData {
        schema_version: 1,
        sync: Default::default(),
        workspace_presets: Vec::new(),
        adjacent_sessions: Vec::new(),
        groups: vec![
            HostGroup {
                id: GroupId(1),
                name: "Production".to_owned(),
                parent_id: None,
            },
            HostGroup {
                id: GroupId(2),
                name: "Local Only".to_owned(),
                parent_id: None,
            },
        ],
        hosts: vec![{
            let mut h = sample_host();
            h.id = HostId(1);
            h.alias = "prod-web-01".to_owned();
            h.hostname = "10.0.0.1".to_owned();
            h.group_id = Some(GroupId(1));
            h
        }],
        snippets: vec![SnippetRecord {
            id: SnippetId(1),
            name: "Check Disk".to_owned(),
            body: "df -h".to_owned(),
            tags: vec!["ops".to_owned()],
            group_id: Some(GroupId(1)),
        }],
        tunnels: vec![TunnelRecord {
            id: TunnelId(1),
            host_id: HostId(1),
            name: "Local PG".to_owned(),
            kind: TunnelKind::Local {
                bind_addr: "127.0.0.1".to_owned(),
                bind_port: 15432,
                target_host: "127.0.0.1".to_owned(),
                target_port: 5432,
            },
            auto_start: false,
        }],
        settings: VaultSettings {
            auto_lock_timeout_secs: Some(300),
            managed_ssh_config_export_enabled: true,
            sync_right_drawer_across_tabs: true,
            ..VaultSettings::default()
        },
    };

    // Incoming backup has:
    // - Group 10 ("Production", root) -> matches existing GroupId(1) by (name, parent_id)
    // - Group 2 ("Edge", parent Some(GroupId(10))) -> collides on GroupId(2) with "Local Only",
    //   must remap to a fresh GroupId and update parent_id -> Some(GroupId(1))!
    // - Host 1 ("prod-web-01") -> duplicate alias, must preserve local host (10.0.0.1), NOT overwrite
    // - Host 1 ("staging-api-01") with colliding HostId(1) -> must remap to fresh HostId < 1<<62
    // - Host (1<<62 | 7) ("out-of-range-host") -> must remap into safe < 1<<62 Vault HostId space
    // - Snippet 1 ("Check Disk", "df -h") -> exact duplicate, skipped
    // - Snippet 1 ("Tail Logs", "tail -f /var/log/app.log", group Some(2)) -> colliding SnippetId(1),
    //   must remap SnippetId and remap group_id to new "Edge" GroupId!
    // - Tunnel 1 on HostId(1) ("Local PG") -> exact duplicate, skipped
    // - Tunnel 1 on incoming "staging-api-01" (HostId(2) -> remapped) -> colliding TunnelId(1),
    //   must remap TunnelId and remap host_id to the remapped staging host!
    // - Tunnel 2 on incoming duplicate host "prod-web-01" (incoming HostId(99)) -> must attach to
    //   existing local HostId(1)!
    let mut incoming_dup_host = sample_host();
    incoming_dup_host.id = HostId(99);
    incoming_dup_host.alias = "prod-web-01".to_owned();
    incoming_dup_host.hostname = "10.99.99.99".to_owned();
    incoming_dup_host.group_id = Some(GroupId(10));

    let mut incoming_new_host = sample_host();
    incoming_new_host.id = HostId(1);
    incoming_new_host.alias = "staging-api-01".to_owned();
    incoming_new_host.hostname = "10.20.0.10".to_owned();
    incoming_new_host.group_id = Some(GroupId(2));

    let mut incoming_high_id_host = sample_host();
    incoming_high_id_host.id = HostId((1u64 << 62) | 7);
    incoming_high_id_host.alias = "edge-gw-01".to_owned();
    incoming_high_id_host.hostname = "10.30.0.1".to_owned();
    incoming_high_id_host.group_id = Some(GroupId(10));

    let incoming = VaultData {
        schema_version: 1,
        sync: Default::default(),
        workspace_presets: Vec::new(),
        adjacent_sessions: Vec::new(),
        groups: vec![
            // Deliberately put child BEFORE parent to prove topological resolution!
            HostGroup {
                id: GroupId(2),
                name: "Edge".to_owned(),
                parent_id: Some(GroupId(10)),
            },
            HostGroup {
                id: GroupId(10),
                name: "Production".to_owned(),
                parent_id: None,
            },
        ],
        hosts: vec![incoming_dup_host, incoming_new_host, incoming_high_id_host],
        snippets: vec![
            SnippetRecord {
                id: SnippetId(1),
                name: "Check Disk".to_owned(),
                body: "df -h".to_owned(),
                tags: vec![],
                group_id: Some(GroupId(10)),
            },
            SnippetRecord {
                id: SnippetId(1),
                name: "Tail Logs".to_owned(),
                body: "tail -f /var/log/app.log".to_owned(),
                tags: vec!["logs".to_owned()],
                group_id: Some(GroupId(2)),
            },
        ],
        tunnels: vec![
            TunnelRecord {
                id: TunnelId(1),
                host_id: HostId(99),
                name: "Local PG".to_owned(),
                kind: TunnelKind::Local {
                    bind_addr: "127.0.0.1".to_owned(),
                    bind_port: 15432,
                    target_host: "127.0.0.1".to_owned(),
                    target_port: 5432,
                },
                auto_start: false,
            },
            TunnelRecord {
                id: TunnelId(1),
                host_id: HostId(1),
                name: "Staging Redis".to_owned(),
                kind: TunnelKind::Local {
                    bind_addr: "127.0.0.1".to_owned(),
                    bind_port: 16379,
                    target_host: "127.0.0.1".to_owned(),
                    target_port: 6379,
                },
                auto_start: true,
            },
            TunnelRecord {
                id: TunnelId(2),
                host_id: HostId(99),
                name: "Prod Metrics".to_owned(),
                kind: TunnelKind::Dynamic {
                    bind_addr: "127.0.0.1".to_owned(),
                    bind_port: 1080,
                },
                auto_start: false,
            },
        ],
        settings: VaultSettings {
            auto_lock_timeout_secs: Some(3600),
            managed_ssh_config_export_enabled: false,
            sync_right_drawer_across_tabs: false,
            ..VaultSettings::default()
        },
    };

    local.merge_from(incoming);

    // 1. Local settings are preserved in merge mode.
    assert_eq!(local.settings.auto_lock_timeout_secs, Some(300));
    assert!(local.settings.managed_ssh_config_export_enabled);
    assert!(local.settings.sync_right_drawer_across_tabs);

    // 2. Groups: Production deduplicated, Local Only preserved, Edge added with remapped ID & parent.
    assert_eq!(local.groups.len(), 3);
    let edge_group = local
        .groups
        .iter()
        .find(|g| g.name == "Edge")
        .expect("Edge group must be merged");
    assert_ne!(edge_group.id, GroupId(1));
    assert_ne!(edge_group.id, GroupId(2));
    assert_eq!(edge_group.parent_id, Some(GroupId(1)));

    // 3. Hosts: existing alias preserved, colliding/out-of-range HostIds remapped into < 1<<62.
    assert_eq!(local.hosts.len(), 3);
    let prod = local
        .hosts
        .iter()
        .find(|h| h.alias == "prod-web-01")
        .expect("prod-web-01 preserved");
    assert_eq!(prod.id, HostId(1));
    assert_eq!(
        prod.hostname, "10.0.0.1",
        "merge must not overwrite existing host"
    );

    let staging = local
        .hosts
        .iter()
        .find(|h| h.alias == "staging-api-01")
        .expect("staging-api-01 merged");
    assert_ne!(staging.id, HostId(1));
    assert!(staging.id.0 < (1u64 << 62));
    assert_eq!(staging.group_id, Some(edge_group.id));

    let edge_gw = local
        .hosts
        .iter()
        .find(|h| h.alias == "edge-gw-01")
        .expect("edge-gw-01 merged");
    assert!(
        edge_gw.id.0 < (1u64 << 62),
        "remapped Vault HostId must stay strictly below 1 << 62"
    );
    assert_ne!(edge_gw.id, staging.id);
    assert_ne!(edge_gw.id, prod.id);
    assert_eq!(edge_gw.group_id, Some(GroupId(1)));

    // 4. Snippets: exact duplicate skipped, new snippet has unique ID and remapped group_id.
    assert_eq!(local.snippets.len(), 2);
    let tail_logs = local
        .snippets
        .iter()
        .find(|s| s.name == "Tail Logs")
        .expect("Tail Logs snippet merged");
    assert_ne!(tail_logs.id, SnippetId(1));
    assert_eq!(tail_logs.group_id, Some(edge_group.id));

    // 5. Tunnels: duplicate skipped, new tunnels have unique IDs and remapped host_ids.
    assert_eq!(local.tunnels.len(), 3);
    let staging_redis = local
        .tunnels
        .iter()
        .find(|t| t.name == "Staging Redis")
        .expect("Staging Redis tunnel merged");
    assert_ne!(staging_redis.id, TunnelId(1));
    assert_eq!(staging_redis.host_id, staging.id);

    let prod_metrics = local
        .tunnels
        .iter()
        .find(|t| t.name == "Prod Metrics")
        .expect("Prod Metrics tunnel merged onto existing prod host");
    assert_eq!(prod_metrics.host_id, HostId(1));
    assert_ne!(prod_metrics.id, staging_redis.id);
    assert_ne!(prod_metrics.id, TunnelId(1));
}

#[test]
fn encrypted_backup_errors_are_localized_without_internal_jargon() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("keyring-vault.vard");
    let store = Arc::new(InMemorySecretStore::new());
    let mut session =
        VaultSession::init_default(&vault_path, store, 0.0).expect("init keyring vault");
    session.save().expect("save");

    // 1. Malformed JSON backup returns localized Chinese error without raw English/jargon.
    let malformed_err = VaultSession::import_encrypted_backup(b"not-valid-json{", "secret-pw")
        .expect_err("malformed backup must fail");
    let malformed_msg = malformed_err.to_string();
    assert!(
        malformed_msg.contains("备份文件格式无效") || malformed_msg.contains("数据格式错误"),
        "malformed backup error must be localized Simplified Chinese, got: {malformed_msg}"
    );
    for forbidden in ["Argon2id", "ADR-000", "VaultRuntime", "invalid backup JSON"] {
        assert!(
            !malformed_msg.contains(forbidden),
            "backup error must not contain `{forbidden}`: {malformed_msg}"
        );
    }

    // 2. Keyring-envelope vault file passed as backup must fail with Chinese error and no `Argon2id`.
    let keyring_bytes = std::fs::read(&vault_path).expect("read keyring vault");
    let non_backup_err = VaultSession::import_encrypted_backup(&keyring_bytes, "secret-pw")
        .expect_err("keyring vault file must be rejected as portable backup");
    let non_backup_msg = non_backup_err.to_string();
    for forbidden in ["Argon2id", "ADR-000", "VaultRuntime", "envelope"] {
        assert!(
            !non_backup_msg.contains(forbidden),
            "backup envelope error must not contain `{forbidden}`: {non_backup_msg}"
        );
    }
}

#[test]
fn vault_plugin_settings_deserialize_backward_compatibly_and_roundtrip_encrypted_persistence() {
    use std::collections::BTreeMap;

    use app_kernel::{
        CustomDangerRule, CustomLogHighlightRule, DangerSeverity, HighlightColorPreset,
        PluginCapability, PluginSettings, PluginTrustRecord,
    };
    use vault_core::VaultData;

    // 1. Legacy VaultData JSON without `settings.plugins` must default all 3 plugins to enabled
    //    and `trusted_plugins` to empty.
    let legacy_json = r#"{
        "schema_version": 1,
        "groups": [],
        "hosts": [],
        "snippets": [],
        "tunnels": [],
        "settings": {
            "auto_lock_timeout_secs": 900,
            "managed_ssh_config_export_enabled": false,
            "sync_right_drawer_across_tabs": true
        }
    }"#;
    let decoded: VaultData =
        serde_json::from_str(legacy_json).expect("legacy VaultData JSON must deserialize");
    assert_eq!(decoded.settings.plugins, PluginSettings::default());
    assert!(decoded.settings.plugins.danger_guard_enabled);
    assert!(decoded.settings.plugins.log_highlighter_enabled);
    assert!(decoded.settings.plugins.auto_expect_enabled);
    assert!(decoded.settings.plugins.custom_danger_rules.is_empty());
    assert!(
        decoded
            .settings
            .plugins
            .custom_log_highlight_rules
            .is_empty()
    );
    assert!(decoded.settings.plugins.trusted_plugins.is_empty());

    // 1b. Pre-Wave-6 VaultData JSON WITH `settings.plugins` but WITHOUT `trusted_plugins` must
    //     remain 100% backwards-compatible.
    let pre_wave6_json = r#"{
        "schema_version": 1,
        "groups": [],
        "hosts": [],
        "snippets": [],
        "tunnels": [],
        "settings": {
            "plugins": {
                "danger_guard_enabled": true,
                "log_highlighter_enabled": false,
                "auto_expect_enabled": true,
                "custom_danger_rules": [],
                "custom_log_highlight_rules": []
            }
        }
    }"#;
    let decoded_pre_wave6: VaultData = serde_json::from_str(pre_wave6_json)
        .expect("pre-Wave-6 VaultData without trusted_plugins must deserialize");
    assert!(!decoded_pre_wave6.settings.plugins.log_highlighter_enabled);
    assert!(
        decoded_pre_wave6
            .settings
            .plugins
            .trusted_plugins
            .is_empty()
    );

    // 2. Modified plugin toggles, custom rules, and SHA-256 TOFU trust records must persist
    //    cleanly across encrypted Vault save/open.
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("plugins-vault.vard");
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut session =
        VaultSession::init_default(&vault_path, Arc::clone(&store), 0.0).expect("init vault");

    let mut trusted_plugins = BTreeMap::new();
    trusted_plugins.insert(
        "acme-prod-guard".to_owned(),
        PluginTrustRecord {
            approved_sha256: "a".repeat(64),
            approved_capabilities: vec![
                PluginCapability::DangerGuard,
                PluginCapability::LogHighlighter,
            ],
            enabled: true,
        },
    );

    let custom_settings = PluginSettings {
        danger_guard_enabled: false,
        log_highlighter_enabled: true,
        auto_expect_enabled: false,
        custom_danger_rules: vec![CustomDangerRule {
            id: "custom-danger-1".to_owned(),
            pattern: r"redis-cli\s+flushall".to_owned(),
            severity: DangerSeverity::Critical,
            reason: "禁止清空 Redis 全库".to_owned(),
        }],
        custom_log_highlight_rules: vec![CustomLogHighlightRule {
            id: "custom-highlight-1".to_owned(),
            keyword: "DEPLOY_FAIL".to_owned(),
            color: HighlightColorPreset::Magenta,
            case_sensitive: true,
            bold: true,
        }],
        trusted_plugins,
    };
    session.data_mut().expect("unlocked").settings.plugins = custom_settings.clone();
    session.save().expect("save vault with plugin settings");
    drop(session);

    let reopened =
        VaultSession::open(&vault_path, store, 10.0).expect("reopen vault with plugin settings");
    assert_eq!(
        reopened.data().expect("unlocked").settings.plugins,
        custom_settings
    );
}

#[test]
fn terminal_appearance_settings_round_trip_and_legacy_vault_defaults() {
    use app_kernel::{
        DEFAULT_TERMINAL_FONT_SIZE, DEFAULT_TERMINAL_LINE_HEIGHT_PCT, MAX_TERMINAL_FONT_SIZE,
        MAX_TERMINAL_LINE_HEIGHT_PCT, MIN_TERMINAL_FONT_SIZE, MIN_TERMINAL_LINE_HEIGHT_PCT,
        TerminalAppearanceSettings, TerminalColorScheme, TerminalCursorStyle,
    };
    use vault_core::VaultData;

    // 1. Legacy VaultData JSON without `settings.terminal_appearance` must deserialize with defaults.
    let legacy_json = r#"{
        "schema_version": 1,
        "groups": [],
        "hosts": [],
        "snippets": [],
        "tunnels": [],
        "settings": {
            "auto_lock_timeout_secs": 900,
            "managed_ssh_config_export_enabled": false,
            "sync_right_drawer_across_tabs": false
        }
    }"#;
    let decoded: VaultData =
        serde_json::from_str(legacy_json).expect("legacy VaultData JSON must deserialize");
    assert_eq!(
        decoded.settings.terminal_appearance,
        TerminalAppearanceSettings::default()
    );
    assert_eq!(
        decoded.settings.terminal_appearance.font_size,
        DEFAULT_TERMINAL_FONT_SIZE
    );
    assert_eq!(
        decoded.settings.terminal_appearance.line_height_pct,
        DEFAULT_TERMINAL_LINE_HEIGHT_PCT
    );
    assert_eq!(
        decoded.settings.terminal_appearance.cursor_style,
        TerminalCursorStyle::Block
    );
    assert!(!decoded.settings.terminal_appearance.cursor_blink);
    assert_eq!(
        decoded.settings.terminal_appearance.color_scheme,
        TerminalColorScheme::DefaultDark
    );

    // 2. Normalization clamps out-of-range font_size and line_height_pct and trims font_family.
    let clamped_low = TerminalAppearanceSettings {
        font_family: "  JetBrains Mono  ".to_owned(),
        font_size: 4,
        line_height_pct: 80,
        cursor_style: TerminalCursorStyle::Bar,
        cursor_blink: true,
        color_scheme: TerminalColorScheme::Nord,
    }
    .normalized();
    assert_eq!(clamped_low.font_family, "JetBrains Mono");
    assert_eq!(clamped_low.font_size, MIN_TERMINAL_FONT_SIZE);
    assert_eq!(clamped_low.line_height_pct, MIN_TERMINAL_LINE_HEIGHT_PCT);

    let clamped_high = TerminalAppearanceSettings {
        font_family: String::new(),
        font_size: 99,
        line_height_pct: 300,
        cursor_style: TerminalCursorStyle::Underline,
        cursor_blink: false,
        color_scheme: TerminalColorScheme::TokyoNight,
    }
    .normalized();
    assert_eq!(clamped_high.font_size, MAX_TERMINAL_FONT_SIZE);
    assert_eq!(clamped_high.line_height_pct, MAX_TERMINAL_LINE_HEIGHT_PCT);

    // 3. Zoom helpers clamp strictly within 10..=24 and reset to default 13.
    let mut zoomed = TerminalAppearanceSettings::default();
    for _ in 0..30 {
        zoomed = zoomed.zoom_in();
    }
    assert_eq!(zoomed.font_size, MAX_TERMINAL_FONT_SIZE);
    for _ in 0..30 {
        zoomed = zoomed.zoom_out();
    }
    assert_eq!(zoomed.font_size, MIN_TERMINAL_FONT_SIZE);
    assert_eq!(zoomed.zoom_reset().font_size, DEFAULT_TERMINAL_FONT_SIZE);

    // 4. Persisted terminal appearance survives encrypted Vault save/reopen cleanly.
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("appearance-vault.vard");
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut session =
        VaultSession::init_default(&vault_path, Arc::clone(&store), 0.0).expect("init vault");

    let custom = TerminalAppearanceSettings {
        font_family: "Cascadia Mono".to_owned(),
        font_size: 16,
        line_height_pct: 150,
        cursor_style: TerminalCursorStyle::Underline,
        cursor_blink: true,
        color_scheme: TerminalColorScheme::SolarizedDark,
    };
    session
        .data_mut()
        .expect("unlocked")
        .settings
        .terminal_appearance = custom.clone();
    session.save().expect("save vault with terminal appearance");
    drop(session);

    let reopened =
        VaultSession::open(&vault_path, store, 10.0).expect("reopen vault with appearance");
    assert_eq!(
        reopened
            .data()
            .expect("unlocked")
            .settings
            .terminal_appearance,
        custom
    );
}

#[test]
fn command_alert_threshold_defaults_and_round_trips_encrypted_vault() {
    use app_kernel::DEFAULT_COMMAND_ALERT_THRESHOLD_SECS;
    use vault_core::VaultData;

    // 1. Legacy VaultData JSON without `command_alert_threshold_secs` defaults to 10 seconds.
    let legacy_json = r#"{
        "schema_version": 1,
        "groups": [],
        "hosts": [],
        "snippets": [],
        "tunnels": [],
        "settings": {
            "auto_lock_timeout_secs": 900,
            "managed_ssh_config_export_enabled": false,
            "sync_right_drawer_across_tabs": false
        }
    }"#;
    let decoded: VaultData =
        serde_json::from_str(legacy_json).expect("legacy VaultData JSON must deserialize");
    assert_eq!(
        decoded.settings.command_alert_threshold_secs,
        DEFAULT_COMMAND_ALERT_THRESHOLD_SECS
    );
    assert_eq!(decoded.settings.command_alert_threshold_secs, 10);

    // 2. Custom threshold persists cleanly across encrypted Vault save/reopen.
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("cmd-alert-vault.vard");
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut session =
        VaultSession::init_default(&vault_path, Arc::clone(&store), 0.0).expect("init vault");
    assert_eq!(
        session
            .data()
            .expect("unlocked")
            .settings
            .command_alert_threshold_secs,
        10
    );
    session
        .data_mut()
        .expect("unlocked")
        .settings
        .command_alert_threshold_secs = 30;
    session
        .save()
        .expect("save vault with command alert threshold");
    drop(session);

    let reopened =
        VaultSession::open(&vault_path, store, 10.0).expect("reopen vault with threshold");
    assert_eq!(
        reopened
            .data()
            .expect("unlocked")
            .settings
            .command_alert_threshold_secs,
        30
    );
}

#[test]
fn vault_persists_keybind_overrides_across_encrypted_reopen() {
    use app_kernel::{BindAction, KeyChord, KeySpec};

    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault.vard");
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());

    let mut session =
        VaultSession::init_default(&vault_path, Arc::clone(&store), 0.0).expect("init vault");
    assert!(
        session
            .data()
            .expect("unlocked")
            .settings
            .keybind_overrides
            .is_empty()
    );
    let custom = KeyChord {
        key: KeySpec::Char('p'),
        mods: BindAction::CopySelection.default_primary_chord().mods,
    };
    session
        .data_mut()
        .expect("unlocked")
        .settings
        .keybind_overrides
        .insert(BindAction::QuickConnect, custom);
    session.save().expect("save vault with keybind overrides");
    drop(session);

    let reopened =
        VaultSession::open(&vault_path, store, 10.0).expect("reopen vault with keybind overrides");
    assert_eq!(
        reopened
            .data()
            .expect("unlocked")
            .settings
            .keybind_overrides
            .get(&BindAction::QuickConnect)
            .copied(),
        Some(custom)
    );
}

#[test]
fn vault_settings_update_defaults_deserializes_legacy_and_round_trips() {
    use app_kernel::{UpdateChannel, UpdateSettings};

    // 1. Default values match canonical UpdateSettings::default().
    let defaults = vault_core::VaultSettings::default();
    assert_eq!(defaults.update, UpdateSettings::default());
    assert!(defaults.update.auto_check_enabled);
    assert_eq!(defaults.update.channel, UpdateChannel::Stable);

    // 2. Legacy VaultSettings JSON without `update` deserializes cleanly to defaults.
    let legacy_json = r#"{
        "auto_lock_timeout_secs": 300,
        "managed_ssh_config_export_enabled": false
    }"#;
    let legacy: vault_core::VaultSettings =
        serde_json::from_str(legacy_json).expect("legacy VaultSettings JSON must deserialize");
    assert_eq!(legacy.update, UpdateSettings::default());

    // 3. Encrypted save -> reopen round-trips customized UpdateSettings.
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault-update-settings.vard");
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());

    let custom = UpdateSettings {
        auto_check_enabled: false,
        channel: UpdateChannel::Beta,
        check_interval_hours: 12,
        skipped_version: Some("0.2.0-beta.1".to_owned()),
        custom_manifest_url: Some("https://mirror.internal/vard/latest.json".to_owned()),
        proxy_url: Some("socks5h://127.0.0.1:1080".to_owned()),
    };

    let mut session =
        VaultSession::init_default(&vault_path, Arc::clone(&store), 0.0).expect("init vault");
    session.data_mut().expect("unlocked").settings.update = custom.clone();
    session.save().expect("save vault with update settings");
    drop(session);

    let reopened = VaultSession::open(&vault_path, store, 5.0).expect("reopen vault");
    assert_eq!(reopened.data().expect("unlocked").settings.update, custom);
}
