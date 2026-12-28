use app_kernel::{Environment, HostId};
use tempfile::TempDir;
use vault_core::{
    HostSource, SecretString, VaultHostEntry, export_managed_ssh_config_atomic,
    import_ssh_config_readonly, merge_vault_and_ssh_hosts,
};

#[test]
fn readonly_ssh_config_import_handles_include_match_comments_and_isolates_malformed_entries() {
    let home = TempDir::new().expect("temp home");
    let ssh_dir = home.path().join(".ssh");
    let conf_d = ssh_dir.join("config.d");
    std::fs::create_dir_all(&conf_d).expect("create .ssh/config.d");

    // Included user config file.
    std::fs::write(
        conf_d.join("work.conf"),
        r#"# Work bastions
Host included-bastion
    HostName 198.51.100.10
    User ops
    Port 2202
    IdentityFile ~/.ssh/id_bastion
"#,
    )
    .expect("write work.conf");

    // Existing managed vard.conf must be ignored as an external read-only source.
    std::fs::write(
        conf_d.join("vard.conf"),
        r#"# Managed by Vard — DO NOT EDIT MANUALLY.
Host stale-vard-export
    HostName 203.0.113.99
    User stale
"#,
    )
    .expect("write vard.conf");

    let original_config = r#"# Top-level user comment must stay untouched forever
Include config.d/*.conf

Host prod-db
    HostName 10.0.1.50
    Port 2222
    User dba
    ProxyJump included-bastion
    IdentityFile ~/.ssh/id_db
    ForwardAgent yes

Host broken-entry
    HostName 10.0.1.99
    Port not-a-number

Host staging-api
    HostName 10.0.2.20

Match host 10.0.2.20
    Port 2200

Host *
    User default-ops
    ForwardAgent no
"#;
    let config_path = ssh_dir.join("config");
    std::fs::write(&config_path, original_config).expect("write ssh config");
    let bytes_before = std::fs::read(&config_path).expect("read original bytes");

    let imported = import_ssh_config_readonly(home.path());

    // Original ~/.ssh/config must remain byte-for-byte unmodified.
    assert_eq!(
        std::fs::read(&config_path).expect("read after import"),
        bytes_before,
        "import must never modify ~/.ssh/config"
    );

    // Malformed entry must be isolated into diagnostics without blocking valid hosts.
    assert!(
        !imported.diagnostics.is_empty(),
        "expected malformed `Port not-a-number` entry to produce an isolated diagnostic"
    );

    // Valid hosts from main config and Include loaded cleanly; managed vard.conf was skipped.
    let aliases: Vec<&str> = imported.hosts.iter().map(|h| h.alias.as_str()).collect();
    assert!(
        aliases.contains(&"included-bastion"),
        "expected included host, got {aliases:?}"
    );
    assert!(
        aliases.contains(&"prod-db"),
        "expected prod-db, got {aliases:?}"
    );
    assert!(
        aliases.contains(&"staging-api"),
        "expected staging-api, got {aliases:?}"
    );
    assert!(
        !aliases.contains(&"stale-vard-export"),
        "managed vard.conf must not be re-imported as read-only external host"
    );
    assert!(
        !aliases.contains(&"*"),
        "wildcard Host * must not appear as a standalone host entry"
    );

    let prod_db = imported
        .hosts
        .iter()
        .find(|h| h.alias == "prod-db")
        .expect("prod-db");
    assert_eq!(prod_db.hostname, "10.0.1.50");
    assert_eq!(prod_db.port, 2222);
    assert_eq!(prod_db.user.as_deref(), Some("dba"));
    assert_eq!(prod_db.jump_chain, vec!["included-bastion".to_owned()]);
    assert_eq!(prod_db.forward_agent, Some(true));

    // Wildcard defaults and Match block resolution apply cleanly to staging-api.
    let staging_api = imported
        .hosts
        .iter()
        .find(|h| h.alias == "staging-api")
        .expect("staging-api");
    assert_eq!(staging_api.hostname, "10.0.2.20");
    assert_eq!(staging_api.user.as_deref(), Some("default-ops"));
    assert_eq!(staging_api.port, 2200);
    assert_eq!(staging_api.forward_agent, Some(false));
}

#[test]
fn merge_applies_vault_overrides_over_readonly_ssh_config_and_inherits_unset_fields() {
    let home = TempDir::new().expect("temp home");
    let ssh_dir = home.path().join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create .ssh");
    std::fs::write(
        ssh_dir.join("config"),
        r#"Host prod-db
    HostName 10.0.1.50
    Port 2222
    User dba
    IdentityFile ~/.ssh/id_db
    ProxyJump bastion-1

Host readonly-box
    HostName 10.0.9.9
    User viewer
"#,
    )
    .expect("write config");

    let imported = import_ssh_config_readonly(home.path());
    let vault_hosts = vec![
        // Partial override of `prod-db`: overrides user + environment + secrets, inherits hostname/port/identity/jump_chain!
        VaultHostEntry {
            id: HostId(101),
            alias: "prod-db".to_owned(),
            label: Some("Primary Prod DB".to_owned()),
            hostname: String::new(),
            port: None,
            user: Some("prod-admin".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec!["db".to_owned()],
            jump_chain: None,
            auth_mode: None,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: Some(SecretString::new("db-secret")),
            passphrase: None,
            totp_secret: Some(SecretString::new("TOTP1234")),
            forward_agent: None,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: None,
            auto_record_session: None,
        },
        // Pure Vault host.
        VaultHostEntry {
            id: HostId(102),
            alias: "vault-only".to_owned(),
            label: None,
            hostname: "172.16.0.8".to_owned(),
            port: Some(2201),
            user: Some("root".to_owned()),
            environment: Environment::Staging,
            group_id: None,
            tags: vec![],
            jump_chain: Some(vec!["jump-a".to_owned(), "jump-b".to_owned()]),
            auth_mode: None,
            identity_file: Some("/keys/staging".to_owned()),
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: Some(SecretString::new("staging-key-pw")),
            totp_secret: None,
            forward_agent: Some(false),
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: None,
            auto_record_session: None,
        },
    ];

    let merged = merge_vault_and_ssh_hosts(&vault_hosts, &imported.hosts);
    assert_eq!(merged.len(), 3);

    let prod_db = merged
        .iter()
        .find(|h| h.alias == "prod-db")
        .expect("prod-db");
    assert_eq!(prod_db.source, HostSource::VaultOverridingSshConfig);
    assert_eq!(prod_db.host_id, HostId(101));
    assert_eq!(prod_db.environment, Environment::Prod);
    assert_eq!(prod_db.hostname, "10.0.1.50");
    assert_eq!(prod_db.port, 2222);
    assert_eq!(prod_db.user.as_deref(), Some("prod-admin"));
    assert_eq!(prod_db.jump_chain, vec!["bastion-1".to_owned()]);
    assert!(prod_db.identity_file.is_some());

    let vault_only = merged
        .iter()
        .find(|h| h.alias == "vault-only")
        .expect("vault-only");
    assert_eq!(vault_only.source, HostSource::Vault);
    assert_eq!(vault_only.environment, Environment::Staging);
    assert_eq!(vault_only.port, 2201);

    let ro = merged
        .iter()
        .find(|h| h.alias == "readonly-box")
        .expect("readonly-box");
    assert_eq!(ro.source, HostSource::SshConfigReadOnly);
    assert_eq!(ro.environment, Environment::Dev);
    assert_eq!(ro.hostname, "10.0.9.9");
    assert_eq!(ro.user.as_deref(), Some("viewer"));
}

#[test]
fn managed_export_writes_only_config_d_vard_conf_without_secrets_and_never_touches_ssh_config() {
    let home = TempDir::new().expect("temp home");
    let ssh_dir = home.path().join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create .ssh");

    let user_ssh_config = "# My hand-crafted OpenSSH config\nHost existing\n    HostName 1.2.3.4\n";
    let config_path = ssh_dir.join("config");
    std::fs::write(&config_path, user_ssh_config).expect("write user ssh config");
    let original_bytes = std::fs::read(&config_path).expect("read original bytes");

    let hosts = vec![
        VaultHostEntry {
            id: HostId(1),
            alias: "prod-app".to_owned(),
            label: Some("Prod App".to_owned()),
            hostname: "10.99.0.1".to_owned(),
            port: Some(2222),
            user: Some("deploy".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec!["prod".to_owned()],
            jump_chain: Some(vec!["bastion-1".to_owned(), "bastion-2".to_owned()]),
            auth_mode: None,
            identity_file: Some("~/.ssh/prod_key".to_owned()),
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: Some(SecretString::new("DO_NOT_EXPORT_PASSWORD")),
            passphrase: Some(SecretString::new("DO_NOT_EXPORT_PASSPHRASE")),
            totp_secret: Some(SecretString::new("DO_NOT_EXPORT_TOTP")),
            forward_agent: Some(false),
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: None,
            auto_record_session: None,
        },
        VaultHostEntry {
            id: HostId(2),
            alias: "private-not-exported".to_owned(),
            label: None,
            hostname: "10.99.0.2".to_owned(),
            port: Some(22),
            user: Some("root".to_owned()),
            environment: Environment::Dev,
            group_id: None,
            tags: vec![],
            jump_chain: None,
            auth_mode: None,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: Some(SecretString::new("PRIVATE_PW")),
            passphrase: None,
            totp_secret: None,
            forward_agent: None,
            export_to_ssh_config: false,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: None,
            auto_record_session: None,
        },
    ];

    let report = export_managed_ssh_config_atomic(&ssh_dir, &hosts).expect("managed export");

    // 1. Original ~/.ssh/config is 100% byte-for-byte untouched!
    assert_eq!(
        std::fs::read(&config_path).expect("read after export"),
        original_bytes,
        "managed export must NEVER modify or overwrite ~/.ssh/config"
    );
    assert!(!report.include_configured);
    assert_eq!(report.exported_count, 1);
    assert_eq!(
        report.output_path,
        ssh_dir.join("config.d").join("vard.conf")
    );
    assert!(
        report
            .suggested_include_directive
            .contains("config.d/vard.conf")
    );

    // 2. Verify vard.conf contents contain ONLY non-sensitive OpenSSH directives.
    let vard_conf = std::fs::read_to_string(&report.output_path).expect("read vard.conf");
    assert!(vard_conf.contains("Host prod-app"));
    assert!(vard_conf.contains("HostName 10.99.0.1"));
    assert!(vard_conf.contains("Port 2222"));
    assert!(vard_conf.contains("User deploy"));
    assert!(vard_conf.contains("IdentityFile ~/.ssh/prod_key"));
    assert!(vard_conf.contains("ProxyJump bastion-1,bastion-2"));
    assert!(vard_conf.contains("ForwardAgent no"));
    assert!(!vard_conf.contains("private-not-exported"));

    for forbidden in [
        "DO_NOT_EXPORT_PASSWORD",
        "DO_NOT_EXPORT_PASSPHRASE",
        "DO_NOT_EXPORT_TOTP",
        "PRIVATE_PW",
    ] {
        assert!(
            !vard_conf.contains(forbidden),
            "vard.conf must NEVER contain sensitive secret `{forbidden}`"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&report.output_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "vard.conf must enforce 0600 permissions");
    }

    // 3. Exported vard.conf must parse cleanly with ssh2-config.
    let mut reader = std::io::Cursor::new(vard_conf.as_bytes());
    let parsed = ssh2_config::SshConfig::default()
        .home_dir(home.path())
        .parse(&mut reader, ssh2_config::ParseRule::STRICT)
        .expect("exported vard.conf must be valid OpenSSH config");
    let params = parsed.query("prod-app");
    assert_eq!(params.host_name.as_deref(), Some("10.99.0.1"));
    assert_eq!(params.port, Some(2222));
    assert_eq!(params.user.as_deref(), Some("deploy"));
    assert_eq!(
        params.proxy_jump,
        Some(vec!["bastion-1".to_owned(), "bastion-2".to_owned()])
    );

    // 4. If the user explicitly has `Include config.d/vard.conf` in ~/.ssh/config, report reflects it.
    let with_include = format!("Include config.d/vard.conf\n\n{user_ssh_config}");
    std::fs::write(&config_path, &with_include).expect("simulate user adding Include");
    let report2 = export_managed_ssh_config_atomic(&ssh_dir, &hosts).expect("re-export");
    assert!(report2.include_configured);
    assert_eq!(
        std::fs::read_to_string(&config_path).expect("read config"),
        with_include
    );
}

#[test]
fn ssh_config_import_guards_include_cycles_and_export_blocks_directive_injection() {
    let home = TempDir::new().expect("temp home");
    let ssh_dir = home.path().join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create .ssh");

    // Circular include: config -> a.conf -> config
    std::fs::write(
        ssh_dir.join("config"),
        "Include a.conf\nHost root-ok\n    HostName 10.0.0.1\n",
    )
    .expect("write config");
    std::fs::write(
        ssh_dir.join("a.conf"),
        "Include config\nHost inc-ok\n    HostName 10.0.0.2\n",
    )
    .expect("write a.conf");

    let imported = import_ssh_config_readonly(home.path());
    let aliases: Vec<&str> = imported.hosts.iter().map(|h| h.alias.as_str()).collect();
    assert!(aliases.contains(&"root-ok"));
    assert!(aliases.contains(&"inc-ok"));

    // Export rejects directive injection via newline in hostname or user.
    let malicious = vec![VaultHostEntry {
        id: HostId(9),
        alias: "bad-host".to_owned(),
        label: None,
        hostname: "10.0.0.9\nProxyCommand calc".to_owned(),
        port: Some(22),
        user: Some("root".to_owned()),
        environment: Environment::Dev,
        group_id: None,
        tags: vec![],
        jump_chain: None,
        auth_mode: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: None,
        passphrase: None,
        totp_secret: None,
        forward_agent: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: None,
        auto_record_session: None,
    }];
    let report = export_managed_ssh_config_atomic(&ssh_dir, &malicious).expect("export");
    assert_eq!(report.exported_count, 0);
    let vard_conf = std::fs::read_to_string(&report.output_path).expect("read vard.conf");
    assert!(!vard_conf.contains("ProxyCommand"));
}

#[test]
fn merged_host_summary_propagates_has_saved_totp_and_forward_agent_without_leaking_secret() {
    let home = TempDir::new().expect("temp home");
    let ssh_dir = home.path().join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create .ssh");
    std::fs::write(
        ssh_dir.join("config"),
        "Host bastion-ro\n    HostName 10.50.0.1\n    ForwardAgent yes\n",
    )
    .expect("write ssh config");

    let imported = import_ssh_config_readonly(home.path());
    let vault_hosts = vec![VaultHostEntry {
        id: HostId(77),
        alias: "bastion-ro".to_owned(),
        label: Some("Bastion Override".to_owned()),
        hostname: "10.50.0.1".to_owned(),
        port: Some(22),
        user: Some("ops".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        tags: vec![],
        jump_chain: None,
        auth_mode: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: None,
        passphrase: None,
        totp_secret: Some(SecretString::new("JBSWY3DPEHPK3PXP")),
        forward_agent: Some(false),
        export_to_ssh_config: true,
        strict_danger_guard: true,
        auto_expect: true,
        auto_tmux_session: Some("ops".to_owned()),
        tmux_control_mode: false,
        proxy: None,
        auto_record_session: None,
    }];

    let merged = merge_vault_and_ssh_hosts(&vault_hosts, &imported.hosts);
    let summary = merged[0].to_summary();
    assert!(summary.has_saved_totp);
    assert!(
        !summary.forward_agent,
        "explicit Vault forward_agent = Some(false) must override ~/.ssh/config ForwardAgent yes"
    );
    assert!(summary.strict_danger_guard);
    assert!(summary.auto_expect);
    assert_eq!(summary.auto_tmux_session.as_deref(), Some("ops"));
    let dbg = format!("{summary:?}");
    assert!(
        !dbg.contains("JBSWY3DPEHPK3PXP"),
        "HostSummary must never contain plaintext totp_secret: {dbg}"
    );

    let report = export_managed_ssh_config_atomic(&ssh_dir, &vault_hosts).expect("export");
    let vard_conf = std::fs::read_to_string(&report.output_path).expect("read vard.conf");
    assert!(vard_conf.contains("ForwardAgent no"));
    assert!(!vard_conf.contains("JBSWY3DPEHPK3PXP"));
}

#[test]
fn proxy_command_imported_readonly_and_vault_proxy_secrets_never_exported_to_vard_conf() {
    use app_kernel::HostProxyMode;
    use vault_core::VaultProxyConfig;

    let home = TempDir::new().expect("temp home");
    let ssh_dir = home.path().join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create .ssh");
    let ssh_config_path = ssh_dir.join("config");
    let raw_config = "\
Host cf-edge
    HostName edge.corp.example
    User ops
    ProxyCommand cloudflared access ssh --hostname %h

Host direct-box
    HostName 10.0.0.10
    ProxyCommand none
";
    std::fs::write(&ssh_config_path, raw_config).expect("write ssh config");

    let imported = import_ssh_config_readonly(home.path());
    assert_eq!(imported.hosts.len(), 2);
    let cf = imported
        .hosts
        .iter()
        .find(|h| h.alias == "cf-edge")
        .expect("cf-edge imported");
    assert_eq!(
        cf.proxy_command.as_deref(),
        Some("cloudflared access ssh --hostname %h")
    );
    let direct = imported
        .hosts
        .iter()
        .find(|h| h.alias == "direct-box")
        .expect("direct-box imported");
    assert_eq!(direct.proxy_command, None);

    // 1. Read-only merge preserves ProxyCommand without modifying `~/.ssh/config`.
    let ro_merged = merge_vault_and_ssh_hosts(&[], &imported.hosts);
    let ro_cf = ro_merged
        .iter()
        .find(|h| h.alias == "cf-edge")
        .expect("merged cf-edge");
    assert_eq!(ro_cf.proxy.mode, HostProxyMode::ProxyCommand);
    assert_eq!(
        ro_cf.proxy.command.as_deref(),
        Some("cloudflared access ssh --hostname %h")
    );

    // 2. Vault SOCKS5 override replaces inherited ProxyCommand and stores password encrypted.
    let vault_hosts = vec![VaultHostEntry {
        id: HostId(88),
        alias: "cf-edge".to_owned(),
        label: Some("CF Edge Override".to_owned()),
        hostname: "edge.corp.example".to_owned(),
        port: Some(22),
        user: Some("ops".to_owned()),
        environment: Environment::Prod,
        group_id: None,
        tags: vec![],
        jump_chain: None,
        auth_mode: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: None,
        passphrase: None,
        totp_secret: None,
        forward_agent: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: Some(VaultProxyConfig {
            mode: HostProxyMode::Socks5,
            host: Some("127.0.0.1".to_owned()),
            port: Some(1080),
            username: Some("corp-user".to_owned()),
            password: Some(SecretString::new("SUPER-SECRET-PROXY-PW")),
            command: None,
        }),
        auto_record_session: None,
    }];

    let merged = merge_vault_and_ssh_hosts(&vault_hosts, &imported.hosts);
    let overridden = merged
        .iter()
        .find(|h| h.alias == "cf-edge")
        .expect("overridden cf-edge");
    let summary = overridden.to_summary();
    assert_eq!(summary.proxy.mode, HostProxyMode::Socks5);
    assert_eq!(summary.proxy.host.as_deref(), Some("127.0.0.1"));
    assert_eq!(summary.proxy.port, Some(1080));
    assert_eq!(summary.proxy.username.as_deref(), Some("corp-user"));
    assert!(summary.proxy.has_saved_password);
    assert!(!format!("{summary:?}").contains("SUPER-SECRET-PROXY-PW"));

    // 3. Managed `vard.conf` export MUST NEVER leak proxy credentials or modify `~/.ssh/config`.
    let report = export_managed_ssh_config_atomic(&ssh_dir, &vault_hosts).expect("export");
    let vard_conf = std::fs::read_to_string(&report.output_path).expect("read vard.conf");
    assert!(!vard_conf.contains("SUPER-SECRET-PROXY-PW"));
    assert!(!vard_conf.contains("corp-user"));
    assert_eq!(
        std::fs::read_to_string(&ssh_config_path).expect("read ssh config"),
        raw_config,
        "~/.ssh/config must remain strictly untouched"
    );
}

#[test]
fn certificate_file_imports_readonly_merges_persists_in_vault_and_exports_to_vard_conf() {
    use std::sync::Arc;
    use vault_core::{InMemorySecretStore, VaultSession};

    let home = TempDir::new().expect("temp home");
    let ssh_dir = home.path().join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create .ssh");
    let ssh_config_path = ssh_dir.join("config");
    let raw_config = "\
Host ca-bastion
    HostName 10.60.0.1
    User ops
    IdentityFile ~/.ssh/id_ca_ops
    CertificateFile ~/.ssh/id_ca_ops-cert.pub
";
    std::fs::write(&ssh_config_path, raw_config).expect("write ssh config");

    // 1. Read-only import captures `CertificateFile` without touching `~/.ssh/config`.
    let imported = import_ssh_config_readonly(home.path());
    assert_eq!(imported.hosts.len(), 1);
    let imp = &imported.hosts[0];
    assert_eq!(imp.alias, "ca-bastion");
    assert!(
        imp.certificate_file
            .as_deref()
            .is_some_and(|p| p.ends_with("id_ca_ops-cert.pub")),
        "expected CertificateFile imported, got {:?}",
        imp.certificate_file
    );

    // 2. Partial Vault override with `certificate_file: None` inherits imported CertificateFile.
    let vault_entry = VaultHostEntry {
        id: HostId(91),
        alias: "ca-bastion".to_owned(),
        label: Some("CA Bastion".to_owned()),
        hostname: String::new(),
        port: None,
        user: None,
        environment: Environment::Prod,
        group_id: None,
        tags: vec!["ca".to_owned()],
        jump_chain: None,
        auth_mode: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: None,
        passphrase: None,
        totp_secret: None,
        forward_agent: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: None,
        auto_record_session: None,
    };
    let merged_inherit =
        merge_vault_and_ssh_hosts(std::slice::from_ref(&vault_entry), &imported.hosts);
    assert!(
        merged_inherit[0]
            .certificate_file
            .as_deref()
            .is_some_and(|p| p.ends_with("id_ca_ops-cert.pub"))
    );

    // 3. Explicit Vault `certificate_file` persists across encrypted Vault save/reopen and exports to `config.d/vard.conf`.
    let mut explicit = vault_entry;
    explicit.hostname = "10.60.0.1".to_owned();
    explicit.identity_file = Some("~/.ssh/id_ca_ops".to_owned());
    explicit.certificate_file = Some("~/.ssh/custom-prod-cert.pub".to_owned());

    let vault_path = home.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());
    let mut session = VaultSession::init_default(&vault_path, store.clone(), 1.0).expect("init");
    session.data_mut().unwrap().hosts.push(explicit.clone());
    session.save().expect("save vault");
    drop(session);

    let reopened = VaultSession::open(&vault_path, store, 2.0).expect("reopen vault");
    assert_eq!(
        reopened.data().unwrap().hosts[0]
            .certificate_file
            .as_deref(),
        Some("~/.ssh/custom-prod-cert.pub")
    );

    let report = export_managed_ssh_config_atomic(&ssh_dir, &[explicit]).expect("export vard.conf");
    let vard_conf = std::fs::read_to_string(&report.output_path).expect("read vard.conf");
    assert!(
        vard_conf.contains("CertificateFile ~/.ssh/custom-prod-cert.pub"),
        "expected CertificateFile directive in vard.conf:\n{vard_conf}"
    );

    // Verify exported vard.conf parses cleanly with ssh2-config.
    let mut cursor = std::io::Cursor::new(vard_conf.as_bytes());
    let parsed = ssh2_config::SshConfig::default()
        .home_dir(home.path())
        .parse(&mut cursor, ssh2_config::ParseRule::STRICT)
        .expect("vard.conf with CertificateFile must parse strictly");
    let q = parsed.query("ca-bastion");
    assert!(
        q.certificate_file
            .as_ref()
            .and_then(|v| v.first())
            .is_some_and(|p| p.to_string_lossy().ends_with("custom-prod-cert.pub"))
    );

    // Red Line #7: ~/.ssh/config remains strictly untouched!
    assert_eq!(
        std::fs::read_to_string(&ssh_config_path).expect("read ssh config"),
        raw_config
    );
}
