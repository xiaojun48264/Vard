use std::fs;
use std::sync::Arc;

use app_kernel::{Environment, HostAuthMode, HostId, TunnelId};
use tempfile::TempDir;
use vault_core::{
    ClientImportConflictPolicy, GroupId, HostGroup, ImportCredentialStatus, InMemorySecretStore,
    SecretString, TunnelKind, TunnelRecord, VaultData, VaultHostEntry, VaultSession,
    apply_client_import, parse_finalshell_directory, parse_xshell_directory,
};

fn utf16le_with_bom(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn write_xshell_fixtures(root: &std::path::Path) {
    let prod_dir = root.join("Production").join("EU");
    fs::create_dir_all(&prod_dir).unwrap();
    fs::write(
        prod_dir.join("prod-db.xsh"),
        "[CONNECTION]\nHost=10.20.0.10\nPort=2222\nUserName=ops\n\
         [CONNECTION:AUTHENTICATION]\nPassword=enc:ABCDEF0123456789ABCDEF0123456789\n\
         [FORWARDING]\nLocalForward=8080:127.0.0.1:80\n\
         RemoteForward=9000:127.0.0.1:3000\nDynamicForward=1080\n",
    )
    .unwrap();

    let dev_dir = root.join("Development");
    fs::create_dir_all(&dev_dir).unwrap();
    fs::write(
        dev_dir.join("dev-web.xsh"),
        utf16le_with_bom(
            "[CONNECTION]\nHost=dev.example.com\nPort=22\nUserName=dev\nPassword=plain-secret\n\
             [FORWARDING]\nSSH_ForwardingRules=-L 5432:db.internal:5432; -D 127.0.0.1:1081\n",
        ),
    )
    .unwrap();

    let broken_dir = root.join("Broken");
    fs::create_dir_all(&broken_dir).unwrap();
    fs::write(broken_dir.join("broken.xsh"), [0xFF, 0xFF, 0xFF]).unwrap();
    fs::write(broken_dir.join("nohost.xsh"), "[CONNECTION]\nPort=22\n").unwrap();
}

fn write_finalshell_fixtures(root: &std::path::Path) {
    let conn = root.join("conn");
    fs::create_dir_all(conn.join("TeamA")).unwrap();
    fs::write(
        conn.join("TeamA").join("prod-api.json"),
        r#"{
            "name": "prod-api",
            "host": "10.30.0.5",
            "port": 2200,
            "user_name": "deploy",
            "group": "TeamA/Prod",
            "password": "encrypted:abcdef",
            "port_forwarding_list": [
                {"type": "local", "local_host": "127.0.0.1", "local_port": 8080, "remote_host": "10.30.0.5", "remote_port": 80},
                {"type": "remote", "bind_port": 9000, "target_host": "127.0.0.1", "target_port": 3000},
                {"type": "dynamic", "bind_port": 1080}
            ],
            "tunnels": ["-L 5432:db.internal:5432"]
        }"#,
    )
    .unwrap();
    fs::write(
        conn.join("bundle.json"),
        r#"{
            "connections": [
                {
                    "name": "staging-web",
                    "host": "staging.example.com",
                    "port": "2222",
                    "user": "tester",
                    "group_name": "Staging",
                    "password": "plain-secret",
                    "tunnels": [{"kind": "local", "local_port": 7000, "remote_host": "127.0.0.1", "remote_port": 7001}]
                }
            ]
        }"#,
    )
    .unwrap();
    fs::write(conn.join("bad.json"), "{not valid json").unwrap();
    fs::write(conn.join("nohost.json"), r#"{"name":"missing","port":22}"#).unwrap();
}

#[test]
fn xshell_parser_handles_utf8_utf16le_nested_groups_tunnels_and_flags_credentials() {
    let tmp = TempDir::new().unwrap();
    write_xshell_fixtures(tmp.path());
    let report = parse_xshell_directory(tmp.path());

    assert_eq!(report.hosts.len(), 2, "warnings: {:?}", report.warnings);
    assert!(report.skipped_files >= 2);
    assert!(!report.warnings.is_empty());

    let prod = report
        .hosts
        .iter()
        .find(|host| host.alias == "prod-db")
        .expect("prod-db parsed");
    assert_eq!(prod.hostname, "10.20.0.10");
    assert_eq!(prod.port, 2222);
    assert_eq!(prod.user.as_deref(), Some("ops"));
    assert_eq!(prod.group_path.as_deref(), Some("Production/EU"));
    assert_eq!(
        prod.credential_status,
        ImportCredentialStatus::UnsupportedEncryptedBlob
    );
    assert_eq!(prod.tunnels.len(), 3);
    assert!(prod.tunnels.iter().any(|t| matches!(
        &t.kind,
        TunnelKind::Local { bind_addr, bind_port: 8080, target_host, target_port: 80 }
            if bind_addr == "127.0.0.1" && target_host == "127.0.0.1"
    )));
    assert!(prod.tunnels.iter().any(|t| matches!(
        &t.kind,
        TunnelKind::Remote { bind_port: 9000, target_host, target_port: 3000, .. }
            if target_host == "127.0.0.1"
    )));
    assert!(prod.tunnels.iter().any(|t| matches!(
        &t.kind,
        TunnelKind::Dynamic { bind_addr, bind_port: 1080 } if bind_addr == "127.0.0.1"
    )));

    let dev = report
        .hosts
        .iter()
        .find(|host| host.alias == "dev-web")
        .expect("dev-web parsed from UTF-16LE");
    assert_eq!(dev.hostname, "dev.example.com");
    assert_eq!(dev.port, 22);
    assert_eq!(dev.user.as_deref(), Some("dev"));
    assert_eq!(dev.group_path.as_deref(), Some("Development"));
    assert_eq!(
        dev.credential_status,
        ImportCredentialStatus::NeedsUserInput
    );
    assert_eq!(dev.tunnels.len(), 2);
    assert!(dev.tunnels.iter().any(|t| matches!(
        &t.kind,
        TunnelKind::Local { bind_port: 5432, target_host, target_port: 5432, .. }
            if target_host == "db.internal"
    )));
    assert!(dev.tunnels.iter().any(|t| matches!(
        &t.kind,
        TunnelKind::Dynamic { bind_addr, bind_port: 1081 } if bind_addr == "127.0.0.1"
    )));

    let groups = report.group_paths();
    assert!(groups.contains(&"Production".to_owned()));
    assert!(groups.contains(&"Production/EU".to_owned()));
    assert!(groups.contains(&"Development".to_owned()));
    assert_eq!(report.tunnel_count(), 5);

    let debug = format!("{report:?}");
    assert!(!debug.contains("plain-secret"));
    assert!(!debug.contains("enc:ABCDEF"));
}

#[test]
fn finalshell_parser_handles_conn_json_bundles_groups_tunnels_and_malformed_inputs() {
    let tmp = TempDir::new().unwrap();
    write_finalshell_fixtures(tmp.path());
    let report = parse_finalshell_directory(tmp.path());

    assert_eq!(report.hosts.len(), 2, "warnings: {:?}", report.warnings);
    assert!(report.skipped_files >= 2);
    assert!(!report.warnings.is_empty());

    let api = report
        .hosts
        .iter()
        .find(|host| host.alias == "prod-api")
        .expect("prod-api parsed");
    assert_eq!(api.hostname, "10.30.0.5");
    assert_eq!(api.port, 2200);
    assert_eq!(api.user.as_deref(), Some("deploy"));
    assert_eq!(api.group_path.as_deref(), Some("TeamA/Prod"));
    assert_eq!(
        api.credential_status,
        ImportCredentialStatus::UnsupportedEncryptedBlob
    );
    assert_eq!(api.tunnels.len(), 4);

    let staging = report
        .hosts
        .iter()
        .find(|host| host.alias == "staging-web")
        .expect("staging-web parsed from bundle");
    assert_eq!(staging.hostname, "staging.example.com");
    assert_eq!(staging.port, 2222);
    assert_eq!(staging.user.as_deref(), Some("tester"));
    assert_eq!(staging.group_path.as_deref(), Some("Staging"));
    assert_eq!(
        staging.credential_status,
        ImportCredentialStatus::NeedsUserInput
    );
    assert_eq!(staging.tunnels.len(), 1);
    assert!(matches!(
        &staging.tunnels[0].kind,
        TunnelKind::Local { bind_port: 7000, target_host, target_port: 7001, .. }
            if target_host == "127.0.0.1"
    ));

    let debug = format!("{report:?}");
    assert!(!debug.contains("plain-secret"));
    assert!(!debug.contains("encrypted:abcdef"));
}

fn existing_vault_data() -> VaultData {
    let mut data = VaultData::default();
    data.groups.push(HostGroup {
        id: GroupId(1),
        name: "Existing".to_owned(),
        parent_id: None,
    });
    data.hosts.push(VaultHostEntry {
        id: HostId(10),
        alias: "prod-api".to_owned(),
        label: Some("existing label".to_owned()),
        hostname: "old.example.com".to_owned(),
        port: Some(22),
        user: Some("olduser".to_owned()),
        environment: Environment::Prod,
        group_id: Some(GroupId(1)),
        tags: vec!["keep".to_owned()],
        jump_chain: None,
        auth_mode: Some(HostAuthMode::Password),
        identity_file: Some("~/.ssh/id_ed25519".to_owned()),
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: Some(SecretString::new("keep-secret")),
        passphrase: None,
        totp_secret: None,
        forward_agent: Some(true),
        export_to_ssh_config: true,
        strict_danger_guard: true,
        auto_expect: true,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: None,
        auto_record_session: None,
    });
    data.hosts.push(VaultHostEntry {
        id: HostId(11),
        alias: "other".to_owned(),
        label: None,
        hostname: "other.example.com".to_owned(),
        port: None,
        user: None,
        environment: Environment::Dev,
        group_id: None,
        tags: Vec::new(),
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
    });
    data.tunnels.push(TunnelRecord {
        id: TunnelId(1),
        host_id: HostId(10),
        name: "existing-tunnel".to_owned(),
        kind: TunnelKind::Dynamic {
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 9999,
        },
        auto_start: true,
    });
    data
}

fn import_report_with_existing_alias() -> vault_core::ClientImportReport {
    let tmp = TempDir::new().unwrap();
    write_xshell_fixtures(tmp.path());
    // Replace fixtures with a compact report matching the existing prod-api alias plus one new host.
    let root = tmp.path().join("compact");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(root.join("TeamA")).unwrap();
    fs::write(
        root.join("prod-api.xsh"),
        "[CONNECTION]\nHost=new.example.com\nPort=2200\nUserName=newuser\n\
         [FORWARDING]\nLocalForward=8080:127.0.0.1:80\n",
    )
    .unwrap();
    fs::write(
        root.join("TeamA").join("new-host.xsh"),
        "[CONNECTION]\nHost=10.0.0.9\nPort=22\nUserName=ops\n",
    )
    .unwrap();
    parse_xshell_directory(&root)
}

#[test]
fn conflict_policies_are_deterministic_and_preserve_existing_vault_entries_and_secrets() {
    let report = import_report_with_existing_alias();
    assert_eq!(report.hosts.len(), 2);

    // 1. SkipDuplicate: existing alias skipped; new host + nested group + tunnel added.
    let mut skip = existing_vault_data();
    let skip_summary = apply_client_import(
        &mut skip,
        &report,
        ClientImportConflictPolicy::SkipDuplicate,
        1_700_000_000.0,
    );
    assert_eq!(skip_summary.skipped_hosts, 1);
    assert_eq!(skip_summary.added_hosts, 1);
    assert_eq!(skip_summary.added_groups, 1);
    assert_eq!(skip_summary.added_tunnels, 0);
    let existing = skip.hosts.iter().find(|h| h.alias == "prod-api").unwrap();
    assert_eq!(existing.hostname, "old.example.com");
    assert_eq!(existing.password.as_ref().unwrap().expose(), "keep-secret");
    assert_eq!(existing.auth_mode, Some(HostAuthMode::Password));
    assert_eq!(existing.forward_agent, Some(true));
    assert!(
        skip.hosts
            .iter()
            .any(|h| h.alias == "new-host" && h.hostname == "10.0.0.9")
    );
    assert_eq!(
        skip.hosts.iter().filter(|h| h.alias == "prod-api").count(),
        1
    );
    assert_eq!(skip.tunnels.len(), 1);

    // 2. RenameImported: deterministic unique alias; existing untouched; tunnel imported.
    let mut rename = existing_vault_data();
    let rename_summary = apply_client_import(
        &mut rename,
        &report,
        ClientImportConflictPolicy::RenameImported,
        1_700_000_000.0,
    );
    assert_eq!(rename_summary.skipped_hosts, 0);
    assert_eq!(rename_summary.added_hosts, 2);
    assert_eq!(rename_summary.added_tunnels, 1);
    let renamed = rename
        .hosts
        .iter()
        .find(|h| h.alias == "prod-api-imported")
        .expect("renamed imported host");
    assert_eq!(renamed.hostname, "new.example.com");
    assert_eq!(renamed.port, Some(2200));
    assert_eq!(renamed.user.as_deref(), Some("newuser"));
    assert_eq!(renamed.auth_mode, None);
    assert!(renamed.password.is_none());
    let existing = rename.hosts.iter().find(|h| h.alias == "prod-api").unwrap();
    assert_eq!(existing.hostname, "old.example.com");
    assert_eq!(existing.password.as_ref().unwrap().expose(), "keep-secret");
    assert!(
        rename
            .tunnels
            .iter()
            .any(|t| t.host_id == renamed.id && t.name.contains("-L"))
    );

    let mut rename_again = existing_vault_data();
    apply_client_import(
        &mut rename_again,
        &report,
        ClientImportConflictPolicy::RenameImported,
        1_700_000_000.0,
    );
    assert_eq!(rename, rename_again, "rename policy must be deterministic");

    // 3. MergeUpdate: updates non-secret fields, preserves secrets/auth mode/existing tunnel, adds new tunnel.
    let mut merge = existing_vault_data();
    let merge_summary = apply_client_import(
        &mut merge,
        &report,
        ClientImportConflictPolicy::MergeUpdate,
        1_700_000_000.0,
    );
    assert_eq!(merge_summary.updated_hosts, 1);
    assert_eq!(merge_summary.added_hosts, 1);
    assert_eq!(merge_summary.added_tunnels, 1);
    let merged = merge.hosts.iter().find(|h| h.alias == "prod-api").unwrap();
    assert_eq!(merged.id, HostId(10));
    assert_eq!(merged.hostname, "new.example.com");
    assert_eq!(merged.port, Some(2200));
    assert_eq!(merged.user.as_deref(), Some("newuser"));
    assert_eq!(merged.password.as_ref().unwrap().expose(), "keep-secret");
    assert_eq!(merged.auth_mode, Some(HostAuthMode::Password));
    assert_eq!(merged.identity_file.as_deref(), Some("~/.ssh/id_ed25519"));
    assert_eq!(merged.forward_agent, Some(true));
    assert_eq!(merged.label.as_deref(), Some("existing label"));
    assert_eq!(
        merged.group_id,
        Some(GroupId(1)),
        "existing group preserved"
    );
    assert_eq!(
        merge.tunnels.len(),
        2,
        "existing tunnel preserved + new tunnel added"
    );
    assert!(
        merge
            .tunnels
            .iter()
            .any(|t| t.id == TunnelId(1) && t.name == "existing-tunnel")
    );
    assert_eq!(
        merge.hosts.iter().filter(|h| h.alias == "prod-api").count(),
        1
    );
    assert!(
        merge
            .hosts
            .iter()
            .any(|h| h.alias == "other" && h.hostname == "other.example.com")
    );
    assert!(
        merge
            .groups
            .iter()
            .any(|g| g.id == GroupId(1) && g.name == "Existing")
    );
}

#[test]
fn duplicate_aliases_within_same_batch_resolve_deterministically_per_policy() {
    let tmp = TempDir::new().unwrap();
    fs::write(
        tmp.path().join("batch-dup.xsh"),
        "[CONNECTION]\nHost=10.0.0.1\nUserName=one\n",
    )
    .unwrap();
    // Different file name required by Xshell layout; craft report directly for same-alias batch.
    let report = vault_core::ClientImportReport {
        hosts: vec![
            vault_core::ImportedHost {
                alias: "batch-dup".to_owned(),
                hostname: "10.0.0.1".to_owned(),
                port: 22,
                user: Some("one".to_owned()),
                group_path: None,
                tunnels: Vec::new(),
                credential_status: ImportCredentialStatus::None,
                source_file: "a.xsh".to_owned(),
            },
            vault_core::ImportedHost {
                alias: "BATCH-DUP".to_owned(),
                hostname: "10.0.0.2".to_owned(),
                port: 22,
                user: Some("two".to_owned()),
                group_path: None,
                tunnels: Vec::new(),
                credential_status: ImportCredentialStatus::None,
                source_file: "b.xsh".to_owned(),
            },
        ],
        warnings: Vec::new(),
        skipped_files: 0,
    };
    let _ = tmp;

    let mut skip = VaultData::default();
    let summary = apply_client_import(
        &mut skip,
        &report,
        ClientImportConflictPolicy::SkipDuplicate,
        0.0,
    );
    assert_eq!(summary.added_hosts, 1);
    assert_eq!(summary.skipped_hosts, 1);
    assert_eq!(skip.hosts.len(), 1);
    assert_eq!(skip.hosts[0].hostname, "10.0.0.1");

    let mut rename = VaultData::default();
    let summary = apply_client_import(
        &mut rename,
        &report,
        ClientImportConflictPolicy::RenameImported,
        0.0,
    );
    assert_eq!(summary.added_hosts, 2);
    let aliases: Vec<&str> = rename.hosts.iter().map(|h| h.alias.as_str()).collect();
    assert_eq!(aliases, vec!["batch-dup", "BATCH-DUP-imported"]);

    let mut merge = VaultData::default();
    let summary = apply_client_import(
        &mut merge,
        &report,
        ClientImportConflictPolicy::MergeUpdate,
        0.0,
    );
    assert_eq!(summary.added_hosts, 1);
    assert_eq!(summary.updated_hosts, 1);
    assert_eq!(merge.hosts.len(), 1);
    assert_eq!(merge.hosts[0].alias, "batch-dup");
    assert_eq!(merge.hosts[0].hostname, "10.0.0.2");
    assert_eq!(merge.hosts[0].user.as_deref(), Some("two"));
}

#[test]
fn import_commit_is_encrypted_atomic_and_never_modifies_user_ssh_config() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let ssh_config = ssh_dir.join("config");
    let original_config = "Host keep\n  HostName 1.2.3.4\n  User keep\n";
    fs::write(&ssh_config, original_config).unwrap();

    let xshell_root = tmp.path().join("xshell");
    write_xshell_fixtures(&xshell_root);
    let report = parse_xshell_directory(&xshell_root);
    assert_eq!(report.hosts.len(), 2);

    let vault_path = tmp.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());
    let mut session = VaultSession::init_default(&vault_path, store.clone(), 0.0).unwrap();
    let summary = apply_client_import(
        session.data_mut().unwrap(),
        &report,
        ClientImportConflictPolicy::SkipDuplicate,
        1_700_000_000.0,
    );
    assert!(summary.has_changes());
    session.save().unwrap();

    let encrypted_bytes = fs::read(&vault_path).unwrap();
    let text = String::from_utf8_lossy(&encrypted_bytes);
    assert!(
        !text.contains("prod-db"),
        "vault file must not leak plaintext host aliases"
    );
    assert!(!text.contains("10.20.0.10"));
    assert!(!text.contains("plain-secret"));

    let reopened = VaultSession::open(&vault_path, store, 0.0).unwrap();
    assert!(reopened.is_unlocked());
    let data = reopened.data().unwrap();
    assert_eq!(data.hosts.len(), 2);
    assert!(data.groups.iter().any(|g| g.name == "Production"));
    assert!(data.groups.iter().any(|g| g.name == "EU"));
    assert_eq!(data.tunnels.len(), 5);
    let dev = data.hosts.iter().find(|h| h.alias == "dev-web").unwrap();
    assert!(dev.password.is_none());
    assert_eq!(dev.auth_mode, Some(HostAuthMode::PasswordPrompt));

    assert_eq!(
        fs::read_to_string(&ssh_config).unwrap(),
        original_config,
        "~/.ssh/config must remain strictly read-only (ADR-0002)"
    );
}

#[test]
fn xshell_parser_supports_native_indexed_connection_ssh_tunneling_section() {
    let tmp = TempDir::new().unwrap();
    let xsh = tmp.path().join("bastion.xsh");
    fs::write(
        &xsh,
        "[CONNECTION]\r\nHost=10.0.1.20\r\nPort=2222\r\n[CONNECTION:AUTHENTICATION]\r\nUserName=ops\r\n[CONNECTION:SSH:TUNNELING]\r\nCount=3\r\nForwarding_0_Type=0\r\nForwarding_0_SourceHost=127.0.0.1\r\nForwarding_0_SourcePort=15432\r\nForwarding_0_DestHost=db.internal\r\nForwarding_0_DestPort=5432\r\nForwarding_1_Type=1\r\nForwarding_1_SourcePort=9090\r\nForwarding_1_DestHost=127.0.0.1\r\nForwarding_1_DestPort=8080\r\nForwarding_2_Type=2\r\nForwarding_2_SourceHost=127.0.0.1\r\nForwarding_2_SourcePort=1080\r\n",
    )
    .unwrap();
    let report = parse_xshell_directory(tmp.path());
    assert_eq!(report.hosts.len(), 1);
    let host = &report.hosts[0];
    assert_eq!(host.hostname, "10.0.1.20");
    assert_eq!(host.port, 2222);
    assert_eq!(host.user.as_deref(), Some("ops"));
    assert_eq!(host.tunnels.len(), 3);
    assert!(matches!(
        &host.tunnels[0].kind,
        TunnelKind::Local {
            bind_port: 15432,
            target_port: 5432,
            ..
        }
    ));
    assert!(matches!(
        &host.tunnels[1].kind,
        TunnelKind::Remote {
            bind_port: 9090,
            target_port: 8080,
            ..
        }
    ));
    assert!(matches!(
        &host.tunnels[2].kind,
        TunnelKind::Dynamic {
            bind_port: 1080,
            ..
        }
    ));
}

#[test]
fn xshell_parser_ignores_proxy_section_detects_base64_secrets_ipv6_tunnels_and_caps_size() {
    let tmp = TempDir::new().unwrap();
    // 1. [CONNECTION:PROXY] before [CONNECTION] must not hijack hostname/port/user;
    //    Base64 password containing G-Z/g-z must be flagged UnsupportedEncryptedBlob;
    //    IPv6 bracketed tunnel rules must parse cleanly.
    let xsh = tmp.path().join("edge-ipv6.xsh");
    fs::write(
        &xsh,
        "[CONNECTION:PROXY]\r\nHost=proxy.corp.local\r\nPort=3128\r\nUserName=proxyuser\r\n[CONNECTION]\r\nHost=10.99.0.12\r\nPort=2222\r\n[CONNECTION:AUTHENTICATION]\r\nUserName=deploy\r\nPassword=SGVsbG9Xb3JsZFRoaXNJc0Jhc2U2NEVuY3J5cHRlZEJsb2I=\r\n[CONNECTION:SSH:TUNNELING]\r\nLocalForward=-L [::1]:8443:[2001:db8::1]:443\r\nDynamicForward=-D [::1]:1080\r\n",
    )
    .unwrap();

    // 2. Oversized .xsh (>8 MiB) must be skipped cleanly with a warning.
    let huge = tmp.path().join("huge.xsh");
    fs::write(&huge, vec![b'A'; 8 * 1024 * 1024 + 64]).unwrap();

    let report = parse_xshell_directory(tmp.path());
    assert_eq!(report.hosts.len(), 1);
    assert_eq!(report.skipped_files, 1);
    assert!(
        report.warnings.iter().any(|w| w.contains("超过上限")),
        "expected oversized warning, got: {:?}",
        report.warnings
    );

    let host = &report.hosts[0];
    assert_eq!(host.hostname, "10.99.0.12");
    assert_eq!(host.port, 2222);
    assert_eq!(host.user.as_deref(), Some("deploy"));
    assert_eq!(
        host.credential_status,
        ImportCredentialStatus::UnsupportedEncryptedBlob
    );
    assert_eq!(host.tunnels.len(), 2);
    assert!(matches!(
        &host.tunnels[0].kind,
        TunnelKind::Local {
            bind_addr,
            bind_port: 8443,
            target_host,
            target_port: 443,
        } if bind_addr == "::1" && target_host == "2001:db8::1"
    ));
    assert!(matches!(
        &host.tunnels[1].kind,
        TunnelKind::Dynamic {
            bind_addr,
            bind_port: 1080,
        } if bind_addr == "::1"
    ));
}

#[test]
fn xshell_parser_skips_symlink_and_windows_ntfs_junction_directories() {
    let import_root = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();

    fs::write(
        import_root.path().join("local.xsh"),
        "[CONNECTION]\r\nHost=10.10.0.1\r\nPort=22\r\n[CONNECTION:AUTHENTICATION]\r\nUserName=ops\r\n",
    )
    .unwrap();
    fs::write(
        outside.path().join("escaped.xsh"),
        "[CONNECTION]\r\nHost=10.99.99.99\r\nPort=22\r\n[CONNECTION:AUTHENTICATION]\r\nUserName=root\r\n",
    )
    .unwrap();

    let linked_dir = import_root.path().join("linked");
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &linked_dir.to_string_lossy(),
                &outside.path().to_string_lossy(),
            ])
            .status()
            .expect("create NTFS directory junction");
        assert!(status.success(), "mklink /J must succeed");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.path(), &linked_dir).expect("create symlink dir");
    }

    let report = parse_xshell_directory(import_root.path());
    assert_eq!(
        report.hosts.len(),
        1,
        "must only import local.xsh and never traverse symlink/NTFS junction"
    );
    assert_eq!(report.hosts[0].hostname, "10.10.0.1");
}
