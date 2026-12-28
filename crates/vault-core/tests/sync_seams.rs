use app_kernel::{Environment, HostId};
use vault_core::{
    GroupId, HostGroup, SecretString, SnippetId, SnippetRecord, TunnelId, TunnelKind, TunnelRecord,
    VaultData, VaultHostEntry, sync::*,
};

#[derive(Default)]
struct Store {
    bytes: Vec<u8>,
    writes: usize,
}

impl SyncTransport for Store {
    fn pull(&mut self) -> Result<Option<RemoteBlob>, String> {
        Ok((self.writes > 0).then(|| RemoteBlob {
            bytes: self.bytes.clone(),
            revision: self.writes.to_string(),
        }))
    }
    fn push(&mut self, expected: Option<&str>, encrypted: &[u8]) -> Result<(), String> {
        assert_eq!(
            expected,
            (self.writes > 0)
                .then(|| self.writes.to_string())
                .as_deref()
        );
        self.bytes = encrypted.to_vec();
        self.writes += 1;
        Ok(())
    }
}

fn group(id: u64, name: &str) -> HostGroup {
    HostGroup {
        id: GroupId(id),
        name: name.into(),
        parent_id: None,
    }
}

#[test]
fn push_pull_only_moves_ciphertext_and_preserves_local_settings() {
    let mut store = Store::default();
    let mut source = VaultData::default();
    source.groups.push(group(1, "internal-prod"));
    source.hosts.push(VaultHostEntry {
        id: HostId(10),
        alias: "prod-db-primary".into(),
        label: Some("Primary DB".into()),
        hostname: "10.99.88.77".into(),
        port: Some(22),
        user: Some("opsadmin".into()),
        environment: Environment::Prod,
        group_id: Some(GroupId(1)),
        tags: vec!["db".into()],
        jump_chain: None,
        auth_mode: None,
        identity_file: Some("/home/ops/.ssh/id_prod_secret".into()),
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: Some(SecretString::new("super-secret-prod-pass")),
        passphrase: Some(SecretString::new("super-secret-key-phrase")),
        totp_secret: Some(SecretString::new("JBSWY3DPEHPK3PXP")),
        forward_agent: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: None,
        auto_record_session: None,
    });
    source.snippets.push(SnippetRecord {
        id: SnippetId(20),
        name: "restart-db".into(),
        body: "systemctl reload postgresql-secret-unit".into(),
        tags: vec!["prod".into()],
        group_id: Some(GroupId(1)),
    });
    source.tunnels.push(TunnelRecord {
        id: TunnelId(30),
        name: "prod-pg-tunnel".into(),
        host_id: HostId(10),
        kind: TunnelKind::Local {
            bind_addr: "127.0.0.1".into(),
            bind_port: 15432,
            target_host: "127.0.0.1".into(),
            target_port: 5432,
        },
        auto_start: false,
    });
    source.settings.session_log_dir = Some("private-local-directory".into());
    let key = SecretString::new("test sync passphrase");
    assert!(
        synchronize(&mut source, &key, &mut store, 10, &[])
            .unwrap()
            .is_empty()
    );
    let encrypted = std::str::from_utf8(&store.bytes).unwrap();
    for secret in [
        "internal-prod",
        "prod-db-primary",
        "10.99.88.77",
        "super-secret-prod-pass",
        "super-secret-key-phrase",
        "JBSWY3DPEHPK3PXP",
        "id_prod_secret",
        "postgresql-secret-unit",
        "prod-pg-tunnel",
        key.expose(),
    ] {
        assert!(!encrypted.contains(secret), "wire leaked {secret}");
    }
    let mut target = VaultData::default();
    assert!(
        synchronize(&mut target, &key, &mut store, 11, &[])
            .unwrap()
            .is_empty()
    );
    assert_eq!(target.groups, source.groups);
    assert_eq!(target.hosts, source.hosts);
    assert_eq!(target.snippets, source.snippets);
    assert_eq!(target.tunnels, source.tunnels);
    assert!(target.settings.session_log_dir.is_none());
    assert_eq!(store.writes, 1);
    assert_eq!(target.sync.last_synced, Some(11));
    assert!(
        synchronize(
            &mut target,
            &SecretString::new("incorrect passphrase"),
            &mut store,
            12,
            &[]
        )
        .is_err()
    );
    assert_eq!(target.sync.last_synced, Some(11));
    assert_eq!(store.writes, 1);
}

#[test]
fn three_way_merge_propagates_tombstones_and_requires_fresh_conflict_choices() {
    let mut remote = Store::default();
    let mut a = VaultData::default();
    a.groups
        .extend([group(1, "A"), group(2, "B"), group(3, "C")]);
    let key = SecretString::new("sync test key");
    let mut run = |data: &mut VaultData, now, choices: &[Resolution]| {
        synchronize(data, &key, &mut remote, now, choices).unwrap()
    };
    assert!(run(&mut a, 10, &[]).is_empty());
    let mut b = a.clone();
    a.groups[0].name = "remote".into();
    a.groups.remove(2);
    b.groups[1].name = "local".into();
    assert!(run(&mut a, 11, &[]).is_empty());
    assert!(run(&mut b, 12, &[]).is_empty());
    assert_eq!(b.groups, [group(1, "remote"), group(2, "local")]);
    assert!(run(&mut a, 13, &[]).is_empty());
    assert_eq!(a.groups, b.groups);
    a.groups[1].name = "first".into();
    b.groups[1].name = "second".into();
    assert!(run(&mut a, 14, &[]).is_empty());
    let conflict = run(&mut b, 15, &[]);
    assert_eq!(conflict.len(), 1);
    assert_eq!(conflict[0].key, "group/2");
    assert_eq!(b.groups[1].name, "second");
    a.groups.remove(1);
    assert!(run(&mut a, 16, &[]).is_empty());
    let stale = run(&mut b, 17, &[conflict[0].resolve(true)]);
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].remote, "已删除");
    assert!(run(&mut b, 18, &[stale[0].resolve(false)]).is_empty());
    assert!(run(&mut a, 19, &[]).is_empty());
    assert_eq!(a.groups[1].name, "second");
}

#[test]
fn synced_folder_rejects_stale_writers_and_replayed_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let mut folder = FolderTransport::new(dir.path()).unwrap();
    let key = SecretString::new("test folder sync");
    let mut data: VaultData = serde_json::from_str(r#"{"schema_version":1}"#).unwrap();
    data.groups
        .extend([group(2, "original"), group(10, "second")]);
    assert!(
        synchronize(&mut data, &key, &mut folder, 1, &[])
            .unwrap()
            .is_empty()
    );
    assert_eq!(data.groups[0].id, GroupId(2));
    let old = folder.pull().unwrap().unwrap();
    data.groups[0].name = "saved".into();
    assert!(
        synchronize(&mut data, &key, &mut folder, 2, &[])
            .unwrap()
            .is_empty()
    );
    assert!(folder.push(Some(&old.revision), &old.bytes).is_err());
    let latest = folder.pull().unwrap().unwrap();
    folder.push(Some(&latest.revision), &old.bytes).unwrap();
    assert!(synchronize(&mut data, &key, &mut folder, 3, &[]).is_err());
    assert_eq!(data.groups[0].name, "saved");
    assert_eq!(data.sync.last_synced, Some(2));
}
