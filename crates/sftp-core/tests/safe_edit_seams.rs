use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use app_kernel::{HostId, PaneId, SftpEditId, SftpEvent, TabId};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};
use sftp_core::{
    SafeEditConfig, SafeEditManager, SftpClient, SweepReport, sweep_stale_edit_sessions,
};
use ssh_core::{AuthChallengeKind, AuthResponse, SessionPool, SshAuthMethod, SshConnectConfig};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

struct LocalFsSftpHandler {
    root: PathBuf,
    next_handle: AtomicU64,
    open_files: HashMap<SftpHandle, fs::File>,
    open_dirs: HashMap<SftpHandle, Option<Vec<File>>>,
}

impl LocalFsSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_handle: AtomicU64::new(1),
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
        }
    }

    fn resolve_path(&self, remote_path: &str) -> Result<(PathBuf, String), StatusCode> {
        let mut rel = Vec::new();
        for seg in remote_path.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    rel.pop();
                }
                part => rel.push(part),
            }
        }
        let mut host_path = self.root.clone();
        for part in &rel {
            host_path.push(part);
        }
        for comp in host_path
            .strip_prefix(&self.root)
            .map_err(|_| StatusCode::PermissionDenied)?
            .components()
        {
            if matches!(comp, Component::ParentDir) {
                return Err(StatusCode::PermissionDenied);
            }
        }
        let canonical = if rel.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", rel.join("/"))
        };
        Ok((host_path, canonical))
    }

    fn metadata_to_attrs(meta: &fs::Metadata) -> FileAttributes {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(meta.len());
        if meta.is_dir() {
            attrs.set_dir(true);
            attrs.permissions = Some(attrs.permissions.unwrap_or(0) | 0o755);
        } else if meta.is_file() {
            attrs.set_regular(true);
            attrs.permissions = Some(attrs.permissions.unwrap_or(0) | 0o644);
        }
        if let Ok(modified) = meta.modified()
            && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
        {
            attrs.mtime = Some(dur.as_secs().min(u32::MAX as u64) as u32);
        }
        attrs
    }

    fn map_io_err(err: std::io::Error) -> StatusCode {
        match err.kind() {
            std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
            std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
            _ => StatusCode::Failure,
        }
    }

    fn alloc_handle(&self) -> SftpHandle {
        SftpHandle::from(format!(
            "h-{}",
            self.next_handle.fetch_add(1, Ordering::Relaxed)
        ))
    }
}

impl russh_sftp::server::Handler for LocalFsSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let (_, canonical) = self.resolve_path(&path)?;
        Ok(Name {
            id,
            files: vec![File::dummy(canonical)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let (host_path, _) = self.resolve_path(&path)?;
        let meta = fs::metadata(&host_path).map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: Self::metadata_to_attrs(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let (host_path, _) = self.resolve_path(&path)?;
        let meta = fs::symlink_metadata(&host_path).map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: Self::metadata_to_attrs(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let file = self.open_files.get(&handle).ok_or(StatusCode::Failure)?;
        let meta = file.metadata().map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: Self::metadata_to_attrs(&meta),
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let (host_path, _) = self.resolve_path(&path)?;
        let mut entries = Vec::new();
        for entry in fs::read_dir(&host_path).map_err(Self::map_io_err)? {
            let entry = entry.map_err(Self::map_io_err)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = entry.metadata().map_err(Self::map_io_err)?;
            entries.push(File::new(name, Self::metadata_to_attrs(&meta)));
        }
        let handle = self.alloc_handle();
        self.open_dirs.insert(handle.clone(), Some(entries));
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let slot = self.open_dirs.get_mut(&handle).ok_or(StatusCode::Failure)?;
        match slot.take() {
            Some(files) if !files.is_empty() => Ok(Name { id, files }),
            _ => Err(StatusCode::Eof),
        }
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let (host_path, _) = self.resolve_path(&filename)?;
        let opts: fs::OpenOptions = pflags.into();
        let file = opts.open(&host_path).map_err(Self::map_io_err)?;
        let handle = self.alloc_handle();
        self.open_files.insert(handle.clone(), file);
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let file = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(Self::map_io_err)?;
        let mut buf = vec![0u8; (len as usize).min(256 * 1024)];
        let n = file.read(&mut buf).map_err(Self::map_io_err)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let file = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(Self::map_io_err)?;
        file.write_all(&data).map_err(Self::map_io_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.open_files.remove(&handle);
        self.open_dirs.remove(&handle);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }
}

#[derive(Clone)]
struct SftpTestServer {
    root: PathBuf,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Server for SftpTestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        Self {
            root: self.root.clone(),
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl russh::server::Handler for SftpTestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "ops" && password == "secret" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(channel) = self.channels.lock().await.remove(&channel_id)
        {
            session.channel_success(channel_id)?;
            russh_sftp::server::run(
                channel.into_stream(),
                LocalFsSftpHandler::new(self.root.clone()),
            )
            .await;
            return Ok(());
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }
}

async fn start_sftp_server(root: &Path) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let mut server = SftpTestServer {
        root: root.to_path_buf(),
        channels: Arc::new(Mutex::new(HashMap::new())),
    };
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });
    (addr, task)
}

fn spawn_auto_tofu(mut rx: tokio::sync::mpsc::Receiver<ssh_core::AuthChallenge>) {
    tokio::spawn(async move {
        while let Some(ch) = rx.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            } else {
                let _ = ch.reply.send(AuthResponse::Reject);
            }
        }
    });
}

async fn wait_for_event<F, T>(
    rx: &mut tokio::sync::mpsc::Receiver<SftpEvent>,
    timeout: Duration,
    mut pred: F,
) -> T
where
    F: FnMut(SftpEvent) -> Option<T>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx.recv())
            .await
            .expect("timed out waiting for SftpEvent")
            .expect("SftpEvent channel closed unexpectedly");
        if let Some(found) = pred(ev) {
            return found;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safe_edit_downloads_into_private_dir_detects_local_save_uploads_and_cleans_up() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let edit_root = TempDir::new().expect("edit root tempdir");
    fs::create_dir(remote_root.path().join("etc")).expect("mkdir etc");
    let original = "worker_processes 2;\nerror_log /var/log/nginx/error.log warn;\n";
    fs::write(remote_root.path().join("etc").join("nginx.conf"), original).expect("seed remote");

    let (addr, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(1201),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let client = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let launched_paths: Arc<parking_lot::Mutex<Vec<PathBuf>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let launched_clone = Arc::clone(&launched_paths);

    let edit_cfg = SafeEditConfig {
        temp_root: edit_root.path().to_path_buf(),
        watch_interval: Duration::from_millis(25),
        editor_launcher: Some(Arc::new(move |path: &Path| {
            launched_clone.lock().push(path.to_path_buf());
        })),
    };
    let (manager, mut rx_events) = SafeEditManager::new(edit_cfg, || {});
    let rt = tokio::runtime::Handle::current();

    // 1. Open remote edit session.
    let edit_id = manager
        .open_edit_session(
            &rt,
            client.clone(),
            "/etc/nginx.conf".to_owned(),
            Some(TabId(1)),
            Some(PaneId(1)),
        )
        .await
        .expect("open edit session");

    let (local_path, baseline_hash) =
        wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
            SftpEvent::EditSessionOpened {
                edit_id: id,
                remote_path,
                local_path,
                baseline_content,
                baseline_hash,
                baseline_size,
                ..
            } if id == edit_id => {
                assert_eq!(remote_path, "/etc/nginx.conf");
                assert_eq!(baseline_content, original);
                assert_eq!(baseline_size, original.len() as u64);
                Some((local_path, baseline_hash))
            }
            _ => None,
        })
        .await;

    // Verify private per-session directory isolation & permissions.
    assert!(local_path.starts_with(edit_root.path()));
    let session_dir = local_path.parent().expect("session dir").to_path_buf();
    assert_ne!(
        session_dir,
        edit_root.path(),
        "local temp file must live inside an isolated per-session subdirectory"
    );
    assert_eq!(
        fs::read_to_string(&local_path).expect("read temp file"),
        original
    );
    assert_eq!(
        launched_paths.lock().as_slice(),
        std::slice::from_ref(&local_path)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&session_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "session dir must have 0700 permissions");
        let file_mode = fs::metadata(&local_path)
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "temp file must have 0600 permissions");
    }

    // 2. Simulate local editor saving modifications -> watcher emits EditLocalChanged.
    let updated = "worker_processes 8;\nerror_log /var/log/nginx/error.log info;\n";
    fs::write(&local_path, updated).expect("simulate local editor save");

    let changed_hash = wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditLocalChanged {
            edit_id: id,
            local_content,
            local_hash,
            ..
        } if id == edit_id => {
            assert_eq!(local_content, updated);
            assert_ne!(local_hash, baseline_hash);
            Some(local_hash)
        }
        _ => None,
    })
    .await;

    // Remote must remain untouched before explicit user confirmation!
    assert_eq!(
        fs::read_to_string(remote_root.path().join("etc").join("nginx.conf")).expect("remote"),
        original
    );

    // 3. Confirm upload -> remote file matches byte-for-byte.
    manager.confirm_upload(&rt, edit_id, client.clone());

    wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditUploadCompleted {
            edit_id: id,
            new_baseline_content,
            new_baseline_hash,
            ..
        } if id == edit_id => {
            assert_eq!(new_baseline_content, updated);
            assert_eq!(new_baseline_hash, changed_hash);
            Some(())
        }
        _ => None,
    })
    .await;

    assert_eq!(
        fs::read_to_string(remote_root.path().join("etc").join("nginx.conf")).expect("remote"),
        updated
    );

    // 4. Close edit session -> local temp file & private session dir are completely deleted.
    manager
        .close_edit_session(edit_id)
        .await
        .expect("close edit session");
    wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditSessionClosed { edit_id: id, .. } if id == edit_id => Some(()),
        _ => None,
    })
    .await;
    assert!(!local_path.exists(), "temp file must be deleted on close");
    assert!(
        !session_dir.exists(),
        "private session dir must be deleted on close"
    );

    // 5. Open a second session and verify dropping SafeEditManager cleans it up automatically.
    let edit_id_2: SftpEditId = manager
        .open_edit_session(
            &rt,
            client.clone(),
            "/etc/nginx.conf".to_owned(),
            Some(TabId(2)),
            Some(PaneId(2)),
        )
        .await
        .expect("open second edit session");
    let local_path_2 = wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditSessionOpened {
            edit_id: id,
            local_path,
            ..
        } if id == edit_id_2 => Some(local_path),
        _ => None,
    })
    .await;
    let session_dir_2 = local_path_2.parent().expect("dir 2").to_path_buf();
    assert!(local_path_2.exists());

    drop(manager);
    assert!(
        !local_path_2.exists(),
        "temp file must be deleted when SafeEditManager is dropped"
    );
    assert!(
        !session_dir_2.exists(),
        "private session dir must be deleted when SafeEditManager is dropped"
    );

    // Reference SweepReport/sweep_stale_edit_sessions imports in later slices.
    let _: fn(&Path) -> Result<SweepReport, sftp_core::SftpError> = sweep_stale_edit_sessions;

    client.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_concurrent_modification_blocks_upload_and_supports_reload_and_force_overwrite() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let edit_root = TempDir::new().expect("edit root tempdir");
    let remote_file = remote_root.path().join("app.toml");
    let v1 = "port = 8080\nworkers = 4\n";
    fs::write(&remote_file, v1).expect("seed v1");

    let (addr, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(1202),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let client = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let (manager, mut rx_events) = SafeEditManager::new(
        SafeEditConfig {
            temp_root: edit_root.path().to_path_buf(),
            watch_interval: Duration::from_millis(25),
            editor_launcher: None,
        },
        || {},
    );
    let rt = tokio::runtime::Handle::current();

    let edit_id = manager
        .open_edit_session(
            &rt,
            client.clone(),
            "/app.toml".to_owned(),
            Some(TabId(1)),
            Some(PaneId(1)),
        )
        .await
        .expect("open edit session");

    let (local_path, baseline_hash) =
        wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
            SftpEvent::EditSessionOpened {
                edit_id: id,
                local_path,
                baseline_hash,
                ..
            } if id == edit_id => Some((local_path, baseline_hash)),
            _ => None,
        })
        .await;

    // 1. User edits local temp file.
    let local_v2 = "port = 9090\nworkers = 8\n";
    fs::write(&local_path, local_v2).expect("local save");
    wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditLocalChanged { edit_id: id, .. } if id == edit_id => Some(()),
        _ => None,
    })
    .await;

    // 2. Third-party operator modifies remote file concurrently (even same length or different).
    let remote_v2 = "port = 8443\nworkers = 16\n# edited by teammate\n";
    fs::write(&remote_file, remote_v2).expect("third-party remote edit");

    // 3. Normal confirm_upload MUST be blocked by optimistic concurrency check!
    manager.confirm_upload(&rt, edit_id, client.clone());

    let conflict = wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditConflictDetected {
            edit_id: id,
            conflict,
            ..
        } if id == edit_id => Some(conflict),
        SftpEvent::EditUploadCompleted { edit_id: id, .. } if id == edit_id => {
            panic!("optimistic conflict check must NEVER silently overwrite a modified remote file")
        }
        _ => None,
    })
    .await;

    assert_eq!(conflict.baseline_hash, baseline_hash);
    assert_ne!(conflict.remote_hash, baseline_hash);
    assert_eq!(conflict.local_content, local_v2);
    assert_eq!(conflict.remote_content, remote_v2);
    assert_eq!(
        fs::read_to_string(&remote_file).expect("read remote"),
        remote_v2,
        "remote file must remain completely untouched after blocked upload"
    );

    // 4. ReloadFromRemote refreshes local temp file & baseline without spurious EditLocalChanged.
    manager.reload_from_remote(&rt, edit_id, client.clone());
    let reloaded_hash = wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditReloadedFromRemote {
            edit_id: id,
            baseline_content,
            baseline_hash,
            ..
        } if id == edit_id => {
            assert_eq!(baseline_content, remote_v2);
            Some(baseline_hash)
        }
        _ => None,
    })
    .await;
    assert_eq!(reloaded_hash, conflict.remote_hash);
    assert_eq!(
        fs::read_to_string(&local_path).expect("read reloaded local"),
        remote_v2
    );

    // Wait > 2 watcher intervals to verify reload did NOT trigger a spurious EditLocalChanged.
    let spurious = tokio::time::timeout(Duration::from_millis(80), rx_events.recv()).await;
    assert!(
        spurious.is_err(),
        "reload_from_remote must not emit spurious EditLocalChanged, got: {spurious:?}"
    );

    // 5. Edit again locally, simulate another concurrent remote change, then explicitly ForceUpload.
    let local_v3 = "port = 9999\nworkers = 32\n# operator override\n";
    fs::write(&local_path, local_v3).expect("local v3");
    wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditLocalChanged { edit_id: id, .. } if id == edit_id => Some(()),
        _ => None,
    })
    .await;

    let remote_v3 = "port = 7777\nworkers = 2\n";
    fs::write(&remote_file, remote_v3).expect("third-party remote v3");

    manager.confirm_upload(&rt, edit_id, client.clone());
    wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditConflictDetected { edit_id: id, .. } if id == edit_id => Some(()),
        _ => None,
    })
    .await;
    assert_eq!(
        fs::read_to_string(&remote_file).expect("read remote v3"),
        remote_v3
    );

    // Explicit ForceUpload overrides remote content.
    manager.force_upload(&rt, edit_id, client.clone());
    wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditUploadCompleted {
            edit_id: id,
            new_baseline_content,
            ..
        } if id == edit_id => {
            assert_eq!(new_baseline_content, local_v3);
            Some(())
        }
        _ => None,
    })
    .await;
    assert_eq!(
        fs::read_to_string(&remote_file).expect("read forced remote"),
        local_v3
    );

    manager
        .close_edit_session(edit_id)
        .await
        .expect("close edit session");
    client.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_stale_sweep_removes_dead_and_orphaned_dirs_while_preserving_live_sessions() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let edit_root = TempDir::new().expect("edit root tempdir");
    fs::write(remote_root.path().join("live.conf"), b"live = true\n").expect("seed live");

    let (addr, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(1203),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let client = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let (manager, mut rx_events) = SafeEditManager::new(
        SafeEditConfig {
            temp_root: edit_root.path().to_path_buf(),
            watch_interval: Duration::from_millis(50),
            editor_launcher: None,
        },
        || {},
    );
    let rt = tokio::runtime::Handle::current();

    // Open one live session under edit_root.
    let live_id = manager
        .open_edit_session(
            &rt,
            client.clone(),
            "/live.conf".to_owned(),
            Some(TabId(5)),
            Some(PaneId(5)),
        )
        .await
        .expect("open live edit");
    let live_file = wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditSessionOpened {
            edit_id,
            local_path,
            ..
        } if edit_id == live_id => Some(local_path),
        _ => None,
    })
    .await;
    let live_dir = live_file.parent().expect("live dir").to_path_buf();

    // Create 3 stale/orphaned session directories + 1 unrelated directory.
    let dead_pid_dir = edit_root.path().join("session-99999999-1-deadbeef");
    fs::create_dir(&dead_pid_dir).expect("mkdir dead");
    fs::write(
        dead_pid_dir.join(".vard-edit-session.meta"),
        "pid=99999999\nedit_id=1\n",
    )
    .expect("write dead meta");
    fs::write(dead_pid_dir.join("stale.conf"), b"stale").expect("write stale");

    let no_meta_dir = edit_root.path().join("session-corrupt-2-abcdef01");
    fs::create_dir(&no_meta_dir).expect("mkdir no_meta");
    fs::write(no_meta_dir.join("orphan.conf"), b"orphan").expect("write orphan");

    let same_pid_orphan = edit_root
        .path()
        .join(format!("session-{}-99-orphan", std::process::id()));
    fs::create_dir(&same_pid_orphan).expect("mkdir same_pid_orphan");
    fs::write(
        same_pid_orphan.join(".vard-edit-session.meta"),
        format!("pid={}\nedit_id=99\n", std::process::id()),
    )
    .expect("write same pid orphan meta");

    let unrelated_dir = edit_root.path().join("keep-me");
    fs::create_dir(&unrelated_dir).expect("mkdir unrelated");

    let report = sweep_stale_edit_sessions(edit_root.path()).expect("sweep");
    assert_eq!(report.removed_dirs, 3);
    assert_eq!(report.skipped_live_dirs, 1);

    assert!(!dead_pid_dir.exists(), "dead PID session dir must be swept");
    assert!(
        !no_meta_dir.exists(),
        "metadata-less session dir must be swept"
    );
    assert!(
        !same_pid_orphan.exists(),
        "untracked same-PID orphan dir must be swept"
    );
    assert!(
        live_dir.exists(),
        "active live session dir must be preserved"
    );
    assert!(
        live_file.exists(),
        "active live temp file must be preserved"
    );
    assert!(unrelated_dir.exists(), "unrelated dirs must not be touched");

    // Verify Tab-close non-blocking cleanup removes the live session dir cleanly.
    let closed_ids = manager.close_sessions_for_tab_nonblocking(Some(&rt), TabId(5));
    assert_eq!(closed_ids, vec![live_id]);
    wait_for_event(&mut rx_events, Duration::from_secs(4), |ev| match ev {
        SftpEvent::EditSessionClosed { edit_id, .. } if edit_id == live_id => Some(()),
        _ => None,
    })
    .await;
    assert!(!live_dir.exists(), "Tab close must remove session dir");

    client.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[test]
fn sanitize_remote_filename_neutralizes_shell_metacharacters_traversal_and_reserved_names() {
    let dangerous = [
        "/etc/nginx/nginx&calc.exe.conf",
        "../../etc/passwd",
        "/tmp/a%PATH%b^c!d",
        "/tmp/foo;rm -rf /",
        "/tmp/$(whoami)`id`.conf",
        "/tmp/CON",
        "/tmp/NUL.conf",
        "/tmp/com1.txt",
        "/tmp/LPT9",
        "/tmp/  ..hidden..  ",
        "/tmp/.vard-edit-session.meta",
    ];
    for raw in dangerous {
        let safe = sftp_core::safe_edit::sanitize_remote_filename(raw);
        assert!(!safe.is_empty(), "empty result for {raw}");
        for forbidden in [
            '&', '^', '%', '!', ';', '`', '$', '|', '<', '>', '"', '\'', '\\', '/', ':', '*', '?',
            '\0',
        ] {
            assert!(
                !safe.contains(forbidden),
                "sanitized `{safe}` from `{raw}` still contains `{forbidden}`"
            );
        }
        assert!(
            !safe.starts_with('.') && !safe.ends_with('.'),
            "sanitized `{safe}` from `{raw}` must not start/end with `.`"
        );
        assert!(
            !safe.starts_with(' ') && !safe.ends_with(' '),
            "sanitized `{safe}` from `{raw}` must not start/end with whitespace"
        );
        assert_ne!(safe, ".vard-edit-session.meta");
    }

    assert_eq!(
        sftp_core::safe_edit::sanitize_remote_filename("/etc/nginx/nginx&calc.exe.conf"),
        "nginx_calc.exe.conf"
    );
    assert_eq!(
        sftp_core::safe_edit::sanitize_remote_filename("../../etc/passwd"),
        "passwd"
    );
    assert_eq!(
        sftp_core::safe_edit::sanitize_remote_filename("/tmp/a%PATH%b^c!d"),
        "a_PATH_b_c_d"
    );
    assert_eq!(
        sftp_core::safe_edit::sanitize_remote_filename("/tmp/CON.conf"),
        "_CON.conf"
    );
    assert_eq!(
        sftp_core::safe_edit::sanitize_remote_filename("/tmp/.vard-edit-session.meta"),
        "remote-file.txt"
    );
}

#[test]
fn default_safe_edit_root_is_stable_across_pids_and_sweeps_prior_pid_sessions() {
    let root = sftp_core::default_safe_edit_root();
    let pid_str = std::process::id().to_string();
    let root_str = root.to_string_lossy();
    assert!(
        !root_str.contains(&pid_str),
        "default_safe_edit_root `{root_str}` must NOT embed current PID `{pid_str}`"
    );

    // Simulate a crash-recovery sweep under a stable root (like default_safe_edit_root) containing
    // a stale session left behind by a prior dead PID.
    let simulated_default_root = TempDir::new().expect("tempdir");
    let prior_pid_dir = simulated_default_root
        .path()
        .join("session-99999991-1-abcdef01");
    fs::create_dir(&prior_pid_dir).expect("mkdir prior pid session");
    fs::write(
        prior_pid_dir.join(".vard-edit-session.meta"),
        "pid=99999991\nedit_id=1\n",
    )
    .expect("write meta");
    fs::write(prior_pid_dir.join("app.conf"), b"stale").expect("write stale file");

    let report = sweep_stale_edit_sessions(simulated_default_root.path()).expect("sweep");
    assert_eq!(
        report,
        SweepReport {
            removed_dirs: 1,
            skipped_live_dirs: 0,
        }
    );
    assert!(!prior_pid_dir.exists());
}

#[test]
fn platform_editor_command_never_invokes_cmd_shell() {
    let sample = Path::new("C:\\Users\\ops\\AppData\\Local\\Vard\\sftp-edits\\nginx_calc.conf");
    let cmd = sftp_core::safe_edit::build_platform_editor_command(sample);
    let program = cmd.get_program().to_string_lossy().to_ascii_lowercase();
    assert!(
        program != "cmd" && program != "cmd.exe" && !program.ends_with("\\cmd.exe"),
        "platform editor launcher must NEVER invoke cmd.exe, got `{program}`"
    );
    let args: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(
        args.iter().any(|a| a == &sample.to_string_lossy()),
        "platform editor command must pass target path directly as an argument, got {args:?}"
    );
}
