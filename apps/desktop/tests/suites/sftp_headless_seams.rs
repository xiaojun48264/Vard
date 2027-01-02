use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use app_kernel::{
    AppCommand, Environment, HostId, PaneId, SftpEntry, SftpEntryKind, SftpTransferDirection,
    SftpTransferId, SftpTransferItem, SftpTransferStatus,
};
use feature_sftp_browser::{
    SFTP_CHMOD_CANCEL_BTN_KEY, SFTP_CHMOD_CONFIRM_BTN_KEY, SFTP_CHMOD_MODAL_KEY,
    SFTP_CHMOD_OCTAL_INPUT_KEY, SFTP_CHMOD_RECURSIVE_SWITCH_KEY, SFTP_DELETE_BTN_KEY,
    SFTP_DOWNLOAD_BTN_KEY, SFTP_FILE_TABLE_KEY, SFTP_FILTER_BAR_KEY, SFTP_FILTER_CLEAR_BTN_KEY,
    SFTP_FILTER_INPUT_KEY, SFTP_FOLLOW_CWD_BTN_KEY, SFTP_MKDIR_BTN_KEY,
    SFTP_NAME_PROMPT_CANCEL_BTN_KEY, SFTP_NAME_PROMPT_KEY, SFTP_PANEL_KEY, SFTP_PATH_BAR_KEY,
    SFTP_PATH_CANCEL_BTN_KEY, SFTP_PATH_INPUT_KEY, SFTP_RENAME_BTN_KEY, SFTP_SHOW_HIDDEN_BTN_KEY,
    SFTP_TRANSFER_FOOTER_BTN_KEY, SFTP_TRANSFER_POPOVER_KEY, SFTP_TRANSFER_QUEUE_KEY,
    sftp_chmod_bit_key,
};
use feature_terminal_surface::pane_viewport_key;
use rune::{Env, Runtime};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};
use ssh_core::{SshAuthMethod, SshConnectConfig};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use vard_desktop::tick::TickInput;
use vard_desktop::{DesktopApp, SFTP_TOGGLE_BUTTON_KEY, SshLaunchConfig, on_key, view};

fn assert_within_window(rt: &Runtime<DesktopApp>, key: &str, win_w: f32, win_h: f32) -> [f32; 4] {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected element `{key}` in presented tree"))
        .0;
    let [x, y, w, h] = rect;
    assert!(
        x >= -0.5 && y >= -0.5 && x + w <= win_w + 0.5 && y + h <= win_h + 0.5,
        "element `{key}` overflowed window bounds: rect={rect:?}, window=({win_w}, {win_h})"
    );
    assert!(
        w > 0.0 && h > 0.0,
        "element `{key}` had non-positive size: rect={rect:?}"
    );
    rect
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let (x, y) = rt
        .find(key)
        .unwrap_or_else(|| panic!("expected clickable element `{key}`"));
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    *t += 1.0 / 60.0;
    rt.frame(*t);
}

#[test]
fn headless_virtualized_sftp_browser_renders_large_directory_and_transfers_within_bounds() {
    let win_w = 1120.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    assert_within_window(&rt, SFTP_TOGGLE_BUTTON_KEY, win_w, win_h);
    assert!(!rt.state.app_state.sftp.panel_open());

    // Populate a large 5,000-entry directory to verify virtualized `TableState` renders cleanly.
    let mut large_entries = Vec::with_capacity(5_000);
    for i in 0..5_000usize {
        let is_dir = i < 20;
        let name = if is_dir {
            format!("service-dir-{i:03}")
        } else {
            format!("artifact-{i:05}.log")
        };
        large_entries.push(SftpEntry {
            path: format!("/workspace/{name}"),
            name,
            kind: if is_dir {
                SftpEntryKind::Directory
            } else {
                SftpEntryKind::File
            },
            size: if is_dir { 4096 } else { (i as u64 + 1) * 1024 },
            modified_epoch_secs: Some(1_700_000_000 + i as u64),
            permissions: Some(if is_dir { 0o755 } else { 0o644 }),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        });
    }
    // Include dot-prefixed hidden file & folder to verify hidden-file filtering toggle.
    large_entries.push(SftpEntry {
        path: "/workspace/.env".to_owned(),
        name: ".env".to_owned(),
        kind: SftpEntryKind::File,
        size: 128,
        modified_epoch_secs: Some(1_700_000_999),
        permissions: Some(0o600),
        symlink_target: None,
        symlink_target_is_dir: None,
        detected_type: None,
    });
    large_entries.push(SftpEntry {
        path: "/workspace/.ssh".to_owned(),
        name: ".ssh".to_owned(),
        kind: SftpEntryKind::Directory,
        size: 4096,
        modified_epoch_secs: Some(1_700_000_999),
        permissions: Some(0o700),
        symlink_target: None,
        symlink_target_is_dir: None,
        detected_type: None,
    });
    rt.state.app_state.sftp.set_entries_for_test(large_entries);
    rt.state
        .app_state
        .sftp
        .upsert_transfer_for_test(SftpTransferItem {
            id: SftpTransferId(1),
            host_id: HostId(1),
            direction: SftpTransferDirection::Upload,
            local_path: PathBuf::from("/local/release.bin"),
            remote_path: "/workspace/release.bin".to_owned(),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 256 * 1024,
            total_bytes: Some(512 * 1024),
            resumed_from_offset: 64 * 1024,
            status: SftpTransferStatus::Running,
            is_recursive: false,
            files_completed: 0,
            total_files: None,
            current_file: None,
        });

    // Click SFTP toggle button -> opens inspector containing virtualized table & transfer queue.
    click_key(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    assert!(rt.state.app_state.sftp.panel_open());
    assert_within_window(&rt, SFTP_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_FILE_TABLE_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_FOLLOW_CWD_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_SHOW_HIDDEN_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_RENAME_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_TRANSFER_FOOTER_BTN_KEY, win_w, win_h);
    // Active transfer automatically displays the bottom-right floating transfer popover by default.
    assert_within_window(&rt, SFTP_TRANSFER_POPOVER_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_TRANSFER_QUEUE_KEY, win_w, win_h);

    // Clicking bottom transfer footer button toggles the floating transfer popover closed and open.
    click_key(&mut rt, SFTP_TRANSFER_FOOTER_BTN_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.presented(SFTP_TRANSFER_POPOVER_KEY).is_none(),
        "clicking footer transfer button must collapse the floating transfer popover"
    );
    click_key(&mut rt, SFTP_TRANSFER_FOOTER_BTN_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, SFTP_TRANSFER_POPOVER_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_TRANSFER_QUEUE_KEY, win_w, win_h);
    // Close popover before testing inline SFTP drawer controls.
    click_key(&mut rt, SFTP_TRANSFER_FOOTER_BTN_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    // Hidden files/folders are hidden by default; clicking `.*` toggles them visible immediately.
    assert!(!rt.state.app_state.sftp.show_hidden());
    assert!(
        !rt.state
            .app_state
            .sftp
            .visible_entries()
            .iter()
            .any(|e| e.name.starts_with('.')),
        "dotfiles and dotfolders must be filtered out while show_hidden is false"
    );
    click_key(&mut rt, SFTP_SHOW_HIDDEN_BTN_KEY, &mut t);
    assert!(rt.state.app_state.sftp.show_hidden());
    assert!(
        rt.state
            .app_state
            .sftp
            .visible_entries()
            .iter()
            .any(|e| e.name == ".env")
            && rt
                .state
                .app_state
                .sftp
                .visible_entries()
                .iter()
                .any(|e| e.name == ".ssh"),
        "toggling show_hidden on must display hidden files and folders"
    );

    // Clicking +Dir opens the inline name prompt cleanly within bounds and auto-focuses its input;
    // clicking back into the terminal viewport releases prompt capture so terminal commands work.
    click_key(&mut rt, SFTP_MKDIR_BTN_KEY, &mut t);
    assert!(rt.state.app_state.sftp.is_name_prompt_open());
    assert!(rt.state.app_state.sftp.is_name_prompt_focused());
    assert_within_window(&rt, SFTP_NAME_PROMPT_KEY, win_w, win_h);
    let [vx, vy, vw, vh] = rt
        .presented(&pane_viewport_key(PaneId(1)))
        .expect("terminal viewport rect")
        .0;
    rt.pointer_down(vx + vw * 0.5, vy + vh * 0.5);
    rt.pointer_up(vx + vw * 0.5, vy + vh * 0.5);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.sftp.is_name_prompt_open()
            && !rt.state.app_state.sftp.is_name_prompt_focused()
            && !rt.state.app_state.sftp.is_name_prompt_capturing(),
        "clicking terminal viewport while +Dir prompt is open must release prompt input capture to terminal"
    );
    click_key(&mut rt, SFTP_NAME_PROMPT_CANCEL_BTN_KEY, &mut t);
    assert!(!rt.state.app_state.sftp.is_name_prompt_open());

    // Follow-CWD defaults to OFF; clicking toggle button flips false -> true -> false.
    assert!(!rt.state.app_state.sftp.follow_cwd());
    click_key(&mut rt, SFTP_FOLLOW_CWD_BTN_KEY, &mut t);
    assert!(rt.state.app_state.sftp.follow_cwd());
    click_key(&mut rt, SFTP_FOLLOW_CWD_BTN_KEY, &mut t);
    assert!(!rt.state.app_state.sftp.follow_cwd());
}

// ---- End-to-end DesktopHost SSH + multiplexed SFTP integration smoke ----

struct MiniFsSftp {
    root: PathBuf,
    next_id: AtomicU64,
    open_dirs: HashMap<SftpHandle, Option<Vec<File>>>,
    open_files: HashMap<SftpHandle, fs::File>,
    custom_permissions: Arc<std::sync::Mutex<HashMap<String, u32>>>,
}

impl MiniFsSftp {
    fn new(root: PathBuf, custom_permissions: Arc<std::sync::Mutex<HashMap<String, u32>>>) -> Self {
        Self {
            root,
            next_id: AtomicU64::new(1),
            open_dirs: HashMap::new(),
            open_files: HashMap::new(),
            custom_permissions,
        }
    }

    fn resolve(&self, path: &str) -> (PathBuf, String) {
        let mut rel = Vec::new();
        for seg in path.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    rel.pop();
                }
                other => rel.push(other),
            }
        }
        let mut p = self.root.clone();
        for seg in &rel {
            p.push(seg);
        }
        let canon = if rel.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", rel.join("/"))
        };
        (p, canon)
    }

    fn attrs(&self, canonical: &str, meta: &fs::Metadata) -> FileAttributes {
        let mut a = FileAttributes::empty();
        a.size = Some(meta.len());
        let custom = self
            .custom_permissions
            .lock()
            .expect("perms lock")
            .get(canonical)
            .copied();
        if meta.file_type().is_symlink() {
            a.set_symlink(true);
            a.permissions = Some((a.permissions.unwrap_or(0) & !0o7777) | custom.unwrap_or(0o777));
        } else if meta.is_dir() {
            a.set_dir(true);
            a.permissions = Some((a.permissions.unwrap_or(0) & !0o7777) | custom.unwrap_or(0o755));
        } else {
            a.set_regular(true);
            a.permissions = Some((a.permissions.unwrap_or(0) & !0o7777) | custom.unwrap_or(0o644));
        }
        if let Ok(m) = meta.modified()
            && let Ok(d) = m.duration_since(UNIX_EPOCH)
        {
            a.mtime = Some(d.as_secs().min(u32::MAX as u64) as u32);
        }
        a
    }
}

impl russh_sftp::server::Handler for MiniFsSftp {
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
        let (_, canon) = self.resolve(&path);
        Ok(Name {
            id,
            files: vec![File::dummy(canon)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let (p, canon) = self.resolve(&path);
        let meta = fs::metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: self.attrs(&canon, &meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let (p, canon) = self.resolve(&path);
        let meta = fs::symlink_metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: self.attrs(&canon, &meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let (p, canon) = self.resolve(&path);
        if !p.exists() {
            return Err(StatusCode::NoSuchFile);
        }
        if let Some(perms) = attrs.permissions {
            self.custom_permissions
                .lock()
                .expect("perms lock")
                .insert(canon, perms & 0o7777);
        }
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let (p, canon) = self.resolve(&path);
        let mut files = Vec::new();
        for entry in fs::read_dir(&p).map_err(|_| StatusCode::NoSuchFile)? {
            let entry = entry.map_err(|_| StatusCode::Failure)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(entry.path()).map_err(|_| StatusCode::Failure)?;
            let child_canon = app_kernel::join_remote_path(&canon, &name);
            files.push(File::new(name, self.attrs(&child_canon, &meta)));
        }
        let handle = SftpHandle::from(format!(
            "d-{}",
            self.next_id.fetch_add(1, Ordering::Relaxed)
        ));
        self.open_dirs.insert(handle.clone(), Some(files));
        Ok(Handle { id, handle })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let (p, _) = self.resolve(&path);
        fs::create_dir(&p).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let (p, _) = self.resolve(&path);
        fs::remove_dir(&p).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let (p, _) = self.resolve(&filename);
        #[cfg(windows)]
        let res = match fs::symlink_metadata(&p) {
            Ok(meta) if meta.file_type().is_symlink() && p.is_dir() => fs::remove_dir(&p),
            _ => fs::remove_file(&p),
        };
        #[cfg(not(windows))]
        let res = fs::remove_file(&p);
        res.map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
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
        let (p, _) = self.resolve(&filename);
        let opts: fs::OpenOptions = pflags.into();
        let file = opts.open(&p).map_err(|_| StatusCode::Failure)?;
        let handle = SftpHandle::from(format!(
            "f-{}",
            self.next_id.fetch_add(1, Ordering::Relaxed)
        ));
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
        let f = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        let mut buf = vec![0u8; (len as usize).min(65536)];
        let n = f.read(&mut buf).map_err(|_| StatusCode::Failure)?;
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
        let f = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        f.write_all(&data).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.open_dirs.remove(&handle);
        self.open_files.remove(&handle);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }
}

#[derive(Clone)]
struct DesktopSftpServer {
    root: PathBuf,
    auth_count: Arc<AtomicUsize>,
    sftp_count: Arc<AtomicUsize>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    custom_permissions: Arc<std::sync::Mutex<HashMap<String, u32>>>,
}

impl russh::server::Server for DesktopSftpServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        Self {
            root: self.root.clone(),
            auth_count: Arc::clone(&self.auth_count),
            sftp_count: Arc::clone(&self.sftp_count),
            channels: Arc::new(Mutex::new(HashMap::new())),
            custom_permissions: Arc::clone(&self.custom_permissions),
        }
    }
}

impl russh::server::Handler for DesktopSftpServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.auth_count.fetch_add(1, Ordering::SeqCst);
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

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        // Emit OSC 7 CWD right from the remote shell so SFTP auto-follows to /app!
        session.data(
            channel,
            b"\x1b]7;file://prod/app\x07Welcome to prod\r\n".to_vec(),
        )?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(ch) = self.channels.lock().await.remove(&channel_id)
        {
            self.sftp_count.fetch_add(1, Ordering::SeqCst);
            session.channel_success(channel_id)?;
            russh_sftp::server::run(
                ch.into_stream(),
                MiniFsSftp::new(self.root.clone(), Arc::clone(&self.custom_permissions)),
            )
            .await;
            return Ok(());
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }
}

fn start_desktop_sftp_server(
    rt: &tokio::runtime::Runtime,
    root: &Path,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let auth_count = Arc::new(AtomicUsize::new(0));
    let sftp_count = Arc::new(AtomicUsize::new(0));
    let (addr, task) = rt.block_on(async {
        let mut srv = DesktopSftpServer {
            root: root.to_path_buf(),
            auth_count: Arc::clone(&auth_count),
            sftp_count: Arc::clone(&sftp_count),
            channels: Arc::new(Mutex::new(HashMap::new())),
            custom_permissions: Arc::new(std::sync::Mutex::new(HashMap::new())),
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
            let _ = srv.run_on_socket(config, &listener).await;
        });
        (addr, task)
    });
    (addr, auth_count, sftp_count, task)
}

#[test]
fn desktop_ssh_pane_osc7_auto_follows_and_opens_multiplexed_sftp_with_single_auth() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir(remote_root.path().join("app")).expect("mkdir app");
    fs::write(
        remote_root.path().join("app").join("nginx.conf"),
        b"worker_processes auto;",
    )
    .expect("write nginx.conf");

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server rt");
    let (addr, auth_count, sftp_count, server_task) =
        start_desktop_sftp_server(&server_rt, remote_root.path());

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut connect = SshConnectConfig::new(
        HostId(505),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    connect.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let launch = SshLaunchConfig {
        host_label: "prod-web".to_owned(),
        environment: Environment::Prod,
        connect,
    };

    let mut app = DesktopApp::new_ssh(launch);
    app.app_state
        .push_input(TickInput::Command(AppCommand::SftpTogglePanel));
    app.app_state
        .push_input(TickInput::Command(AppCommand::SftpSetFollowCwd(true)));

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut t = 0.0;
    let mut accepted_tofu = false;
    let mut loaded_nginx = false;

    while Instant::now() < deadline {
        t += 1.0 / 60.0;
        app.step_tick_for_test(t);
        if !accepted_tofu && app.app_state.auth_dialog.is_open() {
            app.app_state.push_input(TickInput::AuthDialog(
                vard_desktop::auth_dialog::AuthDialogAction::AcceptTofu,
            ));
            accepted_tofu = true;
        }
        if app.app_state.sftp.current_path() == "/app"
            && app
                .app_state
                .sftp
                .entries()
                .iter()
                .any(|e| e.name == "nginx.conf")
        {
            loaded_nginx = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    assert!(
        loaded_nginx,
        "expected OSC 7 auto-follow to /app and multiplexed SFTP to list nginx.conf; path={}, entries={:?}, err={:?}",
        app.app_state.sftp.current_path(),
        app.app_state.sftp.entries(),
        app.app_state.sftp.last_error()
    );
    assert_eq!(
        auth_count.load(Ordering::SeqCst),
        1,
        "PTY + SFTP on DesktopHost must share one Transport Session with strictly 1 auth"
    );
    assert_eq!(sftp_count.load(Ordering::SeqCst), 1);

    server_task.abort();
}

#[test]
fn slow_sftp_handshake_on_host_a_does_not_block_sftp_on_host_b() {
    use app_kernel::SftpEvent;
    use ssh_core::{AuthChallengeKind, AuthResponse, SessionPool};
    use vard_desktop::sftp_runtime::DesktopSftpRuntime;

    let remote_b = TempDir::new().expect("remote B tempdir");
    fs::write(remote_b.path().join("hello-b.txt"), b"from host B\n").expect("seed host B");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio rt");

    // Host A: TCP listener that accepts the connection and stalls forever without SSH banner.
    let (stall_addr, stall_task) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stall");
        let addr = listener.local_addr().expect("stall addr");
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        (addr, task)
    });

    // Host B: live responsive SFTP server.
    let (b_addr, _auth_count, _sftp_count, b_server_task) =
        start_desktop_sftp_server(&rt, remote_b.path());

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg_a = SshConnectConfig::new(
        HostId(601),
        stall_addr.ip().to_string(),
        stall_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_a.known_hosts_path = Some(kh_dir.path().join("kh_a"));

    let mut cfg_b = SshConnectConfig::new(
        HostId(602),
        b_addr.ip().to_string(),
        b_addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_b.known_hosts_path = Some(kh_dir.path().join("kh_b"));

    let (pool, mut feed) = SessionPool::new(|| {});
    let tofu_task = rt.spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let waker_slot = Arc::new(parking_lot::Mutex::new(None));
    let mut sftp_rt = DesktopSftpRuntime::new_with_pool(rt.handle().clone(), pool, waker_slot);
    sftp_rt.register_host_config(cfg_a);
    sftp_rt.register_host_config(cfg_b);

    // Kick off Host A (which stalls mid-handshake), then immediately navigate Host B.
    assert!(sftp_rt.handle_command(AppCommand::SftpNavigate {
        host_id: HostId(601),
        path: "/".to_owned(),
    }));
    std::thread::sleep(Duration::from_millis(40));
    assert!(sftp_rt.handle_command(AppCommand::SftpNavigate {
        host_id: HostId(602),
        path: "/".to_owned(),
    }));

    // Host B MUST complete quickly even while Host A is stuck in handshake!
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut host_b_listed = false;
    while Instant::now() < deadline {
        for ev in sftp_rt.drain_events() {
            if let SftpEvent::DirectoryListed {
                host_id, entries, ..
            } = ev
                && host_id == HostId(602)
                && entries.iter().any(|e| e.name == "hello-b.txt")
            {
                host_b_listed = true;
                break;
            }
        }
        if host_b_listed {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    assert!(
        host_b_listed,
        "a stalled SFTP handshake on Host A must NEVER block SFTP directory listing on Host B"
    );

    tofu_task.abort();
    stall_task.abort();
    b_server_task.abort();
}

#[test]
fn headless_sftp_toolbar_delete_opens_confirm_modal_and_renders_recursive_transfer_queue() {
    let win_w = 1140.0;
    let win_h = 740.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    rt.state.app_state.sftp.set_entries_for_test(vec![
        SftpEntry {
            name: "releases".to_owned(),
            path: "/workspace/releases".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            name: "app.conf".to_owned(),
            path: "/workspace/app.conf".to_owned(),
            kind: SftpEntryKind::File,
            size: 512,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
    ]);
    rt.state
        .app_state
        .sftp
        .upsert_transfer_for_test(SftpTransferItem {
            id: SftpTransferId(2),
            host_id: HostId(1),
            direction: SftpTransferDirection::Upload,
            local_path: PathBuf::from("/local/releases"),
            remote_path: "/workspace/releases".to_owned(),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 128 * 1024,
            total_bytes: Some(512 * 1024),
            resumed_from_offset: 0,
            status: SftpTransferStatus::Running,
            is_recursive: true,
            files_completed: 3,
            total_files: Some(10),
            current_file: Some("v2/server.bin".to_owned()),
        });

    // Open SFTP drawer.
    click_key(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    // Active recursive transfer auto-opens the bottom floating transfer popover by default.
    assert_within_window(&rt, SFTP_TRANSFER_POPOVER_KEY, win_w, win_h);
    assert_within_window(&rt, "vard-sftp-transfer-item-2", win_w, win_h);
    assert_within_window(&rt, "vard-sftp-cancel-2", win_w, win_h);
    // Dismiss transfer popover before interacting with SFTP drawer toolbar.
    click_key(&mut rt, SFTP_TRANSFER_FOOTER_BTN_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, SFTP_DOWNLOAD_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DELETE_BTN_KEY, win_w, win_h);

    // Select the directory and click toolbar Delete -> opens secondary confirmation modal
    // (`click_outside = false`, `Enter` never confirms).
    rt.state
        .app_state
        .sftp
        .file_table
        .select("/workspace/releases");
    t += 1.0 / 60.0;
    rt.frame(t);

    click_key(&mut rt, SFTP_DELETE_BTN_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    let confirm = rt
        .state
        .app_state
        .shell_ui
        .delete_confirm
        .as_ref()
        .expect("toolbar delete on directory must open secondary confirmation modal");
    assert!(confirm.title.contains("递归删除"));
    assert!(confirm.desc.contains("所有子目录和文件"));
    assert_within_window(
        &rt,
        vard_desktop::ui_overlays::CONFIRM_DELETE_MODAL_KEY,
        win_w,
        win_h,
    );

    // Clicking outside the modal backdrop MUST NOT dismiss (`click_outside = false`).
    rt.pointer_move(10.0, 10.0);
    rt.pointer_down(10.0, 10.0);
    rt.pointer_up(10.0, 10.0);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.shell_ui.delete_confirm.is_some(),
        "clicking outside delete confirmation modal must NOT dismiss it"
    );

    // Clicking Cancel button dismisses modal cleanly.
    click_key(&mut rt, "vard-confirm-delete-cancel", &mut t);
    assert!(rt.state.app_state.shell_ui.delete_confirm.is_none());

    // Context menu on a directory includes "下载目录到本地" and "删除..." and uses
    // default_download_dir + sanitization (never temp_dir()).
    let custom_dl = PathBuf::from("/custom/vard-downloads");
    rt.state
        .app_state
        .sftp
        .set_default_download_dir(custom_dl.clone());
    assert_eq!(
        rt.state
            .app_state
            .sftp
            .download_path_for_remote_path("/workspace/..\\..\\CON"),
        custom_dl.join("_CON")
    );
    let [tx, ty, tw, _th] = assert_within_window(&rt, SFTP_FILE_TABLE_KEY, win_w, win_h);
    // First data row sits just below the ~28px table header.
    let rx = tx + tw * 0.4;
    let ry = ty + 42.0;
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    let menu = rt
        .state
        .app_state
        .shell_ui
        .context_menu
        .as_ref()
        .expect("right-clicking directory row must open context menu");
    let labels: Vec<&str> = menu
        .items
        .iter()
        .filter_map(|it| match it {
            vard_desktop::ui_overlays::ContextMenuEntry::Action { label, .. } => {
                Some(label.as_str())
            }
            vard_desktop::ui_overlays::ContextMenuEntry::Divider => None,
        })
        .collect();
    assert!(
        labels.contains(&"下载目录到本地"),
        "directory context menu must expose recursive download action, got {labels:?}"
    );
    assert!(
        labels.contains(&"删除..."),
        "directory context menu must expose delete action, got {labels:?}"
    );
}

#[test]
fn desktop_sftp_runtime_handles_recursive_folder_upload_download_and_delete_end_to_end() {
    use app_kernel::SftpEvent;
    use ssh_core::{AuthChallengeKind, AuthResponse, SessionPool};
    use vard_desktop::sftp_runtime::DesktopSftpRuntime;

    let remote_root = TempDir::new().expect("remote tempdir");
    let local_root = TempDir::new().expect("local tempdir");

    // Prepare local folder to drag-upload via AppCommand::SftpUploadFiles.
    let local_src = local_root.path().join("deploy_dir");
    fs::create_dir_all(local_src.join("nested")).expect("mkdir local nested");
    fs::write(local_src.join("index.html"), b"<h1>hello</h1>").expect("write index");
    fs::write(local_src.join("nested/app.js"), b"console.log(42);").expect("write app.js");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio rt");

    let (addr, _auth_count, _sftp_count, server_task) =
        start_desktop_sftp_server(&rt, remote_root.path());

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(610),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("kh"));

    let (pool, mut feed) = SessionPool::new(|| {});
    let tofu_task = rt.spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let waker_slot = Arc::new(parking_lot::Mutex::new(None));
    let mut sftp_rt = DesktopSftpRuntime::new_with_pool(rt.handle().clone(), pool, waker_slot);
    sftp_rt.register_host_config(cfg);

    // 1. Drop local folder -> DesktopSftpRuntime detects directory asynchronously on Tokio and
    // enqueues a recursive upload.
    assert!(sftp_rt.handle_command(AppCommand::SftpUploadFiles {
        host_id: HostId(610),
        local_paths: vec![local_src.clone()],
        remote_dir: "/".to_owned(),
    }));

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut upload_completed = false;
    while Instant::now() < deadline {
        for ev in sftp_rt.drain_events() {
            if let SftpEvent::TransferUpdated(item) = ev
                && item.direction == SftpTransferDirection::Upload
                && item.is_recursive
                && item.status == SftpTransferStatus::Completed
            {
                assert_eq!(item.files_completed, 2);
                assert_eq!(item.total_files, Some(2));
                upload_completed = true;
                break;
            }
        }
        if upload_completed {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(upload_completed, "recursive folder upload must complete");
    assert_eq!(
        fs::read(remote_root.path().join("deploy_dir/nested/app.js")).expect("remote app.js"),
        b"console.log(42);"
    );

    // 2. Download the uploaded remote directory via AppCommand::SftpDownloadDir.
    let dl_dir = local_root.path().join("downloaded_deploy");
    assert!(sftp_rt.handle_command(AppCommand::SftpDownloadDir {
        host_id: HostId(610),
        remote_path: "/deploy_dir".to_owned(),
        local_dir: dl_dir.clone(),
    }));

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut download_completed = false;
    while Instant::now() < deadline {
        for ev in sftp_rt.drain_events() {
            if let SftpEvent::TransferUpdated(item) = ev
                && item.direction == SftpTransferDirection::Download
                && item.is_recursive
                && item.status == SftpTransferStatus::Completed
            {
                assert_eq!(item.files_completed, 2);
                assert_eq!(item.total_files, Some(2));
                download_completed = true;
                break;
            }
        }
        if download_completed {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        download_completed,
        "recursive folder download must complete"
    );
    assert_eq!(
        fs::read(dl_dir.join("index.html")).expect("local index.html"),
        b"<h1>hello</h1>"
    );
    assert_eq!(
        fs::read(dl_dir.join("nested/app.js")).expect("local app.js"),
        b"console.log(42);"
    );

    // 3. Recursively delete the non-empty remote directory via AppCommand::SftpDelete { recursive: true }.
    assert!(sftp_rt.handle_command(AppCommand::SftpDelete {
        host_id: HostId(610),
        path: "/deploy_dir".to_owned(),
        is_dir: true,
        recursive: true,
    }));

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut delete_completed = false;
    while Instant::now() < deadline {
        for ev in sftp_rt.drain_events() {
            if let SftpEvent::MutationCompleted {
                host_id,
                refresh_path,
            } = ev
                && host_id == HostId(610)
                && refresh_path == "/"
            {
                delete_completed = true;
                break;
            }
        }
        if delete_completed {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(delete_completed, "recursive directory delete must complete");
    assert!(
        !remote_root.path().join("deploy_dir").exists(),
        "remote /deploy_dir must be completely deleted"
    );

    tofu_task.abort();
    server_task.abort();
}

#[test]
fn headless_sftp_chmod_modal_editable_path_filter_and_symlink_context_menu() {
    let win_w = 1140.0;
    let win_h = 740.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    rt.state.app_state.sftp.set_entries_for_test(vec![
        SftpEntry {
            name: "releases".to_owned(),
            path: "/workspace/releases".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            name: "app.conf".to_owned(),
            path: "/workspace/app.conf".to_owned(),
            kind: SftpEntryKind::File,
            size: 512,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            name: "current".to_owned(),
            path: "/workspace/current".to_owned(),
            kind: SftpEntryKind::Symlink,
            size: 0,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o777),
            symlink_target: Some("../releases/v2".to_owned()),
            symlink_target_is_dir: Some(true),
            detected_type: None,
        },
    ]);

    // Open SFTP drawer.
    click_key(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    // 1. Clicking breadcrumb address bar switches to native TextInput; clicking cancel restores breadcrumbs.
    assert_within_window(&rt, SFTP_PATH_BAR_KEY, win_w, win_h);
    click_key(&mut rt, SFTP_PATH_BAR_KEY, &mut t);
    assert!(rt.state.app_state.sftp.is_path_editing());
    assert_within_window(&rt, SFTP_PATH_INPUT_KEY, win_w, win_h);
    click_key(&mut rt, SFTP_PATH_CANCEL_BTN_KEY, &mut t);
    assert!(!rt.state.app_state.sftp.is_path_editing());

    // 2. Inline directory filter narrows visible entries live and clears via clear button.
    assert_within_window(&rt, SFTP_FILTER_BAR_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_FILTER_INPUT_KEY, win_w, win_h);
    rt.update(|app, _| {
        app.app_state.sftp.set_filter_query("current");
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(rt.state.app_state.sftp.visible_entries().len(), 1);
    assert_eq!(rt.state.app_state.sftp.visible_entries()[0].name, "current");
    assert_within_window(&rt, SFTP_FILTER_CLEAR_BTN_KEY, win_w, win_h);

    // 3. Right-clicking the symlink row exposes "跳转到目标位置".
    let [tx, ty, tw, _th] = assert_within_window(&rt, SFTP_FILE_TABLE_KEY, win_w, win_h);
    let rx = tx + tw * 0.4;
    let ry = ty + 42.0;
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    let sym_menu = rt
        .state
        .app_state
        .shell_ui
        .context_menu
        .as_ref()
        .expect("symlink context menu");
    let sym_labels: Vec<&str> = sym_menu
        .items
        .iter()
        .filter_map(|it| match it {
            vard_desktop::ui_overlays::ContextMenuEntry::Action { label, .. } => {
                Some(label.as_str())
            }
            vard_desktop::ui_overlays::ContextMenuEntry::Divider => None,
        })
        .collect();
    assert!(
        sym_labels.contains(&"跳转到目标位置"),
        "symlink context menu must include jump-to-target action, got {sym_labels:?}"
    );
    rt.update(|app, _| {
        app.app_state.shell_ui.context_menu = None;
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    click_key(&mut rt, SFTP_FILTER_CLEAR_BTN_KEY, &mut t);
    assert_eq!(rt.state.app_state.sftp.visible_entries().len(), 3);

    // 4. Right-clicking directory row exposes "修改权限"; opening chmod modal renders all controls
    // within bounds at 1140×740 AND at short 1140×420 viewport, with click_outside = false.
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    let dir_menu = rt
        .state
        .app_state
        .shell_ui
        .context_menu
        .as_ref()
        .expect("directory context menu");
    let dir_labels: Vec<&str> = dir_menu
        .items
        .iter()
        .filter_map(|it| match it {
            vard_desktop::ui_overlays::ContextMenuEntry::Action { label, .. } => {
                Some(label.as_str())
            }
            vard_desktop::ui_overlays::ContextMenuEntry::Divider => None,
        })
        .collect();
    assert!(
        dir_labels.contains(&"修改权限"),
        "directory context menu must expose chmod action, got {dir_labels:?}"
    );
    rt.state.app_state.shell_ui.context_menu = None;

    assert!(
        rt.state
            .app_state
            .sftp
            .open_chmod_modal_for("/workspace/releases")
    );
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    assert_within_window(&rt, SFTP_CHMOD_MODAL_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_CHMOD_OCTAL_INPUT_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_CHMOD_RECURSIVE_SWITCH_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_CHMOD_CONFIRM_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_CHMOD_CANCEL_BTN_KEY, win_w, win_h);
    for bit in [
        0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001,
    ] {
        assert_within_window(&rt, sftp_chmod_bit_key(bit), win_w, win_h);
    }

    // Clicking Owner Execute checkbox (0o100) flips 0755 -> 0655 live.
    click_key(&mut rt, sftp_chmod_bit_key(0o100), &mut t);
    assert_eq!(
        rt.state.app_state.sftp.chmod_modal().map(|m| m.mode),
        Some(0o0655)
    );
    assert_eq!(
        rt.state
            .app_state
            .sftp
            .chmod_modal()
            .map(|m| m.octal_input.as_str()),
        Some("0655")
    );

    // Clicking recursive square switch toggles recursive flag on.
    click_key(&mut rt, SFTP_CHMOD_RECURSIVE_SWITCH_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.sftp.chmod_modal().map(|m| m.recursive),
        Some(true)
    );

    // Clicking outside scrim must NOT dismiss (`click_outside = false`).
    rt.pointer_move(10.0, 10.0);
    rt.pointer_down(10.0, 10.0);
    rt.pointer_up(10.0, 10.0);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.sftp.is_chmod_modal_open(),
        "clicking outside chmod modal must NOT dismiss it"
    );

    // Short viewport (1140×420): modal & footer buttons remain strictly within viewport bounds.
    {
        let mut short_rt = Runtime::new(
            DesktopApp::new_loopback(),
            view,
            (1140.0, 420.0),
            Env::new(true, 1.0),
        );
        short_rt.state.step_tick_for_test(0.0);
        short_rt
            .state
            .app_state
            .sftp
            .set_entries_for_test(vec![SftpEntry {
                name: "releases".to_owned(),
                path: "/workspace/releases".to_owned(),
                kind: SftpEntryKind::Directory,
                size: 4096,
                permissions: Some(0o755),
                modified_epoch_secs: Some(1_700_000_000),
                symlink_target: None,
                symlink_target_is_dir: None,
                detected_type: None,
            }]);
        assert!(
            short_rt
                .state
                .app_state
                .sftp
                .open_chmod_modal_for("/workspace/releases")
        );
        short_rt.frame(0.0);
        short_rt.settle_all();
        short_rt.frame(1.0 / 60.0);
        assert_within_window(&short_rt, SFTP_CHMOD_MODAL_KEY, 1140.0, 420.0);
        assert_within_window(&short_rt, SFTP_CHMOD_CONFIRM_BTN_KEY, 1140.0, 420.0);
        assert_within_window(&short_rt, SFTP_CHMOD_CANCEL_BTN_KEY, 1140.0, 420.0);
    }

    // Clicking Confirm closes the modal cleanly.
    click_key(&mut rt, SFTP_CHMOD_CONFIRM_BTN_KEY, &mut t);
    assert!(!rt.state.app_state.sftp.is_chmod_modal_open());
}

#[test]
fn desktop_sftp_runtime_executes_sftp_chmod_and_refreshes_listing() {
    use app_kernel::SftpEvent;
    use ssh_core::{AuthChallengeKind, AuthResponse, SessionPool};
    use vard_desktop::sftp_runtime::DesktopSftpRuntime;

    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir_all(remote_root.path().join("bin")).expect("mkdir bin");
    fs::write(remote_root.path().join("bin/deploy.sh"), b"#!/bin/sh\n").expect("write deploy.sh");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio rt");

    let (addr, _auth_count, _sftp_count, server_task) =
        start_desktop_sftp_server(&rt, remote_root.path());

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(611),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("kh"));

    let (pool, mut feed) = SessionPool::new(|| {});
    let tofu_task = rt.spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let waker_slot = Arc::new(parking_lot::Mutex::new(None));
    let mut sftp_rt = DesktopSftpRuntime::new_with_pool(rt.handle().clone(), pool, waker_slot);
    sftp_rt.register_host_config(cfg);

    // Execute recursive chmod 0o0750 on /bin via DesktopSftpRuntime.
    assert!(sftp_rt.handle_command(AppCommand::SftpChmod {
        host_id: HostId(611),
        path: "/bin".to_owned(),
        mode: 0o0750,
        recursive: true,
    }));

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut chmod_done = false;
    while Instant::now() < deadline {
        for ev in sftp_rt.drain_events() {
            if let SftpEvent::MutationCompleted {
                host_id,
                refresh_path,
            } = ev
                && host_id == HostId(611)
                && refresh_path == "/"
            {
                chmod_done = true;
                break;
            }
        }
        if chmod_done {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(chmod_done, "SftpChmod must emit MutationCompleted");

    // Listing /bin reports updated permissions 0o0750 on deploy.sh.
    assert!(sftp_rt.handle_command(AppCommand::SftpNavigate {
        host_id: HostId(611),
        path: "/bin".to_owned(),
    }));
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut updated_mode = None;
    while Instant::now() < deadline {
        for ev in sftp_rt.drain_events() {
            if let SftpEvent::DirectoryListed {
                host_id, entries, ..
            } = ev
                && host_id == HostId(611)
                && let Some(entry) = entries.iter().find(|e| e.name == "deploy.sh")
            {
                updated_mode = entry.permissions.map(|p| p & 0o7777);
                break;
            }
        }
        if updated_mode.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(updated_mode, Some(0o0750));

    tofu_task.abort();
    server_task.abort();
}

#[test]
fn desktop_sftp_runtime_sync_plan_dry_run_and_bounded_quick_preview_off_ui_thread() {
    use app_kernel::SftpEvent;
    use ssh_core::{AuthChallengeKind, AuthResponse, SessionPool};
    use vard_desktop::sftp_runtime::DesktopSftpRuntime;

    let remote_root = TempDir::new().expect("remote tempdir");
    let local_root = TempDir::new().expect("local tempdir");

    // Remote sync target baseline.
    fs::create_dir(remote_root.path().join("sync_root")).expect("remote sync_root");
    fs::write(remote_root.path().join("sync_root/same.txt"), b"same").expect("remote same");
    fs::write(
        remote_root.path().join("sync_root/overwrite.txt"),
        b"old-content",
    )
    .expect("remote overwrite");
    fs::write(remote_root.path().join("sync_root/extra.txt"), b"extra").expect("remote extra");
    // Bounded preview fixtures.
    fs::write(remote_root.path().join("small.log"), b"hello preview\n").expect("small log");
    fs::write(
        remote_root.path().join("too_big.log"),
        vec![b'a'; 128 * 1024 + 1],
    )
    .expect("big log");

    // Local sync tree.
    fs::write(local_root.path().join("same.txt"), b"same").expect("local same");
    fs::write(
        local_root.path().join("overwrite.txt"),
        b"new-content-longer",
    )
    .expect("local overwrite");
    fs::write(local_root.path().join("added.txt"), b"added").expect("local added");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio rt");
    let (addr, _auth_count, _sftp_count, server_task) =
        start_desktop_sftp_server(&rt, remote_root.path());

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(611),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("kh"));
    let (pool, mut feed) = SessionPool::new(|| {});
    let tofu_task = rt.spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });
    let waker_slot = Arc::new(parking_lot::Mutex::new(None));
    let mut sftp_rt = DesktopSftpRuntime::new_with_pool(rt.handle().clone(), pool, waker_slot);
    sftp_rt.register_host_config(cfg);
    sftp_rt.register_host_environment(HostId(611), Environment::Dev);

    let wait_event =
        |sftp_rt: &mut DesktopSftpRuntime, pred: &mut dyn FnMut(&SftpEvent) -> bool| -> SftpEvent {
            let deadline = Instant::now() + Duration::from_secs(6);
            loop {
                for ev in sftp_rt.drain_events() {
                    if pred(&ev) {
                        return ev;
                    }
                }
                assert!(Instant::now() < deadline, "timed out waiting for SftpEvent");
                std::thread::sleep(Duration::from_millis(15));
            }
        };

    // 1. Quick preview small text file succeeds off the UI thread.
    assert!(sftp_rt.handle_command(AppCommand::SftpQuickPreview {
        host_id: HostId(611),
        remote_path: "/small.log".to_owned(),
    }));
    let ev = wait_event(
        &mut sftp_rt,
        &mut |ev| matches!(ev, SftpEvent::PreviewReady { remote_path, .. } if remote_path == "/small.log"),
    );
    match ev {
        SftpEvent::PreviewReady {
            content, byte_len, ..
        } => {
            assert_eq!(content, "hello preview\n");
            assert_eq!(byte_len, 14);
        }
        _ => unreachable!(),
    }

    // 2. Over-cap file is rejected with the strict bounded cap (no full read/UI block).
    assert!(sftp_rt.handle_command(AppCommand::SftpQuickPreview {
        host_id: HostId(611),
        remote_path: "/too_big.log".to_owned(),
    }));
    let ev = wait_event(
        &mut sftp_rt,
        &mut |ev| matches!(ev, SftpEvent::PreviewFailed { remote_path, .. } if remote_path == "/too_big.log"),
    );
    match ev {
        SftpEvent::PreviewFailed { message, .. } => {
            assert!(
                message.contains("超过预览上限"),
                "expected size-cap error, got: {message}"
            );
        }
        _ => unreachable!(),
    }

    // 3. Sync plan computation off UI thread yields structured Add/Overwrite/Delete/Unchanged.
    assert!(sftp_rt.handle_command(AppCommand::SftpComputeSyncPlan {
        host_id: HostId(611),
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.path().to_path_buf(),
        remote_root: "/sync_root".to_owned(),
    }));
    let plan_ev = wait_event(&mut sftp_rt, &mut |ev| {
        matches!(ev, SftpEvent::SyncPlanReady { .. })
    });
    let SftpEvent::SyncPlanReady { plan, .. } = plan_ev else {
        unreachable!()
    };
    assert_eq!(plan.add_count(), 1, "plan: {:?}", plan.entries);
    assert_eq!(plan.overwrite_count(), 1, "plan: {:?}", plan.entries);
    assert_eq!(
        plan.delete_extraneous_count(),
        1,
        "plan: {:?}",
        plan.entries
    );
    assert_eq!(plan.unchanged_count(), 1, "plan: {:?}", plan.entries);

    // 4. Dry-run execute reports exact counts with ZERO remote mutations.
    assert!(sftp_rt.handle_command(AppCommand::SftpExecuteSyncPlan {
        host_id: HostId(611),
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.path().to_path_buf(),
        remote_root: "/sync_root".to_owned(),
        include_delete: true,
        confirmed_delete_paths: None,
        dry_run: true,
    }));
    let ev = wait_event(&mut sftp_rt, &mut |ev| {
        matches!(ev, SftpEvent::SyncExecuted { .. })
    });
    let SftpEvent::SyncExecuted { report, .. } = ev else {
        unreachable!()
    };
    assert!(report.dry_run);
    assert_eq!(report.added, 1);
    assert_eq!(report.overwritten, 1);
    assert_eq!(report.deleted, 1);
    assert_eq!(report.bytes_transferred, 0);
    assert_eq!(
        fs::read(remote_root.path().join("sync_root/overwrite.txt")).unwrap(),
        b"old-content"
    );
    assert!(remote_root.path().join("sync_root/extra.txt").exists());
    assert!(!remote_root.path().join("sync_root/added.txt").exists());

    // 5. Real execute with include_delete=false overwrites/adds but never deletes extraneous.
    assert!(sftp_rt.handle_command(AppCommand::SftpExecuteSyncPlan {
        host_id: HostId(611),
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.path().to_path_buf(),
        remote_root: "/sync_root".to_owned(),
        include_delete: false,
        confirmed_delete_paths: None,
        dry_run: false,
    }));
    let ev = wait_event(&mut sftp_rt, &mut |ev| {
        matches!(ev, SftpEvent::SyncExecuted { .. })
    });
    let SftpEvent::SyncExecuted { report, .. } = ev else {
        unreachable!()
    };
    assert!(!report.dry_run);
    assert_eq!(report.added, 1);
    assert_eq!(report.overwritten, 1);
    assert_eq!(report.deleted, 0);
    assert_eq!(
        fs::read(remote_root.path().join("sync_root/overwrite.txt")).unwrap(),
        b"new-content-longer"
    );
    assert_eq!(
        fs::read(remote_root.path().join("sync_root/added.txt")).unwrap(),
        b"added"
    );
    assert!(
        remote_root.path().join("sync_root/extra.txt").exists(),
        "delete-disabled sync must preserve extraneous remote files"
    );

    tofu_task.abort();
    server_task.abort();
}

#[test]
fn desktop_sftp_runtime_prod_delete_requires_runtime_verified_confirmation_and_exact_plan() {
    use app_kernel::SftpEvent;
    use ssh_core::{AuthChallengeKind, AuthResponse, SessionPool};
    use vard_desktop::sftp_runtime::DesktopSftpRuntime;

    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir(remote_root.path().join("sync_root")).expect("remote sync_root");
    fs::write(
        remote_root.path().join("sync_root/extra.txt"),
        b"must-not-delete-without-confirmation",
    )
    .expect("remote extra");
    let local_root = TempDir::new().expect("local tempdir");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio rt");
    let (addr, _auth_count, _sftp_count, server_task) =
        start_desktop_sftp_server(&rt, remote_root.path());

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(612),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("kh"));
    let (pool, mut feed) = SessionPool::new(|| {});
    let tofu_task = rt.spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });
    let waker_slot = Arc::new(parking_lot::Mutex::new(None));
    let mut sftp_rt = DesktopSftpRuntime::new_with_pool(rt.handle().clone(), pool, waker_slot);
    sftp_rt.register_host_config(cfg);
    sftp_rt.register_host_environment(HostId(612), Environment::Prod);

    let wait_event =
        |sftp_rt: &mut DesktopSftpRuntime, pred: &mut dyn FnMut(&SftpEvent) -> bool| -> SftpEvent {
            let deadline = Instant::now() + Duration::from_secs(6);
            loop {
                for ev in sftp_rt.drain_events() {
                    if pred(&ev) {
                        return ev;
                    }
                }
                assert!(Instant::now() < deadline, "timed out waiting for SftpEvent");
                std::thread::sleep(Duration::from_millis(15));
            }
        };

    // Runtime stores the preview plan it computed as the trusted delete-path snapshot.
    assert!(sftp_rt.handle_command(AppCommand::SftpComputeSyncPlan {
        host_id: HostId(612),
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.path().to_path_buf(),
        remote_root: "/sync_root".to_owned(),
    }));
    let plan_ev = wait_event(&mut sftp_rt, &mut |ev| {
        matches!(ev, SftpEvent::SyncPlanReady { .. })
    });
    let SftpEvent::SyncPlanReady { plan, .. } = plan_ev else {
        unreachable!()
    };
    let delete_paths = plan.delete_paths();
    assert_eq!(delete_paths, vec!["/sync_root/extra.txt".to_owned()]);

    // Bypass attempt 1: forged execute payload with matching paths but NO runtime confirmation.
    assert!(sftp_rt.handle_command(AppCommand::SftpExecuteSyncPlan {
        host_id: HostId(612),
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.path().to_path_buf(),
        remote_root: "/sync_root".to_owned(),
        include_delete: true,
        confirmed_delete_paths: Some(delete_paths.clone()),
        dry_run: false,
    }));
    let failed = wait_event(&mut sftp_rt, &mut |ev| {
        matches!(ev, SftpEvent::SyncFailed { .. })
    });
    assert!(
        matches!(
            failed,
            SftpEvent::SyncFailed {
                host_id: HostId(612),
                ..
            }
        ),
        "unconfirmed prod delete must fail closed"
    );
    assert!(remote_root.path().join("sync_root/extra.txt").exists());

    // Bypass attempt 2: confirmation command with a tampered delete path is rejected.
    assert!(!sftp_rt.handle_command(AppCommand::SftpConfirmSyncDelete {
        host_id: HostId(612),
        local_root: local_root.path().to_path_buf(),
        remote_root: "/sync_root".to_owned(),
        delete_paths: vec!["/sync_root/other.txt".to_owned()],
    }));

    // Bypass attempt 3: exact confirmation exists, but execute payload path list is mismatched.
    assert!(sftp_rt.handle_command(AppCommand::SftpConfirmSyncDelete {
        host_id: HostId(612),
        local_root: local_root.path().to_path_buf(),
        remote_root: "/sync_root".to_owned(),
        delete_paths: delete_paths.clone(),
    }));
    assert!(sftp_rt.handle_command(AppCommand::SftpExecuteSyncPlan {
        host_id: HostId(612),
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.path().to_path_buf(),
        remote_root: "/sync_root".to_owned(),
        include_delete: true,
        confirmed_delete_paths: Some(vec!["/sync_root/unlisted.txt".to_owned()]),
        dry_run: false,
    }));
    let failed = wait_event(&mut sftp_rt, &mut |ev| {
        matches!(ev, SftpEvent::SyncFailed { .. })
    });
    assert!(matches!(failed, SftpEvent::SyncFailed { .. }));
    assert!(
        remote_root.path().join("sync_root/extra.txt").exists(),
        "mismatched prod delete payload must not delete any remote path"
    );

    // Exact confirm + exact execute payload + prod environment succeeds for that exact path.
    assert!(sftp_rt.handle_command(AppCommand::SftpExecuteSyncPlan {
        host_id: HostId(612),
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.path().to_path_buf(),
        remote_root: "/sync_root".to_owned(),
        include_delete: true,
        confirmed_delete_paths: Some(delete_paths),
        dry_run: false,
    }));
    let executed = wait_event(&mut sftp_rt, &mut |ev| {
        matches!(ev, SftpEvent::SyncExecuted { .. })
    });
    let SftpEvent::SyncExecuted { report, .. } = executed else {
        unreachable!()
    };
    assert_eq!(report.deleted, 1);
    assert!(!remote_root.path().join("sync_root/extra.txt").exists());

    tofu_task.abort();
    server_task.abort();
}

#[test]
fn headless_sftp_table_has_uniform_text_size_no_white_name_bg_and_full_row_hover_in_light_mode() {
    let win_w = 1140.0;
    let win_h = 740.0;
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(false, 1.0),
    );
    rt.on_key = Some(on_key);
    rt.state.app_state.shell_ui.theme_mode = vard_desktop::ui_overlays::ThemeMode::Light;
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    t += 1.0 / 60.0;
    rt.frame(t);

    rt.state.app_state.sftp.set_entries_for_test(vec![
        SftpEntry {
            path: "/usr/bin".to_owned(),
            name: "bin".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: Some(1_772_960_000),
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            path: "/usr/lib".to_owned(),
            name: "lib".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: Some(1_772_960_120),
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
    ]);

    click_key(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    // Move pointer onto the second row ("/usr/lib") to verify full-row hover styling.
    let [tx, ty, tw, _th] = assert_within_window(&rt, SFTP_FILE_TABLE_KEY, win_w, win_h);
    let hover_x = tx + tw * 0.25;
    let hover_y = ty + 28.0 + 28.0 + 14.0;
    rt.pointer_move(hover_x, hover_y);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    let elements = rt.elements();

    // 1. Every rendered text element inside the SFTP file table must share the unified 11.5px size.
    let table_prefix = format!("{SFTP_FILE_TABLE_KEY}/");
    let mut text_sizes = Vec::new();
    for el in &elements {
        if el.path.contains(&table_prefix)
            && let Some(ts) = &el.text_style
            && el.text.as_deref().is_some_and(|s| !s.trim().is_empty())
        {
            text_sizes.push((el.text.clone().unwrap_or_default(), ts.size));
        }
    }
    assert!(
        !text_sizes.is_empty(),
        "expected visible text elements inside SFTP file table"
    );
    for (label, size) in &text_sizes {
        assert!(
            (size - 11.5).abs() < 0.01,
            "SFTP table text `{label}` must be 11.5px for visual uniformity, got {size}"
        );
    }

    // 2. No gridcell in the SFTP file table may have an opaque pure-white fill masking row hover.
    let white = rune::Color::srgb(0xFFFFFF);
    for el in &elements {
        if el.path.contains(&table_prefix) && el.role == "gridcell" {
            let is_opaque_white = el.effective_fill.is_some_and(|c| {
                c.a > 0.99
                    && (c.r - white.r).abs() < 0.01
                    && (c.g - white.g).abs() < 0.01
                    && (c.b - white.b).abs() < 0.01
            });
            assert!(
                !is_opaque_white,
                "SFTP gridcell `{}` must not paint an opaque white fill over chrome_bg/hover",
                el.path
            );
        }
    }

    // 3. The hovered data row at `(hover_x, hover_y)` must resolve a visible hover fill matching
    // light `hover_bg` (not masked by a frozen white cell).
    let hovered_row = elements
        .iter()
        .find(|el| {
            el.path.contains(&table_prefix)
                && el.role == "row"
                && hover_y >= el.rect[1]
                && hover_y <= el.rect[1] + el.rect[3]
        })
        .expect("expected hovered data row in SFTP table");
    let expected_hover =
        app_kit::EnvironmentTokens::for_environment(app_kernel::Environment::Dev, false).hover_bg;
    let row_fill = hovered_row
        .effective_fill
        .expect("hovered SFTP row must resolve a visible hover fill");
    assert!(
        (row_fill.r - expected_hover.r).abs() < 0.02
            && (row_fill.g - expected_hover.g).abs() < 0.02
            && (row_fill.b - expected_hover.b).abs() < 0.02
            && row_fill.a > 0.95,
        "expected hovered row fill {:?}, got {:?}",
        expected_hover,
        row_fill
    );
}

#[test]
fn closing_sftp_panel_keeps_transfers_running_in_bottom_floating_popover() {
    use app_kernel::SftpEvent;

    let (win_w, win_h) = (1140.0, 740.0);
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Open SFTP panel and inject an active upload transfer for HostId(1).
    click_key(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.state.app_state.sftp.panel_open());

    rt.state
        .host
        .inject_sftp_event_for_test(SftpEvent::TransferUpdated(SftpTransferItem {
            id: SftpTransferId(42),
            host_id: HostId(1),
            direction: SftpTransferDirection::Upload,
            local_path: PathBuf::from("/local/archive.tar.gz"),
            remote_path: "/workspace/archive.tar.gz".to_owned(),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 256 * 1024,
            total_bytes: Some(1024 * 1024),
            resumed_from_offset: 0,
            status: SftpTransferStatus::Running,
            is_recursive: false,
            files_completed: 0,
            total_files: None,
            current_file: None,
        }));
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    // Starting a transfer auto-opens the floating transfer popover by default (non-blocking).
    assert_within_window(&rt, SFTP_TRANSFER_POPOVER_KEY, win_w, win_h);
    assert_within_window(&rt, "vard-sftp-transfer-item-42", win_w, win_h);

    // Close SFTP panel while floating transfer popover is open -> non-blocking click succeeds and
    // transfer is NOT cancelled or removed.
    click_key(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(!rt.state.app_state.sftp.panel_open());
    assert_eq!(rt.state.app_state.sftp.active_transfers().len(), 1);
    assert_eq!(
        rt.state.app_state.sftp.active_transfers()[0].status,
        SftpTransferStatus::Running
    );

    // Manually closing the popover stays closed across subsequent progress updates for the same transfer.
    assert_within_window(&rt, SFTP_TRANSFER_FOOTER_BTN_KEY, win_w, win_h);
    click_key(&mut rt, SFTP_TRANSFER_FOOTER_BTN_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.presented(SFTP_TRANSFER_POPOVER_KEY).is_none());

    // Transfer continues receiving progress updates while SFTP panel stays closed.
    rt.state
        .host
        .inject_sftp_event_for_test(SftpEvent::TransferUpdated(SftpTransferItem {
            id: SftpTransferId(42),
            host_id: HostId(1),
            direction: SftpTransferDirection::Upload,
            local_path: PathBuf::from("/local/archive.tar.gz"),
            remote_path: "/workspace/archive.tar.gz".to_owned(),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 768 * 1024,
            total_bytes: Some(1024 * 1024),
            resumed_from_offset: 0,
            status: SftpTransferStatus::Running,
            is_recursive: false,
            files_completed: 0,
            total_files: None,
            current_file: None,
        }));
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.sftp.active_transfers()[0].bytes_transferred,
        768 * 1024
    );
    assert!(
        rt.presented(SFTP_TRANSFER_POPOVER_KEY).is_none(),
        "progress ticks for an already-seen transfer must respect manual popover close"
    );

    // Clicking the bottom footer transfer trigger re-opens the floating transfer popover while SFTP is closed.
    click_key(&mut rt, SFTP_TRANSFER_FOOTER_BTN_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, SFTP_TRANSFER_POPOVER_KEY, win_w, win_h);
    assert_within_window(&rt, "vard-sftp-transfer-item-42", win_w, win_h);
}

#[test]
fn headless_notices_render_as_floating_toasts_with_loading_state_without_pushing_workspace_down() {
    use vard_desktop::tick::{
        ASYNC_TOAST_UPDATER_SLOT, TerminalErgonomicsNotice, TerminalNoticeTone, ToastTone,
    };
    use vard_desktop::ui_overlays::{
        RECORDING_NOTICE_BANNER_KEY, RecordingToastState, TERMINAL_ERGONOMICS_NOTICE_BANNER_KEY,
    };
    use vard_desktop::{ASYNC_LOADING_TOAST_KEY, TOAST_REGION_KEY};

    let (win_w, win_h) = (1140.0, 740.0);
    let mut rt = Runtime::new(
        DesktopApp::new_loopback(),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    let baseline_workspace_y = rt
        .presented("vard-workspace-body")
        .expect("workspace body must be presented")
        .0[1];

    // Activate a Loading async toast, a transient Info toast, and a transient Recording toast.
    rt.update(|app, _tx| {
        app.app_state.upsert_async_toast(
            ASYNC_TOAST_UPDATER_SLOT,
            ASYNC_LOADING_TOAST_KEY,
            ToastTone::Loading,
            "检查更新",
            "正在检查最新版本...",
            0.0,
        );
        app.app_state.terminal_notice = Some(TerminalErgonomicsNotice {
            pane_id: PaneId(1),
            tone: TerminalNoticeTone::Info,
            badge: "SFTP".to_owned(),
            message: "已复制路径：/etc/nginx".to_owned(),
            created_at_secs: 0.0,
        });
        app.app_state.shell_ui.recording_toast = Some(RecordingToastState::Started {
            pane_id: PaneId(1),
            path: "/tmp/session.cast".to_owned(),
            copied: false,
            created_at_secs: 0.0,
        });
    });
    t += 1.0 / 60.0;
    rt.frame(t);

    let with_toasts_workspace_y = rt
        .presented("vard-workspace-body")
        .expect("workspace body must stay presented")
        .0[1];
    assert!(
        (with_toasts_workspace_y - baseline_workspace_y).abs() < 0.5,
        "floating Toasts must never push workspace down below titlebar (before={baseline_workspace_y}, after={with_toasts_workspace_y})"
    );
    assert_within_window(&rt, TOAST_REGION_KEY, win_w, win_h);
    assert_within_window(&rt, TERMINAL_ERGONOMICS_NOTICE_BANNER_KEY, win_w, win_h);
    assert_within_window(&rt, ASYNC_LOADING_TOAST_KEY, win_w, win_h);
    assert_within_window(&rt, RECORDING_NOTICE_BANNER_KEY, win_w, win_h);

    // Toast stack must be anchored in the bottom-right quadrant above the bottom footer.
    let [tx, ty, tw, th] = rt.presented(TOAST_REGION_KEY).expect("toast stack rect").0;
    assert!(
        tx > win_w * 0.5 && ty + th > win_h * 0.5 && ty + th < win_h - 20.0,
        "Toasts must anchor at bottom-right above footer, got [{tx}, {ty}, {tw}, {th}]"
    );

    // Loading toast must render an animated Loader progressbar icon.
    let has_loader = rt.elements().iter().any(|node| node.role == "progressbar");
    assert!(
        has_loader,
        "Loading toast must include an animated Loader icon"
    );

    // After 6s: transient Info & Recording toasts auto-dismiss, while Loading toast stays resident.
    rt.update(|app, _tx| {
        app.step_tick_for_test(6.0);
    });
    rt.frame(6.0);
    assert!(
        rt.state.app_state.terminal_notice.is_none(),
        "non-Loading terminal notice toast must auto-dismiss after timeout"
    );
    assert!(
        rt.state.app_state.shell_ui.recording_toast.is_none(),
        "recording toast must auto-dismiss after timeout"
    );
    assert_eq!(
        rt.state.app_state.async_toasts.len(),
        1,
        "Loading toast must stay resident past 5s until async work completes"
    );
    assert!(rt.find(ASYNC_LOADING_TOAST_KEY).is_some());

    // Completion transitions the EXACT SAME Toast instance (same key) from Loading -> Success.
    rt.update(|app, _tx| {
        app.app_state.upsert_async_toast(
            ASYNC_TOAST_UPDATER_SLOT,
            ASYNC_LOADING_TOAST_KEY,
            ToastTone::Success,
            "检查更新",
            "当前已是最新版本",
            6.5,
        );
    });
    rt.frame(6.5);
    assert_eq!(
        rt.state.app_state.async_toasts.len(),
        1,
        "completing async op must mutate the same Toast instance rather than spawning a second Toast"
    );
    assert!(rt.find(ASYNC_LOADING_TOAST_KEY).is_some());
    assert!(rt.elements().iter().any(|el| {
        el.text
            .as_deref()
            .is_some_and(|s| s.contains("当前已是最新版本"))
    }));

    // Settled Success toast then auto-dismisses after 5s.
    rt.update(|app, _tx| {
        app.step_tick_for_test(12.0);
    });
    rt.frame(12.0);
    assert!(
        rt.state.app_state.async_toasts.is_empty(),
        "settled Success/Error toast must auto-dismiss after timeout"
    );
    assert!(rt.find(ASYNC_LOADING_TOAST_KEY).is_none());
}

#[test]
fn live_ssh_connection_renders_in_terminal_pane_until_connected() {
    use app_kernel::PaneSummary;
    use ssh_core::TransportSessionState;
    use vard_desktop::RECONNECT_NOW_BUTTON_KEY;
    use vard_desktop::tick::{LiveConnectStep, TickHost};
    use vard_desktop::ui_overlays::CONN_LIFECYCLE_CARD_KEY;

    for ((win_w, win_h), dark) in [((1140.0, 740.0), true), ((1140.0, 420.0), false)] {
        let mut rt = Runtime::new(
            DesktopApp::new_loopback(),
            view,
            (win_w, win_h),
            Env::new(dark, 1.0),
        );
        let mut t = 0.0;
        rt.state.step_tick_for_test(t);
        rt.frame(t);

        // Simulate an initial remote SSH pane that is still connecting (`connected = false`).
        let mut summary = PaneSummary {
            pane_id: PaneId(1),
            tab_id: app_kernel::TabId(1),
            host_id: HostId(1),
            host_label: "prod-web-01".to_owned(),
            environment: Environment::Prod,
            title: "prod-web-01".to_owned(),
            cwd: None,
            connected: false,
        };
        rt.state.host.set_pane_connected(PaneId(1), false);
        rt.state
            .app_state
            .host_transport_states
            .insert(HostId(1), TransportSessionState::Connecting);
        rt.state.app_state.begin_host_connection_progress(
            HostId(1),
            "root@10.0.1.5:22".to_owned(),
            None,
            "密码认证".to_owned(),
            0.0,
        );
        assert!(
            rt.state
                .app_state
                .pane_shows_connection_canvas(PaneId(1), &summary)
        );
        t += 1.0 / 60.0;
        rt.frame(t);

        let vp_key = pane_viewport_key(PaneId(1));
        // Redesigned connection card replaces the terminal viewport inside the pane.
        assert_within_window(&rt, CONN_LIFECYCLE_CARD_KEY, win_w, win_h);
        assert!(
            rt.find(&vp_key).is_none(),
            "terminal viewport must not be rendered before SSH connection succeeds"
        );

        // Connection error switches the in-pane card to Connection Failed with retry button pinned
        // inside bounds even on short 1140x420 viewports.
        rt.state
            .app_state
            .host_transport_states
            .insert(HostId(1), TransportSessionState::Disconnected);
        rt.state
            .app_state
            .host_transport_errors
            .insert(HostId(1), "Connection refused".to_owned());
        if let Some(p) = rt
            .state
            .app_state
            .host_connection_progress
            .get_mut(&HostId(1))
        {
            p.step = LiveConnectStep::Authenticating;
            p.mark_failed(0.4);
            assert_eq!(p.failed_step, Some(LiveConnectStep::Authenticating));
            assert!((p.elapsed_secs(2.0) - 0.4).abs() < 1e-6);
            p.push_log(0.4, "错误：目标主机拒绝连接");
        }
        t += 1.0 / 60.0;
        rt.frame(t);
        assert_within_window(&rt, CONN_LIFECYCLE_CARD_KEY, win_w, win_h);
        assert_within_window(&rt, RECONNECT_NOW_BUTTON_KEY, win_w, win_h);

        // Once connection succeeds via mark_backend_connected on a fast connection, the choreographed
        // animation paces cleanly through Dialing -> Authenticating -> OpeningPty -> Completed before
        // revealing the terminal viewport (~0.78s total).
        summary.connected = true;
        rt.update(|app, _tx| {
            app.host.set_pane_connected(PaneId(1), true);
            app.app_state
                .host_transport_states
                .insert(HostId(1), TransportSessionState::Connected);
            if let Some(p) = app.app_state.host_connection_progress.get_mut(&HostId(1)) {
                p.restart_for_reconnect(1.0);
                p.mark_backend_connected(1.02);
            }
        });
        assert!(
            rt.state
                .app_state
                .pane_shows_connection_canvas(PaneId(1), &summary),
            "fast connect / reconnect must play complete choreographed animation before revealing terminal"
        );
        rt.state.step_tick_for_test(1.10);
        assert_eq!(
            rt.state.app_state.host_connection_progress[&HostId(1)].display_step,
            LiveConnectStep::Dialing
        );
        rt.state.step_tick_for_test(1.20);
        assert_eq!(
            rt.state.app_state.host_connection_progress[&HostId(1)].display_step,
            LiveConnectStep::Authenticating
        );
        rt.state.step_tick_for_test(1.40);
        assert_eq!(
            rt.state.app_state.host_connection_progress[&HostId(1)].display_step,
            LiveConnectStep::OpeningPty
        );
        rt.state.step_tick_for_test(1.60);
        assert_eq!(
            rt.state.app_state.host_connection_progress[&HostId(1)].display_step,
            LiveConnectStep::Completed
        );
        assert!(
            rt.state
                .app_state
                .pane_shows_connection_canvas(PaneId(1), &summary),
            "Completed confirmation frame must hold briefly before terminal reveal"
        );
        rt.state.step_tick_for_test(1.80);
        assert!(
            !rt.state
                .app_state
                .pane_shows_connection_canvas(PaneId(1), &summary),
            "terminal viewport must replace connection card once Completed hold finishes"
        );
        t = 1.82;
        rt.frame(t);
        assert!(rt.find(CONN_LIFECYCLE_CARD_KEY).is_none());
        assert_within_window(&rt, &vp_key, win_w, win_h);

        // Opening another tab reusing an already-connected host does NOT replay the animation.
        rt.state.app_state.begin_host_connection_progress(
            HostId(1),
            "root@10.0.1.5:22".to_owned(),
            None,
            "密码认证".to_owned(),
            2.0,
        );
        assert!(
            !rt.state.app_state.host_connection_progress[&HostId(1)].reveal_animation_active,
            "multiplexed tab reuse on an already-connected host must skip connection animation"
        );
        assert!(
            !rt.state
                .app_state
                .pane_shows_connection_canvas(PaneId(1), &summary)
        );
    }
}

#[test]
fn slow_ssh_step_never_races_ahead_and_reconnect_replays_full_animation() {
    use vard_desktop::tick::{HostConnectionProgress, LiveConnectStep};

    let mut progress = HostConnectionProgress {
        started_at_secs: 0.0,
        finished_at_secs: None,
        step: LiveConnectStep::Dialing,
        display_step: LiveConnectStep::Dialing,
        display_step_entered_at_secs: 0.0,
        reveal_animation_active: true,
        showing_failed_card: false,
        failed_step: None,
        endpoint: "root@10.0.1.5:22".to_owned(),
        jump_label: None,
        auth_hint: "私钥认证".to_owned(),
        log_lines: vec!["[0.0s] 正在建立到 root@10.0.1.5:22 的 SSH 连接...".to_owned()],
        has_ever_connected: false,
    };

    // Backend is still Dialing at 1.5s -> visual step must stay honestly on Dialing.
    assert!(!progress.advance_animation(1.5));
    assert_eq!(progress.display_step, LiveConnectStep::Dialing);

    // Backend suddenly finishes at 1.52s -> each remaining step still gets its full crisp beat.
    progress.mark_backend_connected(1.52);
    assert!(progress.advance_animation(1.52));
    assert_eq!(progress.display_step, LiveConnectStep::Authenticating);
    assert!(!progress.advance_animation(1.65));
    assert!(progress.advance_animation(1.72));
    assert_eq!(progress.display_step, LiveConnectStep::OpeningPty);
    assert!(progress.advance_animation(1.92));
    assert_eq!(progress.display_step, LiveConnectStep::Completed);
    assert!(progress.reveal_animation_active);
    assert!(progress.advance_animation(2.10));
    assert!(!progress.reveal_animation_active);

    // Explicit reconnect restarts the full animation even after `has_ever_connected == true`.
    progress.restart_for_reconnect(5.0);
    assert!(progress.reveal_animation_active);
    assert!(progress.has_ever_connected);
    assert_eq!(progress.display_step, LiveConnectStep::Dialing);
}

#[test]
fn connection_cancel_and_failed_close_buttons_close_sole_tab_to_launch_canvas() {
    use std::sync::Arc;

    use app_kernel::{Environment, HostAuthMode, OpenHostTarget};
    use ssh_core::TransportSessionState;
    use tempfile::TempDir;
    use vard_desktop::ui_overlays::{
        CONN_LIFECYCLE_CANCEL_BTN_KEY, CONN_LIFECYCLE_CARD_KEY, LAUNCH_CANVAS_KEY,
    };
    use vard_desktop::vault_runtime::VaultBootstrapConfig;
    use vault_core::{
        Argon2Params, InMemorySecretStore, SecretString, VaultHostEntry, VaultSession,
    };

    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        session
            .data_mut()
            .expect("unlocked")
            .hosts
            .push(VaultHostEntry {
                id: HostId(1),
                alias: "demo-cancel".to_owned(),
                label: Some("Demo Cancel".to_owned()),
                hostname: "127.0.0.1".to_owned(),
                port: Some(1),
                user: Some("root".to_owned()),
                environment: Environment::Dev,
                group_id: None,
                tags: Vec::new(),
                jump_chain: None,
                auth_mode: Some(HostAuthMode::Password),
                identity_file: None,
                certificate_file: None,
                fido2_application: None,
                fido2_require_pin: false,
                password: Some(SecretString::new("secret")),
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
            });
        session.save().expect("save vault");
    }

    let app = DesktopApp::new_workspace_with_vault(VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    });
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), Env::new(false, 1.0));
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert!(rt.find(LAUNCH_CANVAS_KEY).is_some());

    let host_id = HostId(1);

    // 1) Open sole tab -> Connecting state -> click "取消连接" closes the tab back to launch canvas.
    rt.state
        .app_state
        .push_input(TickInput::Command(AppCommand::OpenHostPane {
            host_id,
            target: OpenHostTarget::NewTab,
        }));
    t += 1.0 / 60.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 1);
    assert!(
        rt.find(CONN_LIFECYCLE_CARD_KEY).is_some(),
        "connecting card must render on newly opened SSH tab"
    );
    assert!(
        rt.find(CONN_LIFECYCLE_CANCEL_BTN_KEY).is_some(),
        "取消连接 button must render on connecting card"
    );

    rt.click(CONN_LIFECYCLE_CANCEL_BTN_KEY);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.workspace_layout.tabs.is_empty(),
        "clicking 取消连接 on sole connecting tab must close the tab"
    );
    assert!(
        rt.state.app_state.shell_ui.launch_mode,
        "closing sole connecting tab must return to launch canvas"
    );
    assert!(rt.find(CONN_LIFECYCLE_CARD_KEY).is_none());
    assert!(rt.find(LAUNCH_CANVAS_KEY).is_some());

    // 2) Open sole tab again -> Failed state -> click "关闭" closes the tab back to launch canvas.
    t += 1.0 / 60.0;
    let t_open = t;
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::OpenHostPane {
                host_id,
                target: OpenHostTarget::NewTab,
            }));
        app.step_tick_for_test(t_open);
        app.app_state
            .host_transport_states
            .insert(host_id, TransportSessionState::Disconnected);
        app.app_state
            .host_transport_errors
            .insert(host_id, "Connection refused".to_owned());
        if let Some(p) = app.app_state.host_connection_progress.get_mut(&host_id) {
            p.mark_failed(t_open);
        }
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(rt.state.app_state.workspace_layout.tabs.len(), 1);
    assert!(
        rt.find(CONN_LIFECYCLE_CANCEL_BTN_KEY).is_some(),
        "关闭 button must render on failed connection card"
    );

    rt.click(CONN_LIFECYCLE_CANCEL_BTN_KEY);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(
        rt.state.app_state.workspace_layout.tabs.is_empty(),
        "clicking 关闭 on sole failed tab must close the tab"
    );
    assert!(
        rt.state.app_state.shell_ui.launch_mode,
        "closing sole failed tab must return to launch canvas"
    );
    assert!(rt.find(CONN_LIFECYCLE_CARD_KEY).is_none());
    assert!(rt.find(LAUNCH_CANVAS_KEY).is_some());
}
