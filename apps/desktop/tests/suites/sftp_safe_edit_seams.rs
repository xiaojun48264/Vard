use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use app_kernel::{
    AppCommand, Environment, HostId, PaneId, SftpEditConflict, SftpEditId, SftpEditStatus, TabId,
};
use feature_sftp_browser::{
    SFTP_DIFF_CANCEL_BTN_KEY, SFTP_DIFF_CLOSE_SESSION_BTN_KEY, SFTP_DIFF_CONFIRM_BTN_KEY,
    SFTP_DIFF_CONFLICT_BANNER_KEY, SFTP_DIFF_DIALOG_PANEL_KEY, SFTP_DIFF_FORCE_BTN_KEY,
    SFTP_DIFF_MODE_BTN_KEY, SFTP_DIFF_RELOAD_BTN_KEY, SFTP_DIFF_VIEW_KEY, SFTP_EDIT_BANNER_KEY,
    SftpEditSessionUi,
};
use rune::{Env, Runtime};
use rune_kit::diff::DiffMode;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};
use sftp_core::SafeEditConfig;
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
fn headless_diff_view_modal_renders_within_bounds_in_normal_and_conflict_modes() {
    let win_w = 960.0;
    let win_h = 620.0;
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

    // Open SFTP panel so active edit banner is also rendered & checked.
    click_key(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    rt.settle_all();

    // 1. Mount normal Modified DiffView modal.
    let edit_id = SftpEditId(1);
    rt.state
        .app_state
        .sftp
        .open_diff_session_for_test(SftpEditSessionUi {
            edit_id,
            host_id: HostId(1),
            tab_id: Some(TabId(1)),
            pane_id: Some(PaneId(1)),
            remote_path: "/etc/nginx/nginx.conf".to_owned(),
            local_path: PathBuf::from("/private/vard/session-1/nginx.conf"),
            baseline_content: "worker_processes 2;\nkeepalive_timeout 65;\n".to_owned(),
            baseline_hash: "1111222233334444".to_owned(),
            baseline_mtime: Some(1_700_000_000),
            baseline_size: 42,
            local_content: "worker_processes 8;\nkeepalive_timeout 120;\n".to_owned(),
            local_hash: "aaaa555566667777".to_owned(),
            status: SftpEditStatus::Modified,
            conflict: None,
            last_error: None,
        });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    assert_within_window(&rt, SFTP_EDIT_BANNER_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_DIALOG_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_VIEW_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_MODE_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_CONFIRM_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_CANCEL_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_CLOSE_SESSION_BTN_KEY, win_w, win_h);
    assert!(rt.presented(SFTP_DIFF_CONFLICT_BANNER_KEY).is_none());

    // Toggle Unified -> Split mode via button click.
    assert_eq!(rt.state.app_state.sftp.diff_mode(), DiffMode::Unified);
    click_key(&mut rt, SFTP_DIFF_MODE_BTN_KEY, &mut t);
    assert_eq!(rt.state.app_state.sftp.diff_mode(), DiffMode::Split);
    assert_within_window(&rt, SFTP_DIFF_VIEW_KEY, win_w, win_h);

    // Cancel closes the modal cleanly.
    click_key(&mut rt, SFTP_DIFF_CANCEL_BTN_KEY, &mut t);
    assert!(!rt.state.app_state.sftp.is_diff_modal_open());

    // 2. Mount Conflict DiffView modal -> conflict banner + Reload Remote + Force Overwrite within bounds.
    rt.state
        .app_state
        .sftp
        .open_diff_session_for_test(SftpEditSessionUi {
            edit_id,
            host_id: HostId(1),
            tab_id: Some(TabId(1)),
            pane_id: Some(PaneId(1)),
            remote_path: "/etc/nginx/nginx.conf".to_owned(),
            local_path: PathBuf::from("/private/vard/session-1/nginx.conf"),
            baseline_content: "worker_processes 2;\n".to_owned(),
            baseline_hash: "1111222233334444".to_owned(),
            baseline_mtime: Some(1_700_000_000),
            baseline_size: 20,
            local_content: "worker_processes 8;\n".to_owned(),
            local_hash: "aaaa555566667777".to_owned(),
            status: SftpEditStatus::Conflict,
            conflict: Some(SftpEditConflict {
                baseline_hash: "1111222233334444".to_owned(),
                baseline_mtime: Some(1_700_000_000),
                baseline_size: 20,
                remote_hash: "9999888877776666".to_owned(),
                remote_mtime: Some(1_700_000_120),
                remote_size: 28,
                local_content: "worker_processes 8;\n".to_owned(),
                remote_content: "worker_processes 4;\n# ops\n".to_owned(),
            }),
            last_error: None,
        });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    assert_within_window(&rt, SFTP_DIFF_DIALOG_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_CONFLICT_BANNER_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_VIEW_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_RELOAD_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_FORCE_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_CANCEL_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_DIFF_CLOSE_SESSION_BTN_KEY, win_w, win_h);
    assert!(
        rt.presented(SFTP_DIFF_CONFIRM_BTN_KEY).is_none(),
        "normal Confirm Upload must be replaced by Reload Remote / Force Overwrite on conflict"
    );
}

// ---- End-to-end in-process russh::server + DesktopApp Safe-Edit & Cleanup tests ----

struct MiniFsSftp {
    root: PathBuf,
    next_id: AtomicU64,
    open_dirs: HashMap<SftpHandle, Option<Vec<File>>>,
    open_files: HashMap<SftpHandle, fs::File>,
}

impl MiniFsSftp {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_id: AtomicU64::new(1),
            open_dirs: HashMap::new(),
            open_files: HashMap::new(),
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

    fn attrs(meta: &fs::Metadata) -> FileAttributes {
        let mut a = FileAttributes::empty();
        a.size = Some(meta.len());
        if meta.is_dir() {
            a.set_dir(true);
            a.permissions = Some(a.permissions.unwrap_or(0) | 0o755);
        } else {
            a.set_regular(true);
            a.permissions = Some(a.permissions.unwrap_or(0) | 0o644);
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
        let (p, _) = self.resolve(&path);
        let meta = fs::metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: Self::attrs(&meta),
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let (p, _) = self.resolve(&path);
        let mut files = Vec::new();
        for entry in fs::read_dir(&p).map_err(|_| StatusCode::NoSuchFile)? {
            let entry = entry.map_err(|_| StatusCode::Failure)?;
            let meta = entry.metadata().map_err(|_| StatusCode::Failure)?;
            files.push(File::new(
                entry.file_name().to_string_lossy().into_owned(),
                Self::attrs(&meta),
            ));
        }
        let handle = SftpHandle::from(format!(
            "d-{}",
            self.next_id.fetch_add(1, Ordering::Relaxed)
        ));
        self.open_dirs.insert(handle.clone(), Some(files));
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
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Server for DesktopSftpServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        Self {
            root: self.root.clone(),
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl russh::server::Handler for DesktopSftpServer {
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
        session.data(channel, b"Ready\r\n".to_vec())?;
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
            session.channel_success(channel_id)?;
            russh_sftp::server::run(ch.into_stream(), MiniFsSftp::new(self.root.clone())).await;
            return Ok(());
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }
}

fn start_server(
    rt: &tokio::runtime::Runtime,
    root: &Path,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    rt.block_on(async {
        let mut srv = DesktopSftpServer {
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
            let _ = srv.run_on_socket(config, &listener).await;
        });
        (addr, task)
    })
}

fn tick_until(
    app: &mut DesktopApp,
    t: &mut f64,
    timeout: Duration,
    mut pred: impl FnMut(&DesktopApp) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        *t += 1.0 / 60.0;
        app.step_tick_for_test(*t);
        if app.app_state.auth_dialog.is_open() {
            app.app_state.push_input(TickInput::AuthDialog(
                vard_desktop::auth_dialog::AuthDialogAction::AcceptTofu,
            ));
        }
        if pred(app) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    false
}

#[test]
fn desktop_sftp_safe_edit_conflict_tab_close_cleanup_and_startup_sweep() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let edit_root = TempDir::new().expect("edit root tempdir");
    let remote_file = remote_root.path().join("service.conf");
    fs::write(&remote_file, "mode = prod\nreplicas = 2\n").expect("seed remote");

    // Seed an orphaned crash-leftover directory in edit_root before sweep.
    let stale_dir = edit_root.path().join("session-99999999-1-leftover");
    fs::create_dir(&stale_dir).expect("mkdir stale");
    fs::write(
        stale_dir.join(".vard-edit-session.meta"),
        "pid=99999999\nedit_id=1\n",
    )
    .expect("write stale meta");

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server rt");
    let (addr, server_task) = start_server(&server_rt, remote_root.path());

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut connect = SshConnectConfig::new(
        HostId(1210),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    connect.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let mut app = DesktopApp::new_ssh(SshLaunchConfig {
        host_label: "prod-web".to_owned(),
        environment: Environment::Prod,
        connect,
    });
    app.host.set_sftp_safe_edit_config_for_test(SafeEditConfig {
        temp_root: edit_root.path().to_path_buf(),
        watch_interval: Duration::from_millis(25),
        editor_launcher: None,
    });
    app.host.trigger_sftp_stale_sweep();

    let mut t = 0.0;
    // Wait for background stale sweep to delete orphaned dir without blocking UI.
    assert!(
        tick_until(&mut app, &mut t, Duration::from_secs(4), |_| !stale_dir
            .exists()),
        "startup stale sweep must remove orphaned session dir off the UI thread"
    );

    // Wait for SSH connection to settle, then create a second Tab so Tab 1 can be closed later.
    assert!(
        tick_until(&mut app, &mut t, Duration::from_secs(5), |a| {
            a.app_state.transport_state == ssh_core::TransportSessionState::Connected
        }),
        "SSH pane must connect"
    );
    app.app_state
        .push_input(TickInput::Command(AppCommand::CreateTab {
            title: Some("Spare".to_owned()),
        }));
    app.step_tick_for_test(t);
    app.app_state
        .push_input(TickInput::Command(AppCommand::SwitchTab(TabId(1))));
    app.step_tick_for_test(t);

    // Open remote safe-edit session on Tab 1.
    app.app_state
        .push_input(TickInput::Command(AppCommand::SftpOpenRemoteEdit {
            host_id: HostId(1210),
            remote_path: "/service.conf".to_owned(),
            tab_id: None,
            pane_id: None,
        }));
    assert!(
        tick_until(&mut app, &mut t, Duration::from_secs(5), |a| {
            !a.app_state.sftp.active_edit_sessions().is_empty()
        }),
        "EditSessionOpened must arrive in AppState"
    );

    let session = app.app_state.sftp.active_edit_sessions()[0].clone();
    let edit_id = session.edit_id;
    let local_path = session.local_path.clone();
    let session_dir = local_path.parent().expect("session dir").to_path_buf();
    assert_eq!(session.tab_id, Some(TabId(1)));
    assert!(local_path.exists());

    // Edit local file -> DiffView modal opens automatically.
    let local_edited = "mode = prod\nreplicas = 6\n";
    fs::write(&local_path, local_edited).expect("write local edit");
    assert!(
        tick_until(&mut app, &mut t, Duration::from_secs(4), |a| {
            a.app_state.sftp.is_diff_modal_open()
        }),
        "local save must open DiffView modal"
    );

    // Simulate third-party remote edit -> confirm upload is blocked with Conflict!
    let remote_concurrent = "mode = prod\nreplicas = 4\n# concurrent\n";
    fs::write(&remote_file, remote_concurrent).expect("concurrent remote edit");
    app.app_state
        .push_input(TickInput::Command(AppCommand::SftpConfirmEditUpload {
            edit_id,
        }));
    assert!(
        tick_until(&mut app, &mut t, Duration::from_secs(4), |a| {
            a.app_state
                .sftp
                .active_diff_session()
                .is_some_and(|s| s.status == SftpEditStatus::Conflict)
        }),
        "concurrent remote change must trigger EditConflictDetected"
    );
    assert_eq!(
        fs::read_to_string(&remote_file).expect("read remote"),
        remote_concurrent,
        "remote file must remain untouched on conflict"
    );

    // Explicit Force Overwrite succeeds and updates remote.
    app.app_state
        .push_input(TickInput::Command(AppCommand::SftpForceEditUpload {
            edit_id,
        }));
    assert!(
        tick_until(&mut app, &mut t, Duration::from_secs(4), |a| {
            !a.app_state.sftp.is_diff_modal_open()
                && a.app_state
                    .sftp
                    .active_edit_sessions()
                    .first()
                    .is_some_and(|s| s.status == SftpEditStatus::Editing)
        }),
        "Force Overwrite must upload and return session to Editing"
    );
    assert_eq!(
        fs::read_to_string(&remote_file).expect("read remote after force"),
        local_edited
    );

    // Close Tab 1 -> owning edit session temp file & private dir must be deleted automatically!
    app.app_state
        .push_input(TickInput::Command(AppCommand::CloseTab(TabId(1))));
    assert!(
        tick_until(&mut app, &mut t, Duration::from_secs(4), |a| {
            a.app_state.sftp.active_edit_sessions().is_empty() && !session_dir.exists()
        }),
        "closing Tab 1 must clean up its associated safe-edit session and temp directory"
    );
    assert!(!local_path.exists());
    assert!(!session_dir.exists());

    server_task.abort();
}

#[test]
fn desktop_host_drop_cleans_up_remaining_safe_edit_temp_directories() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let edit_root = TempDir::new().expect("edit root tempdir");
    fs::write(remote_root.path().join("drop.conf"), "drop = true\n").expect("seed");

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server rt");
    let (addr, server_task) = start_server(&server_rt, remote_root.path());

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut connect = SshConnectConfig::new(
        HostId(1211),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    connect.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let mut app = DesktopApp::new_ssh(SshLaunchConfig {
        host_label: "prod-drop".to_owned(),
        environment: Environment::Prod,
        connect,
    });
    app.host.set_sftp_safe_edit_config_for_test(SafeEditConfig {
        temp_root: edit_root.path().to_path_buf(),
        watch_interval: Duration::from_millis(25),
        editor_launcher: None,
    });

    let mut t = 0.0;
    assert!(tick_until(&mut app, &mut t, Duration::from_secs(5), |a| {
        a.app_state.transport_state == ssh_core::TransportSessionState::Connected
    }));

    app.app_state
        .push_input(TickInput::Command(AppCommand::SftpOpenRemoteEdit {
            host_id: HostId(1211),
            remote_path: "/drop.conf".to_owned(),
            tab_id: None,
            pane_id: None,
        }));
    assert!(tick_until(&mut app, &mut t, Duration::from_secs(5), |a| {
        !a.app_state.sftp.active_edit_sessions().is_empty()
    }));

    let local_path = app.app_state.sftp.active_edit_sessions()[0]
        .local_path
        .clone();
    let session_dir = local_path.parent().expect("session dir").to_path_buf();
    assert!(local_path.exists());
    assert!(session_dir.exists());

    // Dropping DesktopApp / DesktopHost must non-blockingly delete all remaining safe-edit temp
    // files & dirs on a detached cleanup thread without blocking the UI thread.
    drop(app);
    let deadline = Instant::now() + Duration::from_secs(2);
    while (local_path.exists() || session_dir.exists()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !local_path.exists(),
        "DesktopHost::drop must delete active safe-edit temp file"
    );
    assert!(
        !session_dir.exists(),
        "DesktopHost::drop must delete active safe-edit session dir"
    );

    server_task.abort();
}
