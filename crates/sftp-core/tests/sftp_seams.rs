use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use app_kernel::{
    HostId, SftpEntryKind, SftpEvent, SftpSyncAction, SftpTransferId, SftpTransferStatus,
};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};
use sftp_core::{
    ARCHIVE_MAX_BUFFERED_BYTES, SftpClient, SftpError, SftpTransferManager, SyncPlanOptions,
    TransferOptions, compute_sync_plan, execute_sync_plan,
};
use ssh_core::{AuthChallengeKind, AuthResponse, SessionPool, SshAuthMethod, SshConnectConfig};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Default)]
struct SftpServerMetrics {
    new_client_count: AtomicUsize,
    auth_count: AtomicUsize,
    channel_open_count: AtomicUsize,
    sftp_subsystem_count: AtomicUsize,
}

type SyntheticSymlinksMap = Arc<std::sync::Mutex<HashMap<String, String>>>;
type VirtualFilesMap = Arc<std::sync::Mutex<HashMap<String, Vec<(String, PathBuf)>>>>;
type CustomPermissionsMap = Arc<std::sync::Mutex<HashMap<String, u32>>>;
type SetstatLog = Arc<std::sync::Mutex<Vec<(String, FileAttributes)>>>;

/// Simulated remote `exec` behavior for streaming archive tests.
#[derive(Clone, Default)]
enum ExecBehavior {
    /// `tar` missing: exec succeeds then exits with status 127 and zero bytes.
    #[default]
    Unavailable,
    /// Server rejects the exec request outright.
    Rejected,
    /// Stream `payload` in `chunk_size` chunks with optional per-chunk delay.
    Stream {
        payload: Arc<Vec<u8>>,
        chunk_size: usize,
        delay_ms: u64,
    },
    /// Stream partial bytes and then exit non-zero, simulating a failed/truncated remote tar.
    StreamThenFail {
        payload: Arc<Vec<u8>>,
        chunk_size: usize,
        exit_code: u32,
    },
}

#[derive(Clone, Default)]
struct SftpTestServerOpts {
    fail_writes_after: Option<Arc<AtomicUsize>>,
    fail_reads_after: Option<Arc<AtomicUsize>>,
    synthetic_symlinks: SyntheticSymlinksMap,
    virtual_files: VirtualFilesMap,
    custom_permissions: CustomPermissionsMap,
    setstat_log: SetstatLog,
    readlink_unsupported: Arc<AtomicBool>,
    exec_behavior: ExecBehavior,
    exec_commands: Arc<std::sync::Mutex<Vec<String>>>,
}

/// Real local-filesystem SFTP v3 server handler rooted at a temporary directory.
struct LocalFsSftpHandler {
    root: PathBuf,
    next_handle: AtomicU64,
    open_files: HashMap<SftpHandle, fs::File>,
    open_dirs: HashMap<SftpHandle, Option<Vec<File>>>,
    /// Optional fault injection: fail writes once cumulative written bytes exceed this limit.
    fail_writes_after: Option<Arc<AtomicUsize>>,
    written_bytes: usize,
    /// Optional fault injection: fail reads once cumulative read bytes exceed this limit.
    fail_reads_after: Option<Arc<AtomicUsize>>,
    read_bytes: usize,
    /// Optional synthetic SFTP symlinks (remote symlink path -> target remote path) so symlink
    /// safety tests run deterministically even on unprivileged Windows without Developer Mode.
    synthetic_symlinks: SyntheticSymlinksMap,
    /// Optional virtual filename aliases (parent remote dir -> (virtual name, backing real relative path))
    /// so Windows tests can verify sanitization of filenames illegal on NTFS (e.g. `CON.txt`, `a:b`).
    virtual_files: VirtualFilesMap,
    /// Persisted POSIX permission overrides set via `setstat` (works identically on Windows & Unix).
    custom_permissions: CustomPermissionsMap,
    /// Audit log of all `setstat` requests received by the test server.
    setstat_log: SetstatLog,
    /// When `true`, `readlink` returns `OpUnsupported` to test graceful fallback.
    readlink_unsupported: Arc<AtomicBool>,
}

impl LocalFsSftpHandler {
    fn new(root: PathBuf, opts: SftpTestServerOpts) -> Self {
        Self {
            root,
            next_handle: AtomicU64::new(1),
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
            fail_writes_after: opts.fail_writes_after,
            written_bytes: 0,
            fail_reads_after: opts.fail_reads_after,
            read_bytes: 0,
            synthetic_symlinks: opts.synthetic_symlinks,
            virtual_files: opts.virtual_files,
            custom_permissions: opts.custom_permissions,
            setstat_log: opts.setstat_log,
            readlink_unsupported: opts.readlink_unsupported,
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
        // Sanity check: never escape root.
        for comp in host_path
            .strip_prefix(&self.root)
            .map_err(|_| StatusCode::PermissionDenied)?
            .components()
        {
            if matches!(comp, Component::ParentDir) {
                return Err(StatusCode::PermissionDenied);
            }
        }
        let canonical_remote = if rel.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", rel.join("/"))
        };
        Ok((host_path, canonical_remote))
    }

    fn metadata_to_attrs(&self, canonical: &str, meta: &fs::Metadata) -> FileAttributes {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(meta.len());
        let custom = self
            .custom_permissions
            .lock()
            .expect("perms lock")
            .get(canonical)
            .copied();
        if meta.file_type().is_symlink() {
            attrs.set_symlink(true);
            attrs.permissions =
                Some((attrs.permissions.unwrap_or(0) & !0o7777) | custom.unwrap_or(0o777));
        } else if meta.is_dir() {
            attrs.set_dir(true);
            attrs.permissions =
                Some((attrs.permissions.unwrap_or(0) & !0o7777) | custom.unwrap_or(0o755));
        } else if meta.is_file() {
            attrs.set_regular(true);
            attrs.permissions =
                Some((attrs.permissions.unwrap_or(0) & !0o7777) | custom.unwrap_or(0o644));
        }
        if let Ok(modified) = meta.modified()
            && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
        {
            attrs.mtime = Some(dur.as_secs().min(u32::MAX as u64) as u32);
        }
        attrs
    }

    fn symlink_attrs() -> FileAttributes {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(0);
        attrs.set_symlink(true);
        attrs.permissions = Some(attrs.permissions.unwrap_or(0) | 0o777);
        attrs
    }

    fn lookup_virtual_file(&self, canonical_remote: &str) -> Option<PathBuf> {
        let (parent, name) = match canonical_remote.rfind('/') {
            Some(0) => ("/", &canonical_remote[1..]),
            Some(idx) => (&canonical_remote[..idx], &canonical_remote[idx + 1..]),
            None => return None,
        };
        let guard = self.virtual_files.lock().expect("virtual_files lock");
        let list = guard.get(parent)?;
        list.iter()
            .find(|(vname, _)| vname == name)
            .map(|(_, backing)| self.root.join(backing))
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
        let (host_path, canonical) = self.resolve_path(&path)?;
        if let Some(target) = self
            .synthetic_symlinks
            .lock()
            .expect("symlinks lock")
            .get(&canonical)
            .cloned()
        {
            let resolved_target = app_kernel::resolve_symlink_target_path(&canonical, &target);
            let (target_host, target_canonical) = self.resolve_path(&resolved_target)?;
            let meta = fs::metadata(&target_host).map_err(Self::map_io_err)?;
            return Ok(Attrs {
                id,
                attrs: self.metadata_to_attrs(&target_canonical, &meta),
            });
        }
        if let Some(backing) = self.lookup_virtual_file(&canonical) {
            let meta = fs::metadata(&backing).map_err(Self::map_io_err)?;
            return Ok(Attrs {
                id,
                attrs: self.metadata_to_attrs(&canonical, &meta),
            });
        }
        let meta = fs::metadata(&host_path).map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: self.metadata_to_attrs(&canonical, &meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let (host_path, canonical) = self.resolve_path(&path)?;
        if self
            .synthetic_symlinks
            .lock()
            .expect("symlinks lock")
            .contains_key(&canonical)
        {
            return Ok(Attrs {
                id,
                attrs: Self::symlink_attrs(),
            });
        }
        if let Some(backing) = self.lookup_virtual_file(&canonical) {
            let meta = fs::symlink_metadata(&backing).map_err(Self::map_io_err)?;
            return Ok(Attrs {
                id,
                attrs: self.metadata_to_attrs(&canonical, &meta),
            });
        }
        let meta = fs::symlink_metadata(&host_path).map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: self.metadata_to_attrs(&canonical, &meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let file = self.open_files.get(&handle).ok_or(StatusCode::Failure)?;
        let meta = file.metadata().map_err(Self::map_io_err)?;
        Ok(Attrs {
            id,
            attrs: self.metadata_to_attrs("", &meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let (host_path, canonical) = self.resolve_path(&path)?;
        let target_canonical = if let Some(target) = self
            .synthetic_symlinks
            .lock()
            .expect("symlinks lock")
            .get(&canonical)
            .cloned()
        {
            let resolved = app_kernel::resolve_symlink_target_path(&canonical, &target);
            let (target_host, target_canon) = self.resolve_path(&resolved)?;
            if !target_host.exists() {
                return Err(StatusCode::NoSuchFile);
            }
            target_canon
        } else {
            if !host_path.exists() {
                return Err(StatusCode::NoSuchFile);
            }
            canonical
        };
        self.setstat_log
            .lock()
            .expect("setstat_log lock")
            .push((target_canonical.clone(), attrs.clone()));
        if let Some(perms) = attrs.permissions {
            self.custom_permissions
                .lock()
                .expect("perms lock")
                .insert(target_canonical, perms & 0o7777);
        }
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        if self.readlink_unsupported.load(Ordering::SeqCst) {
            return Err(StatusCode::OpUnsupported);
        }
        let (host_path, canonical) = self.resolve_path(&path)?;
        if let Some(target) = self
            .synthetic_symlinks
            .lock()
            .expect("symlinks lock")
            .get(&canonical)
            .cloned()
        {
            return Ok(Name {
                id,
                files: vec![File::dummy(target)],
            });
        }
        let target = fs::read_link(&host_path).map_err(Self::map_io_err)?;
        Ok(Name {
            id,
            files: vec![File::dummy(target.to_string_lossy().into_owned())],
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let (host_path, canonical) = self.resolve_path(&path)?;
        let mut entries = Vec::new();
        for entry in fs::read_dir(&host_path).map_err(Self::map_io_err)? {
            let entry = entry.map_err(Self::map_io_err)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            // Mirror OpenSSH `sftp-server`: report lstat metadata so symlinks have FileType::Symlink.
            let meta = fs::symlink_metadata(entry.path()).map_err(Self::map_io_err)?;
            let child_canon = app_kernel::join_remote_path(&canonical, &name);
            entries.push(File::new(name, self.metadata_to_attrs(&child_canon, &meta)));
        }
        {
            let symlinks = self.synthetic_symlinks.lock().expect("symlinks lock");
            for link_path in symlinks.keys() {
                let (parent, name) = match link_path.rfind('/') {
                    Some(0) => ("/", &link_path[1..]),
                    Some(idx) => (&link_path[..idx], &link_path[idx + 1..]),
                    None => continue,
                };
                if parent == canonical {
                    entries.push(File::new(name.to_owned(), Self::symlink_attrs()));
                }
            }
        }
        {
            let vfiles = self.virtual_files.lock().expect("virtual_files lock");
            if let Some(list) = vfiles.get(&canonical) {
                for (vname, backing) in list {
                    let meta =
                        fs::symlink_metadata(self.root.join(backing)).map_err(Self::map_io_err)?;
                    let child_canon = app_kernel::join_remote_path(&canonical, vname);
                    entries.push(File::new(
                        vname.clone(),
                        self.metadata_to_attrs(&child_canon, &meta),
                    ));
                }
            }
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

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let (host_path, _) = self.resolve_path(&path)?;
        fs::create_dir(&host_path).map_err(Self::map_io_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let (host_path, _) = self.resolve_path(&path)?;
        fs::remove_dir(&host_path).map_err(Self::map_io_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let (host_path, canonical) = self.resolve_path(&filename)?;
        if self
            .synthetic_symlinks
            .lock()
            .expect("symlinks lock")
            .remove(&canonical)
            .is_some()
        {
            return Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: "Ok".to_owned(),
                language_tag: "en-US".to_owned(),
            });
        }
        #[cfg(windows)]
        let res = match fs::symlink_metadata(&host_path) {
            Ok(meta) if meta.file_type().is_symlink() && host_path.is_dir() => {
                fs::remove_dir(&host_path)
            }
            _ => fs::remove_file(&host_path),
        };
        #[cfg(not(windows))]
        let res = fs::remove_file(&host_path);
        res.map_err(Self::map_io_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let (old_host, _) = self.resolve_path(&oldpath)?;
        let (new_host, _) = self.resolve_path(&newpath)?;
        fs::rename(&old_host, &new_host).map_err(Self::map_io_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let (host_path, canonical) = self.resolve_path(&filename)?;
        let effective_path = self.lookup_virtual_file(&canonical).unwrap_or(host_path);
        let opts: fs::OpenOptions = pflags.into();
        let file = opts.open(&effective_path).map_err(Self::map_io_err)?;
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
        if let Some(limit) = &self.fail_reads_after {
            let max = limit.load(Ordering::SeqCst);
            if max > 0 && self.read_bytes >= max {
                return Err(StatusCode::Failure);
            }
        }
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
        self.read_bytes += n;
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
        if let Some(limit) = &self.fail_writes_after {
            let max = limit.load(Ordering::SeqCst);
            if max > 0 && self.written_bytes >= max {
                return Err(StatusCode::Failure);
            }
        }
        let file = self
            .open_files
            .get_mut(&handle)
            .ok_or(StatusCode::Failure)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(Self::map_io_err)?;
        file.write_all(&data).map_err(Self::map_io_err)?;
        self.written_bytes += data.len();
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
    allowed_user: String,
    allowed_password: String,
    metrics: Arc<SftpServerMetrics>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    opts: SftpTestServerOpts,
}

impl russh::server::Server for SftpTestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.metrics.new_client_count.fetch_add(1, Ordering::SeqCst);
        Self {
            root: self.root.clone(),
            allowed_user: self.allowed_user.clone(),
            allowed_password: self.allowed_password.clone(),
            metrics: Arc::clone(&self.metrics),
            channels: Arc::new(Mutex::new(HashMap::new())),
            opts: self.opts.clone(),
        }
    }
}

impl russh::server::Handler for SftpTestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.metrics.auth_count.fetch_add(1, Ordering::SeqCst);
        if user == self.allowed_user && password == self.allowed_password {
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
        self.metrics
            .channel_open_count
            .fetch_add(1, Ordering::SeqCst);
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
        session.data(channel, b"PTY-READY\r\n".to_vec())?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.opts
            .exec_commands
            .lock()
            .expect("exec log lock")
            .push(command);
        match self.opts.exec_behavior.clone() {
            ExecBehavior::Rejected => {
                session.channel_failure(channel_id)?;
                session.close(channel_id)?;
            }
            ExecBehavior::Unavailable => {
                session.channel_success(channel_id)?;
                session.exit_status_request(channel_id, 127)?;
                session.eof(channel_id)?;
                session.close(channel_id)?;
            }
            ExecBehavior::Stream {
                payload,
                chunk_size,
                delay_ms,
            } => {
                session.channel_success(channel_id)?;
                let chunk_size = chunk_size.max(1);
                for piece in payload.chunks(chunk_size) {
                    session.data(channel_id, piece.to_vec())?;
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }
                session.exit_status_request(channel_id, 0)?;
                session.eof(channel_id)?;
                session.close(channel_id)?;
            }
            ExecBehavior::StreamThenFail {
                payload,
                chunk_size,
                exit_code,
            } => {
                session.channel_success(channel_id)?;
                let chunk_size = chunk_size.max(1);
                for piece in payload.chunks(chunk_size) {
                    session.data(channel_id, piece.to_vec())?;
                }
                session.exit_status_request(channel_id, exit_code)?;
                session.eof(channel_id)?;
                session.close(channel_id)?;
            }
        }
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
            self.metrics
                .sftp_subsystem_count
                .fetch_add(1, Ordering::SeqCst);
            session.channel_success(channel_id)?;
            russh_sftp::server::run(
                channel.into_stream(),
                LocalFsSftpHandler::new(self.root.clone(), self.opts.clone()),
            )
            .await;
            return Ok(());
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }
}

async fn start_sftp_server(
    root: &Path,
) -> (
    SocketAddr,
    Arc<SftpServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    start_sftp_server_with_faults(root, None, None).await
}

async fn start_sftp_server_with_faults(
    root: &Path,
    fail_writes_after: Option<Arc<AtomicUsize>>,
    fail_reads_after: Option<Arc<AtomicUsize>>,
) -> (
    SocketAddr,
    Arc<SftpServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    start_sftp_server_with_options(
        root,
        fail_writes_after,
        fail_reads_after,
        Arc::new(std::sync::Mutex::new(HashMap::new())),
        Arc::new(std::sync::Mutex::new(HashMap::new())),
    )
    .await
}

async fn start_sftp_server_with_options(
    root: &Path,
    fail_writes_after: Option<Arc<AtomicUsize>>,
    fail_reads_after: Option<Arc<AtomicUsize>>,
    synthetic_symlinks: SyntheticSymlinksMap,
    virtual_files: VirtualFilesMap,
) -> (
    SocketAddr,
    Arc<SftpServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    start_sftp_server_full(
        root,
        SftpTestServerOpts {
            fail_writes_after,
            fail_reads_after,
            synthetic_symlinks,
            virtual_files,
            ..Default::default()
        },
    )
    .await
}

async fn start_sftp_server_full(
    root: &Path,
    opts: SftpTestServerOpts,
) -> (
    SocketAddr,
    Arc<SftpServerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let metrics = Arc::new(SftpServerMetrics::default());
    let mut server = SftpTestServer {
        root: root.to_path_buf(),
        allowed_user: "ops".to_owned(),
        allowed_password: "secret".to_owned(),
        metrics: Arc::clone(&metrics),
        channels: Arc::new(Mutex::new(HashMap::new())),
        opts,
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
    (addr, metrics, task)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sftp_reuses_authenticated_transport_session_and_performs_directory_mutations() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::write(remote_root.path().join("seed.txt"), b"hello sftp").expect("seed file");
    fs::create_dir(remote_root.path().join("existing")).expect("seed dir");

    let (addr, metrics, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(901),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    // 1. Open PTY first to authenticate the pooled Transport Session.
    let mut pty = pool.open_pty(&cfg).await.expect("open PTY");
    let banner = tokio::time::timeout(Duration::from_secs(3), pty.rx_pty_output.recv())
        .await
        .expect("PTY banner timeout")
        .expect("PTY banner");
    assert!(String::from_utf8_lossy(&banner).contains("PTY-READY"));

    // 2. Reuse the EXACT SAME Transport Session to open an SFTP Channel (zero repeat auth!).
    let transport = pool
        .acquire_session(&cfg)
        .await
        .expect("acquire pooled transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open multiplexed SFTP channel");

    assert_eq!(sftp.transport_session_id(), pty.session_id);
    assert_eq!(metrics.new_client_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        metrics.auth_count.load(Ordering::SeqCst),
        1,
        "SFTP must reuse authenticated Transport Session with zero repeat auth"
    );
    assert_eq!(metrics.channel_open_count.load(Ordering::SeqCst), 2);
    assert_eq!(metrics.sftp_subsystem_count.load(Ordering::SeqCst), 1);

    // 3. Canonicalize & list root directory.
    assert_eq!(sftp.canonicalize("/").await.expect("canonicalize"), "/");
    let initial = sftp.list_dir("/").await.expect("list root");
    assert!(
        initial
            .iter()
            .any(|e| e.name == "seed.txt" && e.kind == SftpEntryKind::File && e.size == 10)
    );
    assert!(
        initial
            .iter()
            .any(|e| e.name == "existing" && e.kind == SftpEntryKind::Directory)
    );

    // 4. mkdir -> rename -> stat -> remove_dir & remove_file.
    sftp.create_dir("/deploy").await.expect("mkdir /deploy");
    assert!(remote_root.path().join("deploy").is_dir());

    sftp.rename("/deploy", "/releases")
        .await
        .expect("rename dir");
    assert!(!remote_root.path().join("deploy").exists());
    assert!(remote_root.path().join("releases").is_dir());

    let meta = sftp.stat("/releases").await.expect("stat /releases");
    assert_eq!(meta.kind, SftpEntryKind::Directory);
    assert_eq!(meta.path, "/releases");

    sftp.rename("/seed.txt", "/releases/seed-renamed.txt")
        .await
        .expect("rename file into subdir");
    let sub = sftp.list_dir("/releases").await.expect("list /releases");
    assert_eq!(sub.len(), 1);
    assert_eq!(sub[0].name, "seed-renamed.txt");
    assert_eq!(sub[0].path, "/releases/seed-renamed.txt");

    sftp.remove("/releases/seed-renamed.txt", false)
        .await
        .expect("remove file");
    sftp.remove("/releases", true).await.expect("remove dir");
    assert!(!remote_root.path().join("releases").exists());

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_upload_resumes_from_partial_offset_and_verifies_exact_bytes() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_dir = TempDir::new().expect("local tempdir");

    let payload = deterministic_payload(42, 384 * 1024 + 123);
    let local_file = local_dir.path().join("release.tar.zst");
    fs::write(&local_file, &payload).expect("write source file");

    // Inject a deterministic server write failure after 110 KiB on the first upload attempt.
    let fail_writes = Arc::new(AtomicUsize::new(110 * 1024));
    let (addr, _metrics, server_task) =
        start_sftp_server_with_faults(remote_root.path(), Some(Arc::clone(&fail_writes)), None)
            .await;

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(903),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let (manager, mut rx_events) = SftpTransferManager::new(2, || {});
    let rt = tokio::runtime::Handle::current();
    let opts = TransferOptions {
        chunk_size: 16 * 1024,
        resume: true,
    };

    let transfer_id = manager.enqueue_upload(
        &rt,
        sftp.clone(),
        local_file.clone(),
        "/release.tar.zst".to_owned(),
        opts,
    );

    // Wait for first attempt to fail mid-transfer.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("wait failure timeout")
            .expect("event channel open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == transfer_id
            && matches!(item.status, SftpTransferStatus::Failed(_))
        {
            break;
        }
    }

    let partial_len = fs::metadata(remote_root.path().join("release.tar.zst"))
        .expect("partial remote file must exist")
        .len();
    assert!(
        partial_len > 0 && partial_len < payload.len() as u64,
        "expected partial remote file, got {partial_len} of {}",
        payload.len()
    );
    assert_eq!(manager.incomplete_transfers().len(), 1);

    // Lift server fault and resume the same transfer_id!
    fail_writes.store(0, Ordering::SeqCst);
    manager
        .resume_transfer(&rt, transfer_id, sftp.clone())
        .expect("resume failed upload");

    let completed_item = loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("wait resume completion timeout")
            .expect("event channel open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == transfer_id
        {
            if item.status == SftpTransferStatus::Completed {
                break item;
            } else if let SftpTransferStatus::Failed(reason) = item.status {
                panic!("resumed upload failed: {reason}");
            }
        }
    };

    assert_eq!(
        completed_item.resumed_from_offset, partial_len,
        "resumed upload must continue from existing remote byte offset"
    );
    assert_eq!(completed_item.bytes_transferred, payload.len() as u64);
    assert!(manager.incomplete_transfers().is_empty());

    let final_remote = fs::read(remote_root.path().join("release.tar.zst")).expect("read final");
    assert_eq!(final_remote.len(), payload.len());
    assert_eq!(
        final_remote, payload,
        "resumed upload bytes must match source exactly"
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_download_resumes_from_partial_offset_and_verifies_exact_bytes() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_dir = TempDir::new().expect("local tempdir");

    let payload = deterministic_payload(99, 384 * 1024 + 555);
    fs::write(remote_root.path().join("dump.sql.gz"), &payload).expect("write remote file");
    let local_target = local_dir.path().join("dump.sql.gz");

    let (addr, _metrics, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(904),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    // 1. Deterministically cancel download mid-transfer after >= 96 KiB written to disk.
    let cancel = AtomicBool::new(false);
    let opts = TransferOptions {
        chunk_size: 16 * 1024,
        resume: true,
    };
    let first_res = sftp
        .download_file_resumable("/dump.sql.gz", &local_target, opts.clone(), &cancel, |p| {
            if p.bytes_transferred >= 96 * 1024 {
                cancel.store(true, Ordering::Release);
            }
        })
        .await;
    assert!(
        matches!(first_res, Err(sftp_core::SftpError::Cancelled)),
        "expected deterministic mid-download cancellation, got {first_res:?}"
    );

    let partial_len = fs::metadata(&local_target)
        .expect("partial local file must exist")
        .len();
    assert!(
        partial_len >= 96 * 1024 && partial_len < payload.len() as u64,
        "expected partial download size in [96 KiB, {}), got {partial_len}",
        payload.len()
    );

    // 2. Resume download and verify exact offset & full byte integrity.
    let no_cancel = AtomicBool::new(false);
    let resumed = sftp
        .download_file_resumable("/dump.sql.gz", &local_target, opts, &no_cancel, |_| {})
        .await
        .expect("resumed download must succeed");

    assert_eq!(resumed.resumed_from_offset, partial_len);
    assert_eq!(resumed.bytes_transferred, payload.len() as u64);
    assert_eq!(resumed.total_bytes, payload.len() as u64);

    let final_local = fs::read(&local_target).expect("read final local file");
    assert_eq!(final_local.len(), payload.len());
    assert_eq!(
        final_local, payload,
        "resumed download bytes must match remote exactly"
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_stale_partial_files_truncate_and_restart_from_zero() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_dir = TempDir::new().expect("local tempdir");

    let (addr, _metrics, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(905),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    // Stale oversized remote target for upload.
    let small_upload = deterministic_payload(7, 12_345);
    let local_src = local_dir.path().join("small-up.bin");
    fs::write(&local_src, &small_upload).expect("write small upload");
    fs::write(remote_root.path().join("small-up.bin"), vec![0xEE; 50_000])
        .expect("seed oversized remote");

    let no_cancel = AtomicBool::new(false);
    let up = sftp
        .upload_file_resumable(
            &local_src,
            "/small-up.bin",
            TransferOptions::resumable(),
            &no_cancel,
            |_| {},
        )
        .await
        .expect("upload over oversized stale file");
    assert_eq!(up.resumed_from_offset, 0);
    assert_eq!(
        fs::read(remote_root.path().join("small-up.bin")).unwrap(),
        small_upload
    );

    // Stale oversized local target for download.
    let small_download = deterministic_payload(11, 9_876);
    fs::write(remote_root.path().join("small-dn.bin"), &small_download)
        .expect("seed remote download");
    let local_dst = local_dir.path().join("small-dn.bin");
    fs::write(&local_dst, vec![0xAA; 40_000]).expect("seed oversized local");

    let dn = sftp
        .download_file_resumable(
            "/small-dn.bin",
            &local_dst,
            TransferOptions::resumable(),
            &no_cancel,
            |_| {},
        )
        .await
        .expect("download over oversized stale file");
    assert_eq!(dn.resumed_from_offset, 0);
    assert_eq!(fs::read(&local_dst).unwrap(), small_download);

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

fn deterministic_payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (((i.wrapping_mul(31)) ^ (i >> 7)) as u8).wrapping_add(seed.wrapping_mul(17)))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_uploads_and_downloads_respect_bounded_concurrency_and_stream_progress_events() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_src = TempDir::new().expect("local src tempdir");
    let local_dst = TempDir::new().expect("local dst tempdir");

    let (addr, _metrics, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(902),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_cb = Arc::clone(&wakes);
    let (manager, mut rx_events) = SftpTransferManager::new(2, move || {
        wakes_cb.fetch_add(1, Ordering::SeqCst);
    });

    let rt = tokio::runtime::Handle::current();
    let opts = TransferOptions {
        chunk_size: 32 * 1024,
        resume: true,
    };

    let mut expected_payloads = HashMap::new();
    let mut upload_ids = Vec::new();
    for idx in 0..4u8 {
        let name = format!("upload-{idx}.bin");
        let data = deterministic_payload(idx + 1, 160 * 1024 + (idx as usize) * 777);
        let local_path = local_src.path().join(&name);
        fs::write(&local_path, &data).expect("write local upload fixture");
        expected_payloads.insert(name.clone(), data);
        let id = manager.enqueue_upload(
            &rt,
            sftp.clone(),
            local_path,
            format!("/{name}"),
            opts.clone(),
        );
        upload_ids.push(id);
    }

    // Drain until all 4 uploads finish.
    let mut completed_uploads: HashMap<SftpTransferId, u64> = HashMap::new();
    let mut saw_running_progress = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while completed_uploads.len() < upload_ids.len() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("upload event timeout")
            .expect("event channel open");
        if let SftpEvent::TransferUpdated(item) = ev {
            if item.status == SftpTransferStatus::Running && item.bytes_transferred > 0 {
                saw_running_progress = true;
            }
            if item.status == SftpTransferStatus::Completed {
                completed_uploads.insert(item.id, item.bytes_transferred);
            } else if let SftpTransferStatus::Failed(reason) = item.status {
                panic!("upload {:?} failed unexpectedly: {reason}", item.id);
            }
        }
    }

    assert!(
        saw_running_progress,
        "expected incremental Running progress updates"
    );
    assert!(
        wakes.load(Ordering::SeqCst) > 0,
        "expected UI wake callbacks"
    );
    assert_eq!(manager.active_transfer_count(), 0);
    assert!(
        manager.peak_concurrent_transfers() <= 2,
        "bounded concurrency violated: peak={}",
        manager.peak_concurrent_transfers()
    );

    // Verify exact remote file bytes.
    for (name, expected) in &expected_payloads {
        let actual = fs::read(remote_root.path().join(name)).expect("read uploaded remote file");
        assert_eq!(actual.len(), expected.len(), "size mismatch for {name}");
        assert_eq!(&actual, expected, "byte mismatch for {name}");
    }

    // Now enqueue 4 concurrent downloads back into local_dst.
    let mut download_ids = Vec::new();
    for idx in 0..4u8 {
        let name = format!("upload-{idx}.bin");
        let id = manager.enqueue_download(
            &rt,
            sftp.clone(),
            format!("/{name}"),
            local_dst.path().join(&name),
            opts.clone(),
        );
        download_ids.push(id);
    }

    let mut completed_downloads = HashMap::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while completed_downloads.len() < download_ids.len() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("download event timeout")
            .expect("event channel open");
        if let SftpEvent::TransferUpdated(item) = ev {
            if item.status == SftpTransferStatus::Completed {
                completed_downloads.insert(item.id, item.bytes_transferred);
            } else if let SftpTransferStatus::Failed(reason) = item.status {
                panic!("download {:?} failed unexpectedly: {reason}", item.id);
            }
        }
    }

    assert!(
        manager.peak_concurrent_transfers() <= 2,
        "bounded concurrency violated during downloads: peak={}",
        manager.peak_concurrent_transfers()
    );

    for (name, expected) in &expected_payloads {
        let actual = fs::read(local_dst.path().join(name)).expect("read downloaded local file");
        assert_eq!(
            actual.len(),
            expected.len(),
            "download size mismatch for {name}"
        );
        assert_eq!(&actual, expected, "download byte mismatch for {name}");
    }

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_and_immediately_resuming_queued_transfer_is_not_clobbered_by_stale_task() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_dir = TempDir::new().expect("local tempdir");

    let payload_blocker = deterministic_payload(3, 512 * 1024);
    let payload_target = deterministic_payload(9, 128 * 1024 + 77);
    let local_blocker = local_dir.path().join("blocker.bin");
    let local_target = local_dir.path().join("resumed-queued.bin");
    fs::write(&local_blocker, &payload_blocker).expect("write blocker");
    fs::write(&local_target, &payload_target).expect("write target");

    let (addr, _metrics, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(906),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    // max_concurrent = 1 guarantees the second upload is still Queued waiting on the semaphore
    // when we cancel and immediately resume it.
    let (manager, mut rx_events) = SftpTransferManager::new(1, || {});
    let rt = tokio::runtime::Handle::current();
    let opts = TransferOptions {
        chunk_size: 16 * 1024,
        resume: true,
    };

    let _blocker_id = manager.enqueue_upload(
        &rt,
        sftp.clone(),
        local_blocker,
        "/blocker.bin".to_owned(),
        opts.clone(),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("wait blocker running")
            .expect("event channel open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.status == SftpTransferStatus::Running
        {
            break;
        }
    }

    let target_id = manager.enqueue_upload(
        &rt,
        sftp.clone(),
        local_target,
        "/resumed-queued.bin".to_owned(),
        opts,
    );
    assert!(manager.cancel_transfer(target_id));
    manager
        .resume_transfer(&rt, target_id, sftp.clone())
        .expect("resuming a cancelled queued transfer must succeed");

    // Expected target events: Queued (#1) -> Cancelled (explicit) -> Queued (#2 from resume) -> Running... -> Completed.
    // Any Cancelled emitted after the 2nd Queued comes from the stale cancelled task clobbering state!
    let mut queued_count = 0usize;
    let mut saw_completed = false;
    let mut saw_stale_cancel_after_resume = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !saw_completed {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("wait resumed queued transfer completion")
            .expect("event channel open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == target_id
        {
            match item.status {
                SftpTransferStatus::Queued => {
                    queued_count += 1;
                }
                SftpTransferStatus::Cancelled if queued_count >= 2 => {
                    saw_stale_cancel_after_resume = true;
                }
                SftpTransferStatus::Completed => {
                    saw_completed = true;
                }
                SftpTransferStatus::Failed(reason) => {
                    panic!("resumed transfer failed: {reason}");
                }
                _ => {}
            }
        }
    }

    assert!(
        !saw_stale_cancel_after_resume,
        "stale cancelled task must not emit Cancelled or clobber state after resume_transfer"
    );
    assert!(
        manager
            .incomplete_transfers()
            .iter()
            .all(|t| t.id != target_id),
        "completed resumed transfer must not remain incomplete"
    );
    assert_eq!(
        fs::read(remote_root.path().join("resumed-queued.bin")).expect("read remote"),
        payload_target
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_uploads_and_downloads_overwrite_equal_and_smaller_existing_destinations_byte_for_byte()
 {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_dir = TempDir::new().expect("local tempdir");

    let (addr, _metrics, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(907),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let no_cancel = AtomicBool::new(false);

    // 1. Fresh upload over an equal-sized existing remote file with DIFFERENT bytes.
    let old_equal = vec![b'A'; 16 * 1024];
    let new_equal = vec![b'B'; 16 * 1024];
    fs::write(remote_root.path().join("equal-up.bin"), &old_equal).expect("seed old equal remote");
    let local_equal_up = local_dir.path().join("equal-up.bin");
    fs::write(&local_equal_up, &new_equal).expect("write new equal local");

    let up_eq = sftp
        .upload_file_resumable(
            &local_equal_up,
            "/equal-up.bin",
            TransferOptions::default(),
            &no_cancel,
            |_| {},
        )
        .await
        .expect("fresh equal-size upload");
    assert_eq!(up_eq.resumed_from_offset, 0);
    assert_eq!(
        fs::read(remote_root.path().join("equal-up.bin")).unwrap(),
        new_equal,
        "fresh upload must overwrite equal-sized remote file completely"
    );

    // 2. Fresh upload over a SMALLER existing remote file with LARGER new content.
    let old_small = b"OLD_PREFIX_BYTES".to_vec();
    let new_large = deterministic_payload(42, 48 * 1024 + 13);
    fs::write(remote_root.path().join("grow-up.bin"), &old_small).expect("seed small remote");
    let local_grow_up = local_dir.path().join("grow-up.bin");
    fs::write(&local_grow_up, &new_large).expect("write large local");

    let up_grow = sftp
        .upload_file_resumable(
            &local_grow_up,
            "/grow-up.bin",
            TransferOptions::default(),
            &no_cancel,
            |_| {},
        )
        .await
        .expect("fresh growing upload");
    assert_eq!(up_grow.resumed_from_offset, 0);
    assert_eq!(
        fs::read(remote_root.path().join("grow-up.bin")).unwrap(),
        new_large,
        "fresh upload over smaller destination must NOT leave stale prefix bytes"
    );

    // 3. Fresh download over an equal-sized existing local file with DIFFERENT bytes.
    let remote_dl_equal = vec![b'Y'; 12 * 1024];
    let old_local_equal = vec![b'X'; 12 * 1024];
    fs::write(remote_root.path().join("equal-dn.bin"), &remote_dl_equal).expect("seed remote");
    let local_dl_equal = local_dir.path().join("equal-dn.bin");
    fs::write(&local_dl_equal, &old_local_equal).expect("seed old equal local");

    let dn_eq = sftp
        .download_file_resumable(
            "/equal-dn.bin",
            &local_dl_equal,
            TransferOptions::default(),
            &no_cancel,
            |_| {},
        )
        .await
        .expect("fresh equal-size download");
    assert_eq!(dn_eq.resumed_from_offset, 0);
    assert_eq!(
        fs::read(&local_dl_equal).unwrap(),
        remote_dl_equal,
        "fresh download must overwrite equal-sized local file completely"
    );

    // 4. Fresh download over a SMALLER existing local file with LARGER remote content.
    let remote_dl_large = deterministic_payload(77, 40 * 1024 + 9);
    fs::write(remote_root.path().join("grow-dn.bin"), &remote_dl_large).expect("seed remote");
    let local_dl_grow = local_dir.path().join("grow-dn.bin");
    fs::write(&local_dl_grow, b"CORRUPT_STALE_PREFIX").expect("seed small local");

    let dn_grow = sftp
        .download_file_resumable(
            "/grow-dn.bin",
            &local_dl_grow,
            TransferOptions::default(),
            &no_cancel,
            |_| {},
        )
        .await
        .expect("fresh growing download");
    assert_eq!(dn_grow.resumed_from_offset, 0);
    assert_eq!(
        fs::read(&local_dl_grow).unwrap(),
        remote_dl_large,
        "fresh download over smaller destination must NOT leave stale prefix bytes"
    );

    // 5. SftpTransferManager upload completion emits MutationCompleted for parent directory.
    let (manager, mut rx_events) = SftpTransferManager::new(2, || {});
    let rt = tokio::runtime::Handle::current();
    fs::create_dir_all(remote_root.path().join("releases")).expect("mkdir releases");
    let mgr_src = local_dir.path().join("fresh.txt");
    fs::write(&mgr_src, b"hello fresh upload").expect("write fresh.txt");
    let _tid = manager.enqueue_upload(
        &rt,
        sftp.clone(),
        mgr_src,
        "/releases/fresh.txt".to_owned(),
        TransferOptions::default(),
    );

    let mut saw_completed = false;
    let mut saw_mutation_completed = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(saw_completed && saw_mutation_completed) {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("upload completion + mutation event timeout")
            .expect("event channel open");
        match ev {
            SftpEvent::TransferUpdated(item) if item.status == SftpTransferStatus::Completed => {
                saw_completed = true;
            }
            SftpEvent::MutationCompleted {
                host_id,
                refresh_path,
            } if host_id == HostId(907) && refresh_path == "/releases" => {
                saw_mutation_completed = true;
            }
            _ => {}
        }
    }
    assert!(saw_completed && saw_mutation_completed);

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

struct MaliciousListingSftpHandler {
    open_dirs: HashMap<SftpHandle, Option<Vec<File>>>,
}

impl russh_sftp::server::Handler for MaliciousListingSftpHandler {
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

    async fn opendir(&mut self, id: u32, _path: String) -> Result<Handle, Self::Error> {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(12);
        attrs.set_regular(true);
        let files = vec![
            File::new(".".to_owned(), attrs.clone()),
            File::new("..".to_owned(), attrs.clone()),
            File::new("..\\..\\evil.cmd".to_owned(), attrs.clone()),
            File::new("../../etc/passwd".to_owned(), attrs.clone()),
            File::new("/etc/cron.d/pwn".to_owned(), attrs.clone()),
            File::new("bad\0name.txt".to_owned(), attrs.clone()),
            File::new("safe.txt".to_owned(), attrs),
        ];
        let handle = SftpHandle::from("mal-dir-1".to_owned());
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

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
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
struct MaliciousSftpServer {
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Server for MaliciousSftpServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        Self {
            channels: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl russh::server::Handler for MaliciousSftpServer {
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
            tokio::spawn(async move {
                let handler = MaliciousListingSftpHandler {
                    open_dirs: HashMap::new(),
                };
                russh_sftp::server::run(channel.into_stream(), handler).await;
            });
            return Ok(());
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_dir_rejects_malicious_traversal_and_nul_entry_names() {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut server = MaliciousSftpServer {
        channels: Arc::new(Mutex::new(HashMap::new())),
    };
    let server_task = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(908),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let entries = sftp.list_dir("/").await.expect("list_dir");
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["safe.txt"],
        "list_dir must reject traversal, separator, and NUL entry names"
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_interrupted_for_host_resumes_failed_transfers_and_skips_user_cancelled() {
    let remote_root = TempDir::new().expect("remote root");
    let local_root = TempDir::new().expect("local root");
    let fail_after = Arc::new(AtomicUsize::new(40 * 1024));
    let (addr, _metrics, server_task) =
        start_sftp_server_with_faults(remote_root.path(), Some(Arc::clone(&fail_after)), None)
            .await;

    let (pool, mut feed) = SessionPool::new(|| {});
    let mut cfg = SshConnectConfig::new(
        HostId(99),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(local_root.path().join("known_hosts"));

    let tofu_task = tokio::spawn(async move {
        while let Some(ch) = feed.rx_auth_challenges.recv().await {
            if matches!(ch.kind, AuthChallengeKind::HostKeyTofu { .. }) {
                let _ = ch.reply.send(AuthResponse::Accept);
            }
        }
    });

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp1 = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp 1");

    let payload: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 37 + 11) % 251) as u8)
        .collect();
    let local_interrupted = local_root.path().join("interrupted.bin");
    let local_cancelled = local_root.path().join("cancelled.bin");
    fs::write(&local_interrupted, &payload).expect("write interrupted");
    fs::write(&local_cancelled, &payload).expect("write cancelled");

    let (manager, mut rx_events) = SftpTransferManager::new(2, || {});
    let rt = tokio::runtime::Handle::current();
    let opts = TransferOptions {
        chunk_size: 16 * 1024,
        resume: true,
    };

    let interrupted_id = manager.enqueue_upload(
        &rt,
        sftp1.clone(),
        local_interrupted,
        "/interrupted.bin".to_owned(),
        opts.clone(),
    );

    // Wait for the upload to fail partway due to injected fault.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("wait failed")
            .expect("channel open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == interrupted_id
            && matches!(item.status, SftpTransferStatus::Failed(_))
        {
            break;
        }
    }

    // Also enqueue and explicitly cancel a second transfer -> must NOT be auto-resumed on reconnect.
    let cancelled_id = manager.enqueue_upload(
        &rt,
        sftp1.clone(),
        local_cancelled,
        "/cancelled.bin".to_owned(),
        opts,
    );
    assert!(manager.cancel_transfer(cancelled_id));

    // Remove the server fault and open a fresh SftpClient simulating post-reconnect recovery.
    fail_after.store(usize::MAX, Ordering::SeqCst);
    let sftp2 = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp 2");

    assert!(manager.has_resumable_or_active_for_host(HostId(99)));
    let resumed_ids = manager.resume_interrupted_for_host(&rt, HostId(99), sftp2.clone());
    assert_eq!(
        resumed_ids,
        vec![interrupted_id],
        "must resume only non-user-cancelled interrupted transfers for host"
    );

    let resumed_offset;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("wait completed")
            .expect("channel open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == interrupted_id
            && item.status == SftpTransferStatus::Completed
        {
            resumed_offset = item.resumed_from_offset;
            break;
        }
    }

    assert!(
        resumed_offset > 0 && resumed_offset < payload.len() as u64,
        "expected partial resume offset, got {resumed_offset}"
    );
    assert_eq!(
        fs::read(remote_root.path().join("interrupted.bin")).expect("read remote"),
        payload
    );

    sftp2.close().await.expect("close sftp2");
    sftp1.close().await.expect("close sftp1");
    pool.disconnect_all().await;
    tofu_task.abort();
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recursive_delete_removes_nested_tree_depth_first_and_unlinks_symlinks_without_following_targets()
 {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir_all(remote_root.path().join("victim/sub/deep")).expect("mkdir victim");
    fs::create_dir_all(remote_root.path().join("victim/empty")).expect("mkdir empty");
    fs::write(remote_root.path().join("victim/root.txt"), b"root").expect("write root.txt");
    fs::write(
        remote_root.path().join("victim/sub/deep/leaf.txt"),
        b"leaf-bytes",
    )
    .expect("write leaf.txt");

    fs::create_dir_all(remote_root.path().join("protected")).expect("mkdir protected");
    fs::write(
        remote_root.path().join("protected/precious.txt"),
        b"must-survive",
    )
    .expect("write precious.txt");

    // Register a synthetic symlink inside /victim pointing to /protected (works even on
    // unprivileged Windows without Developer Mode). Also create a real OS symlink if permitted.
    let symlinks = Arc::new(std::sync::Mutex::new(HashMap::from([(
        "/victim/link-to-protected".to_owned(),
        "/protected".to_owned(),
    )])));
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(
        remote_root.path().join("protected"),
        remote_root.path().join("victim/os-link"),
    );
    #[cfg(windows)]
    let _ = std::os::windows::fs::symlink_dir(
        remote_root.path().join("protected"),
        remote_root.path().join("victim/os-link"),
    );

    let (addr, _metrics, server_task) = start_sftp_server_with_options(
        remote_root.path(),
        None,
        None,
        Arc::clone(&symlinks),
        Arc::new(std::sync::Mutex::new(HashMap::new())),
    )
    .await;

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(910),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    // Verify `symlink_metadata` reports Symlink without dereferencing.
    let link_meta = sftp
        .symlink_metadata("/victim/link-to-protected")
        .await
        .expect("lstat symlink");
    assert_eq!(link_meta.kind, SftpEntryKind::Symlink);

    // Refuses to recursively delete root `/`.
    assert!(matches!(
        sftp.remove_dir_recursive("/").await,
        Err(sftp_core::SftpError::InvalidPath(_))
    ));

    // Depth-first recursive delete removes /victim and all nested entries.
    let removed = sftp
        .remove_dir_recursive("/victim")
        .await
        .expect("remove_dir_recursive /victim");
    assert!(
        removed >= 6,
        "expected at least 6 removed items, got {removed}"
    );
    assert!(
        !remote_root.path().join("victim").exists(),
        "/victim directory must be completely removed"
    );
    assert!(
        !symlinks
            .lock()
            .expect("symlinks lock")
            .contains_key("/victim/link-to-protected"),
        "symlink entry itself must be unlinked"
    );
    assert_eq!(
        fs::read(remote_root.path().join("protected/precious.txt"))
            .expect("protected file must survive recursive delete"),
        b"must-survive"
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recursive_upload_creates_nested_dirs_is_idempotent_skips_symlinks_and_supports_cancel() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_root = TempDir::new().expect("local tempdir");

    // Pre-create part of the remote hierarchy to verify idempotent directory creation.
    fs::create_dir_all(remote_root.path().join("deploy/app/nested"))
        .expect("pre-create remote dir");

    let local_app = local_root.path().join("app");
    fs::create_dir_all(local_app.join("nested/sub")).expect("mkdir local nested");
    fs::create_dir_all(local_app.join("empty_dir")).expect("mkdir local empty");
    let sibling_secret = local_root.path().join("outside_secret");
    fs::create_dir_all(&sibling_secret).expect("mkdir sibling");
    fs::write(sibling_secret.join("nope.txt"), b"must-not-upload").expect("write sibling secret");

    let root_bytes = b"root-manifest-v1".to_vec();
    let nested_bytes = deterministic_payload(77, 96 * 1024 + 333);
    fs::write(local_app.join("manifest.txt"), &root_bytes).expect("write manifest");
    fs::write(local_app.join("nested/sub/payload.bin"), &nested_bytes).expect("write payload");

    // Attempt to create both a cyclic dir symlink and an external dir symlink (succeeds on Unix
    // and Windows Developer Mode; harmlessly skipped on unprivileged Windows).
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(&local_app, local_app.join("self_loop"));
        let _ = std::os::unix::fs::symlink(&sibling_secret, local_app.join("escape_link"));
    }
    #[cfg(windows)]
    {
        let _ = std::os::windows::fs::symlink_dir(&local_app, local_app.join("self_loop"));
        let _ = std::os::windows::fs::symlink_dir(&sibling_secret, local_app.join("escape_link"));
    }

    let (addr, _metrics, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(911),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let cancel = AtomicBool::new(false);
    let mut snapshots = Vec::new();
    let final_progress = sftp
        .upload_dir_recursive(
            &local_app,
            "/deploy/app",
            TransferOptions {
                chunk_size: 16 * 1024,
                resume: false,
            },
            &cancel,
            |p| snapshots.push(p),
        )
        .await
        .expect("recursive upload must succeed");

    let expected_total = (root_bytes.len() + nested_bytes.len()) as u64;
    assert_eq!(final_progress.files_completed, 2);
    assert_eq!(final_progress.total_files, 2);
    assert_eq!(final_progress.bytes_transferred, expected_total);
    assert_eq!(final_progress.total_bytes, expected_total);
    assert!(
        snapshots.iter().any(|s| s.current_file.is_some()),
        "expected progress callbacks to report current_file"
    );

    assert_eq!(
        fs::read(remote_root.path().join("deploy/app/manifest.txt")).expect("read remote manifest"),
        root_bytes
    );
    assert_eq!(
        fs::read(remote_root.path().join("deploy/app/nested/sub/payload.bin"))
            .expect("read remote payload"),
        nested_bytes
    );
    assert!(
        remote_root.path().join("deploy/app/empty_dir").is_dir(),
        "empty subdirectories must be preserved remotely"
    );
    assert!(
        !remote_root.path().join("deploy/app/self_loop").exists()
            && !remote_root.path().join("deploy/app/escape_link").exists(),
        "symlinks must never be followed or uploaded during recursive upload"
    );

    // Mid-transfer cancellation aborts remaining queued child files cleanly.
    let cancel_mid = AtomicBool::new(false);
    let cancel_res = sftp
        .upload_dir_recursive(
            &local_app,
            "/deploy/cancelled_app",
            TransferOptions {
                chunk_size: 16 * 1024,
                resume: false,
            },
            &cancel_mid,
            |p| {
                if p.files_completed >= 1 {
                    cancel_mid.store(true, Ordering::Release);
                }
            },
        )
        .await;
    assert!(
        matches!(cancel_res, Err(sftp_core::SftpError::Cancelled)),
        "expected Cancelled after first file, got {cancel_res:?}"
    );
    assert!(
        !remote_root
            .path()
            .join("deploy/cancelled_app/nested/sub/payload.bin")
            .exists(),
        "remaining child file must not be uploaded after cancellation"
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recursive_download_mirrors_tree_sanitizes_segments_skips_symlinks_and_resumes() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_root = TempDir::new().expect("local tempdir");

    fs::create_dir_all(remote_root.path().join("bundle/sub/deep")).expect("mkdir bundle");
    fs::create_dir_all(remote_root.path().join("bundle/empty_sub")).expect("mkdir empty_sub");
    fs::create_dir_all(remote_root.path().join("outside")).expect("mkdir outside");
    fs::create_dir_all(remote_root.path().join("_virtual_backing")).expect("mkdir backing");

    let a_bytes = b"alpha-config".to_vec();
    let b_bytes = deterministic_payload(88, 192 * 1024 + 77);
    let con_bytes = b"reserved-device-content".to_vec();
    let bad_bytes = b"metachar-content".to_vec();

    fs::write(remote_root.path().join("bundle/a.txt"), &a_bytes).expect("write a.txt");
    fs::write(remote_root.path().join("bundle/sub/deep/b.bin"), &b_bytes).expect("write b.bin");
    fs::write(
        remote_root.path().join("outside/secret.txt"),
        b"do-not-touch",
    )
    .expect("write outside secret");
    fs::write(
        remote_root.path().join("_virtual_backing/con_backing"),
        &con_bytes,
    )
    .expect("write con backing");
    fs::write(
        remote_root.path().join("_virtual_backing/bad_backing"),
        &bad_bytes,
    )
    .expect("write bad backing");

    let symlinks = Arc::new(std::sync::Mutex::new(HashMap::from([
        ("/bundle/loop_link".to_owned(), "/bundle".to_owned()),
        ("/bundle/escape_link".to_owned(), "/outside".to_owned()),
    ])));
    let virtual_files = Arc::new(std::sync::Mutex::new(HashMap::from([(
        "/bundle/sub".to_owned(),
        vec![
            (
                "CON.txt".to_owned(),
                PathBuf::from("_virtual_backing/con_backing"),
            ),
            (
                "bad:name&1.log".to_owned(),
                PathBuf::from("_virtual_backing/bad_backing"),
            ),
        ],
    )])));

    let (addr, _metrics, server_task) =
        start_sftp_server_with_options(remote_root.path(), None, None, symlinks, virtual_files)
            .await;

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(912),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let local_bundle = local_root.path().join("bundle");
    let cancel = AtomicBool::new(false);
    let final_prog = sftp
        .download_dir_recursive(
            "/bundle",
            &local_bundle,
            TransferOptions {
                chunk_size: 16 * 1024,
                resume: false,
            },
            &cancel,
            |_| {},
        )
        .await
        .expect("recursive download must succeed");

    let expected_total = (a_bytes.len() + b_bytes.len() + con_bytes.len() + bad_bytes.len()) as u64;
    assert_eq!(final_prog.files_completed, 4);
    assert_eq!(final_prog.total_files, 4);
    assert_eq!(final_prog.bytes_transferred, expected_total);
    assert_eq!(final_prog.total_bytes, expected_total);

    assert_eq!(
        fs::read(local_bundle.join("a.txt")).expect("read a.txt"),
        a_bytes
    );
    assert_eq!(
        fs::read(local_bundle.join("sub/deep/b.bin")).expect("read b.bin"),
        b_bytes
    );
    assert!(local_bundle.join("empty_sub").is_dir());
    assert_eq!(
        fs::read(local_bundle.join("sub/_CON.txt")).expect("sanitized reserved device name"),
        con_bytes
    );
    assert_eq!(
        fs::read(local_bundle.join("sub/bad_name_1.log")).expect("sanitized metachar filename"),
        bad_bytes
    );
    assert!(
        !local_bundle.join("loop_link").exists()
            && !local_bundle.join("escape_link").exists()
            && !local_bundle.join("secret.txt").exists(),
        "symlinks and targets outside subtree must never be downloaded"
    );

    // Interrupt mid-download and resume cleanly.
    let local_resumed = local_root.path().join("bundle_resumed");
    let cancel_mid = AtomicBool::new(false);
    let mid_res = sftp
        .download_dir_recursive(
            "/bundle",
            &local_resumed,
            TransferOptions {
                chunk_size: 16 * 1024,
                resume: false,
            },
            &cancel_mid,
            |p| {
                if p.bytes_transferred >= 64 * 1024 {
                    cancel_mid.store(true, Ordering::Release);
                }
            },
        )
        .await;
    assert!(matches!(mid_res, Err(sftp_core::SftpError::Cancelled)));

    let no_cancel = AtomicBool::new(false);
    let resumed_prog = sftp
        .download_dir_recursive(
            "/bundle",
            &local_resumed,
            TransferOptions {
                chunk_size: 16 * 1024,
                resume: true,
            },
            &no_cancel,
            |_| {},
        )
        .await
        .expect("resumed recursive download must succeed");
    assert_eq!(resumed_prog.files_completed, 4);
    assert_eq!(
        fs::read(local_resumed.join("sub/deep/b.bin")).expect("read resumed b.bin"),
        b_bytes
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_manager_recursive_upload_and_download_emit_aggregated_progress_and_cancel_cleanly()
 {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_root = TempDir::new().expect("local tempdir");

    let src_dir = local_root.path().join("release_pkg");
    fs::create_dir_all(src_dir.join("bin")).expect("mkdir bin");
    fs::create_dir_all(src_dir.join("cfg")).expect("mkdir cfg");

    let f1 = deterministic_payload(11, 160 * 1024);
    let f2 = deterministic_payload(22, 160 * 1024);
    let f3 = deterministic_payload(33, 160 * 1024);
    fs::write(src_dir.join("bin/app1.bin"), &f1).expect("write app1");
    fs::write(src_dir.join("bin/app2.bin"), &f2).expect("write app2");
    fs::write(src_dir.join("cfg/settings.bin"), &f3).expect("write settings");

    let (addr, _metrics, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(913),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let (manager, mut rx_events) = SftpTransferManager::new(2, || {});
    let rt = tokio::runtime::Handle::current();

    // 1. Recursive upload via SftpTransferManager.
    let up_id = manager.enqueue_upload_dir(
        &rt,
        sftp.clone(),
        src_dir.clone(),
        "/release_pkg".to_owned(),
        TransferOptions {
            chunk_size: 16 * 1024,
            resume: false,
        },
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let mut saw_running_recursive = false;
    let mut saw_mutation_refresh = false;
    let completed_upload = loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("upload event timeout")
            .expect("channel open");
        match ev {
            SftpEvent::TransferUpdated(item) if item.id == up_id => {
                assert!(item.is_recursive);
                if item.status == SftpTransferStatus::Running && item.total_files == Some(3) {
                    saw_running_recursive = true;
                }
                if item.status == SftpTransferStatus::Completed {
                    break item;
                }
                if let SftpTransferStatus::Failed(reason) = item.status {
                    panic!("recursive upload failed: {reason}");
                }
            }
            SftpEvent::MutationCompleted { refresh_path, .. } if refresh_path == "/" => {
                saw_mutation_refresh = true;
            }
            _ => {}
        }
    };

    // Wait briefly for MutationCompleted if it arrived right after Completed.
    if !saw_mutation_refresh {
        let rem = Duration::from_secs(1);
        if let Ok(Some(SftpEvent::MutationCompleted { refresh_path, .. })) =
            tokio::time::timeout(rem, rx_events.recv()).await
        {
            saw_mutation_refresh = refresh_path == "/";
        }
    }

    let expected_total = (f1.len() + f2.len() + f3.len()) as u64;
    assert!(saw_running_recursive, "expected running progress update");
    assert!(
        saw_mutation_refresh,
        "completed recursive upload must trigger directory refresh"
    );
    assert_eq!(completed_upload.files_completed, 3);
    assert_eq!(completed_upload.total_files, Some(3));
    assert_eq!(completed_upload.bytes_transferred, expected_total);
    assert_eq!(completed_upload.total_bytes, Some(expected_total));
    assert_eq!(
        fs::read(remote_root.path().join("release_pkg/cfg/settings.bin")).expect("read remote"),
        f3
    );

    // 2. Recursive download via SftpTransferManager with mid-transfer cancel -> then resume!
    let dl_dest = local_root.path().join("downloaded_pkg");
    let dl_id = manager.enqueue_download_dir(
        &rt,
        sftp.clone(),
        "/release_pkg".to_owned(),
        dl_dest.clone(),
        TransferOptions {
            chunk_size: 8 * 1024,
            resume: false,
        },
    );

    let mut cancelled_requested = false;
    let terminal_dl = loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = tokio::time::timeout(rem, rx_events.recv())
            .await
            .expect("download event timeout")
            .expect("channel open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == dl_id
        {
            if !cancelled_requested
                && item.status == SftpTransferStatus::Running
                && (item.bytes_transferred > 0 || item.total_files.is_some())
            {
                assert!(manager.cancel_transfer(dl_id));
                cancelled_requested = true;
            }
            if matches!(
                item.status,
                SftpTransferStatus::Cancelled | SftpTransferStatus::Completed
            ) {
                break item;
            }
            if let SftpTransferStatus::Failed(reason) = item.status {
                panic!("recursive download failed unexpectedly: {reason}");
            }
        }
    };
    assert_eq!(manager.active_transfer_count(), 0);

    // If it was cancelled (typical) resume it to completion; either way final state must match.
    if terminal_dl.status == SftpTransferStatus::Cancelled {
        manager
            .resume_transfer(&rt, dl_id, sftp.clone())
            .expect("resume cancelled recursive download");
        let resumed_done = loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let ev = tokio::time::timeout(rem, rx_events.recv())
                .await
                .expect("resumed download timeout")
                .expect("channel open");
            if let SftpEvent::TransferUpdated(item) = ev
                && item.id == dl_id
            {
                if item.status == SftpTransferStatus::Completed {
                    break item;
                }
                if let SftpTransferStatus::Failed(reason) = item.status {
                    panic!("resumed recursive download failed: {reason}");
                }
            }
        };
        assert_eq!(resumed_done.files_completed, 3);
        assert_eq!(resumed_done.total_files, Some(3));
        assert_eq!(resumed_done.bytes_transferred, expected_total);
    }

    assert_eq!(fs::read(dl_dest.join("bin/app1.bin")).expect("app1"), f1);
    assert_eq!(fs::read(dl_dest.join("bin/app2.bin")).expect("app2"), f2);
    assert_eq!(
        fs::read(dl_dest.join("cfg/settings.bin")).expect("settings"),
        f3
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chmod_and_chmod_recursive_send_masked_permission_bits_and_skip_symlinks() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir_all(remote_root.path().join("app/sub")).expect("mkdir app/sub");
    fs::write(remote_root.path().join("app/run.sh"), b"#!/bin/sh\n").expect("write run.sh");
    fs::write(remote_root.path().join("app/sub/worker.sh"), b"#!/bin/sh\n")
        .expect("write worker.sh");
    fs::create_dir_all(remote_root.path().join("outside")).expect("mkdir outside");
    fs::write(remote_root.path().join("outside/secret.key"), b"PRIVATE").expect("write secret.key");

    let opts = SftpTestServerOpts::default();
    opts.synthetic_symlinks
        .lock()
        .expect("symlinks")
        .insert("/app/link_to_outside".to_owned(), "../outside".to_owned());
    opts.synthetic_symlinks.lock().expect("symlinks").insert(
        "/app/link_to_secret".to_owned(),
        "/outside/secret.key".to_owned(),
    );
    let setstat_log = Arc::clone(&opts.setstat_log);
    let custom_perms = Arc::clone(&opts.custom_permissions);
    custom_perms
        .lock()
        .expect("perms")
        .insert("/outside/secret.key".to_owned(), 0o600);

    let (addr, _metrics, server_task) = start_sftp_server_full(remote_root.path(), opts).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(944),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    // 1. Single-file chmod strips any high file-type bits and sends ONLY permissions in FileAttributes.
    sftp.chmod("/app/run.sh", 0o104755)
        .await
        .expect("chmod run.sh");
    let meta = sftp.stat("/app/run.sh").await.expect("stat run.sh");
    assert_eq!(meta.permissions.map(|p| p & 0o7777), Some(0o4755));

    {
        let log = setstat_log.lock().expect("log");
        assert_eq!(log.len(), 1);
        let (path, attrs) = &log[0];
        assert_eq!(path, "/app/run.sh");
        assert_eq!(attrs.permissions, Some(0o4755));
        assert!(attrs.size.is_none());
        assert!(attrs.uid.is_none());
        assert!(attrs.gid.is_none());
        assert!(attrs.atime.is_none());
        assert!(attrs.mtime.is_none());
    }

    // 2. Recursive chmod updates directory + nested files/subdirs, NEVER touches symlinks or targets.
    let updated = sftp
        .chmod_recursive("/app", 0o0750)
        .await
        .expect("chmod_recursive /app");
    assert_eq!(
        updated, 4,
        "expected /app, /app/run.sh, /app/sub, /app/sub/worker.sh"
    );

    assert_eq!(
        sftp.stat("/app")
            .await
            .expect("stat /app")
            .permissions
            .map(|p| p & 0o7777),
        Some(0o0750)
    );
    assert_eq!(
        sftp.stat("/app/run.sh")
            .await
            .expect("stat run.sh")
            .permissions
            .map(|p| p & 0o7777),
        Some(0o0750)
    );
    assert_eq!(
        sftp.stat("/app/sub")
            .await
            .expect("stat /app/sub")
            .permissions
            .map(|p| p & 0o7777),
        Some(0o0750)
    );
    assert_eq!(
        sftp.stat("/app/sub/worker.sh")
            .await
            .expect("stat worker.sh")
            .permissions
            .map(|p| p & 0o7777),
        Some(0o0750)
    );
    assert_eq!(
        sftp.stat("/outside/secret.key")
            .await
            .expect("stat secret.key")
            .permissions
            .map(|p| p & 0o7777),
        Some(0o0600),
        "recursive chmod must NEVER follow symlinks into /outside"
    );

    // 3. Refuses recursive chmod on root `/` or `.`.
    assert!(sftp.chmod_recursive("/", 0o755).await.is_err());
    assert!(sftp.chmod_recursive(".", 0o755).await.is_err());

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_link_and_list_dir_populate_symlink_targets_with_cap_and_unsupported_fallback() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir_all(remote_root.path().join("releases/v2")).expect("mkdir releases/v2");
    fs::write(
        remote_root.path().join("releases/v2/app.conf"),
        b"port=8080",
    )
    .expect("write app.conf");
    fs::create_dir_all(remote_root.path().join("srv")).expect("mkdir srv");
    fs::create_dir_all(remote_root.path().join("many_links")).expect("mkdir many_links");

    let opts = SftpTestServerOpts::default();
    {
        let mut links = opts.synthetic_symlinks.lock().expect("symlinks");
        links.insert("/srv/current".to_owned(), "../releases/v2".to_owned());
        links.insert(
            "/srv/active.conf".to_owned(),
            "/releases/v2/app.conf".to_owned(),
        );
        links.insert(
            "/srv/dangling".to_owned(),
            "/releases/does-not-exist".to_owned(),
        );
        for i in 0..140usize {
            links.insert(
                format!("/many_links/link-{i:03}"),
                "/releases/v2".to_owned(),
            );
        }
    }
    let readlink_unsupported = Arc::clone(&opts.readlink_unsupported);

    let (addr, _metrics, server_task) = start_sftp_server_full(remote_root.path(), opts).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(945),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    // 1. Direct read_link returns exact link target string.
    assert_eq!(
        sftp.read_link("/srv/current").await.expect("read_link"),
        "../releases/v2"
    );

    // 2. list_dir populates symlink_target + symlink_target_is_dir (and tolerates dangling links).
    let srv_entries = sftp.list_dir("/srv").await.expect("list /srv");
    let current = srv_entries
        .iter()
        .find(|e| e.name == "current")
        .expect("current symlink");
    assert_eq!(current.kind, SftpEntryKind::Symlink);
    assert_eq!(current.symlink_target.as_deref(), Some("../releases/v2"));
    assert_eq!(current.symlink_target_is_dir, Some(true));

    let active_conf = srv_entries
        .iter()
        .find(|e| e.name == "active.conf")
        .expect("active.conf symlink");
    assert_eq!(active_conf.kind, SftpEntryKind::Symlink);
    assert_eq!(
        active_conf.symlink_target.as_deref(),
        Some("/releases/v2/app.conf")
    );
    assert_eq!(active_conf.symlink_target_is_dir, Some(false));

    let dangling = srv_entries
        .iter()
        .find(|e| e.name == "dangling")
        .expect("dangling symlink");
    assert_eq!(dangling.kind, SftpEntryKind::Symlink);
    assert_eq!(
        dangling.symlink_target.as_deref(),
        Some("/releases/does-not-exist")
    );
    assert_eq!(dangling.symlink_target_is_dir, None);

    // 3. Capped resolution: a directory with 140 symlinks resolves at most 128 without stalling.
    let many = sftp
        .list_dir("/many_links")
        .await
        .expect("list /many_links");
    assert_eq!(many.len(), 140);
    let resolved_count = many.iter().filter(|e| e.symlink_target.is_some()).count();
    assert_eq!(
        resolved_count,
        sftp_core::client::MAX_LIST_DIR_SYMLINK_RESOLUTIONS
    );

    // 4. Graceful fallback when server returns OpUnsupported on readlink.
    readlink_unsupported.store(true, Ordering::SeqCst);
    let fallback_entries = sftp
        .list_dir("/srv")
        .await
        .expect("list_dir must succeed even when readlink is unsupported");
    assert_eq!(fallback_entries.len(), 3);
    assert!(
        fallback_entries
            .iter()
            .all(|e| e.symlink_target.is_none() && e.symlink_target_is_dir.is_none())
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_to_host_sftp_streams_large_file_with_bounded_buffer_and_zero_disk_copy() {
    let root_a = TempDir::new().expect("host A tempdir");
    let root_b = TempDir::new().expect("host B tempdir");
    // 2.5 MiB payload (> 2.5x the 64 × 16 KiB bounded in-memory buffer ceiling).
    let payload_len = 2_621_440usize;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    fs::write(root_a.path().join("release.tar"), &payload).expect("seed host A file");

    let (addr_a, metrics_a, server_a) = start_sftp_server(root_a.path()).await;
    let (addr_b, metrics_b, server_b) = start_sftp_server(root_b.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let kh_path = kh_dir.path().join("known_hosts");

    let mut cfg_a = SshConnectConfig::new(
        HostId(951),
        addr_a.ip().to_string(),
        addr_a.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_a.known_hosts_path = Some(kh_path.clone());
    let mut cfg_b = SshConnectConfig::new(
        HostId(952),
        addr_b.ip().to_string(),
        addr_b.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_b.known_hosts_path = Some(kh_path);

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport_a = pool.acquire_session(&cfg_a).await.expect("acquire A");
    let transport_b = pool.acquire_session(&cfg_b).await.expect("acquire B");
    let sftp_a = SftpClient::open_from_transport(&transport_a)
        .await
        .expect("open sftp A");
    let sftp_b = SftpClient::open_from_transport(&transport_b)
        .await
        .expect("open sftp B");

    let cancel = AtomicBool::new(false);
    let mut progress_samples = Vec::new();
    let report = sftp_a
        .transfer_to_remote_with_metrics(
            "/release.tar",
            &sftp_b,
            "/release-copy.tar",
            TransferOptions::fresh(),
            &cancel,
            |p| progress_samples.push(p),
        )
        .await
        .expect("host-to-host transfer succeeds");

    assert_eq!(report.progress.bytes_transferred, payload_len as u64);
    assert_eq!(report.progress.total_bytes, payload_len as u64);
    assert!(
        report.peak_buffered_bytes <= sftp_core::HOST_TO_HOST_MAX_BUFFERED_BYTES,
        "peak buffered bytes {} exceeded ceiling {}",
        report.peak_buffered_bytes,
        sftp_core::HOST_TO_HOST_MAX_BUFFERED_BYTES
    );
    assert!(progress_samples.len() >= 2);
    assert!(
        progress_samples
            .windows(2)
            .all(|w| w[0].bytes_transferred <= w[1].bytes_transferred)
    );
    assert_eq!(
        fs::read(root_b.path().join("release-copy.tar")).expect("read host B file"),
        payload
    );
    assert_eq!(metrics_a.auth_count.load(Ordering::SeqCst), 1);
    assert_eq!(metrics_b.auth_count.load(Ordering::SeqCst), 1);

    sftp_a.close().await.expect("close sftp A");
    sftp_b.close().await.expect("close sftp B");
    pool.disconnect_all().await;
    server_a.abort();
    server_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_to_host_sftp_transfer_manager_supports_progress_cancellation_and_error_recovery() {
    let root_a = TempDir::new().expect("host A tempdir");
    let root_b = TempDir::new().expect("host B tempdir");
    fs::create_dir(root_b.path().join("dst")).expect("dst dir");

    let small_payload: Vec<u8> = (0..524_288usize).map(|i| (i % 251) as u8).collect();
    let large_payload: Vec<u8> = (0..2_097_152usize)
        .map(|i| ((i * 13) % 241) as u8)
        .collect();
    fs::write(root_a.path().join("bundle.bin"), &small_payload).expect("seed small");
    fs::write(root_a.path().join("large.bin"), &large_payload).expect("seed large");

    let (addr_a, _metrics_a, server_a) = start_sftp_server(root_a.path()).await;
    let (addr_b, _metrics_b, server_b) = start_sftp_server(root_b.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let kh_path = kh_dir.path().join("known_hosts");

    let mut cfg_a = SshConnectConfig::new(
        HostId(953),
        addr_a.ip().to_string(),
        addr_a.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_a.known_hosts_path = Some(kh_path.clone());
    let mut cfg_b = SshConnectConfig::new(
        HostId(954),
        addr_b.ip().to_string(),
        addr_b.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg_b.known_hosts_path = Some(kh_path);

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport_a = pool.acquire_session(&cfg_a).await.expect("acquire A");
    let transport_b = pool.acquire_session(&cfg_b).await.expect("acquire B");
    let sftp_a = SftpClient::open_from_transport(&transport_a)
        .await
        .expect("open sftp A");
    let sftp_b = SftpClient::open_from_transport(&transport_b)
        .await
        .expect("open sftp B");

    let (manager, mut rx_events) = SftpTransferManager::new(2, || {});
    let rt = tokio::runtime::Handle::current();

    // 1. Progress updates + completion + destination MutationCompleted refresh + zero local path.
    let tid1 = manager.enqueue_remote_to_remote(
        &rt,
        sftp_a.clone(),
        "/bundle.bin".to_owned(),
        sftp_b.clone(),
        "/dst/bundle.bin".to_owned(),
        TransferOptions::fresh(),
    );
    let mut saw_progress = false;
    let mut saw_completed = false;
    let mut saw_dest_refresh = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !(saw_completed && saw_dest_refresh) {
        let ev = tokio::time::timeout_at(deadline, rx_events.recv())
            .await
            .expect("transfer 1 timeout")
            .expect("event stream open");
        match ev {
            SftpEvent::TransferUpdated(item) if item.id == tid1 => {
                assert_eq!(
                    item.direction,
                    app_kernel::SftpTransferDirection::HostToHost
                );
                assert!(item.local_path.as_os_str().is_empty());
                assert_eq!(item.host_id, HostId(953));
                assert_eq!(item.peer_host_id, Some(HostId(954)));
                assert_eq!(item.peer_remote_path.as_deref(), Some("/dst/bundle.bin"));
                if item.bytes_transferred > 0 {
                    saw_progress = true;
                }
                if item.status == SftpTransferStatus::Completed {
                    assert_eq!(item.bytes_transferred, small_payload.len() as u64);
                    saw_completed = true;
                }
            }
            SftpEvent::MutationCompleted {
                host_id,
                refresh_path,
            } if host_id == HostId(954) && refresh_path == "/dst" => {
                saw_dest_refresh = true;
            }
            _ => {}
        }
    }
    assert!(saw_progress);
    assert_eq!(
        fs::read(root_b.path().join("dst").join("bundle.bin")).expect("read dst bundle"),
        small_payload
    );

    // 2. Cancellation followed by clean resume to byte-for-byte completion.
    let tid2 = manager.enqueue_remote_to_remote(
        &rt,
        sftp_a.clone(),
        "/large.bin".to_owned(),
        sftp_b.clone(),
        "/dst/large.bin".to_owned(),
        TransferOptions::fresh(),
    );
    assert!(manager.cancel_transfer(tid2));
    let mut saw_cancelled = false;
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(10);
    while !saw_cancelled {
        let ev = tokio::time::timeout_at(deadline2, rx_events.recv())
            .await
            .expect("cancel timeout")
            .expect("event stream open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == tid2
            && item.status == SftpTransferStatus::Cancelled
        {
            saw_cancelled = true;
        }
    }
    manager
        .resume_remote_to_remote_transfer(&rt, tid2, sftp_a.clone(), sftp_b.clone())
        .expect("resume cancelled host-to-host transfer");
    let mut saw_resumed_done = false;
    let deadline3 = tokio::time::Instant::now() + Duration::from_secs(10);
    while !saw_resumed_done {
        let ev = tokio::time::timeout_at(deadline3, rx_events.recv())
            .await
            .expect("resume timeout")
            .expect("event stream open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == tid2
            && item.status == SftpTransferStatus::Completed
        {
            assert_eq!(item.bytes_transferred, large_payload.len() as u64);
            saw_resumed_done = true;
        }
    }
    assert_eq!(
        fs::read(root_b.path().join("dst").join("large.bin")).expect("read dst large"),
        large_payload
    );

    // 3. Error recovery: fail against a missing destination directory, create it, and resume cleanly.
    let tid3 = manager.enqueue_remote_to_remote(
        &rt,
        sftp_a.clone(),
        "/bundle.bin".to_owned(),
        sftp_b.clone(),
        "/missing_dir/recovered.bin".to_owned(),
        TransferOptions::fresh(),
    );
    let mut saw_failed = false;
    let deadline4 = tokio::time::Instant::now() + Duration::from_secs(10);
    while !saw_failed {
        let ev = tokio::time::timeout_at(deadline4, rx_events.recv())
            .await
            .expect("failure timeout")
            .expect("event stream open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == tid3
            && matches!(item.status, SftpTransferStatus::Failed(_))
        {
            saw_failed = true;
        }
    }
    fs::create_dir(root_b.path().join("missing_dir")).expect("create missing_dir");
    manager
        .resume_remote_to_remote_transfer(&rt, tid3, sftp_a.clone(), sftp_b.clone())
        .expect("resume failed host-to-host transfer");
    let mut saw_recovered = false;
    let deadline5 = tokio::time::Instant::now() + Duration::from_secs(10);
    while !saw_recovered {
        let ev = tokio::time::timeout_at(deadline5, rx_events.recv())
            .await
            .expect("recovery timeout")
            .expect("event stream open");
        if let SftpEvent::TransferUpdated(item) = ev
            && item.id == tid3
            && item.status == SftpTransferStatus::Completed
        {
            assert_eq!(item.bytes_transferred, small_payload.len() as u64);
            saw_recovered = true;
        }
    }
    assert_eq!(
        fs::read(root_b.path().join("missing_dir").join("recovered.bin")).expect("read recovered"),
        small_payload
    );

    sftp_a.close().await.expect("close sftp A");
    sftp_b.close().await.expect("close sftp B");
    pool.disconnect_all().await;
    server_a.abort();
    server_b.abort();
}

// ---- Incremental sync, streaming archive download, and quick preview seams ----

async fn connect_test_sftp(
    root: &Path,
    opts: SftpTestServerOpts,
) -> (
    SessionPool,
    SftpClient,
    Arc<SftpServerMetrics>,
    tokio::task::JoinHandle<()>,
    SshConnectConfig,
) {
    let (addr, metrics, task) = start_sftp_server_full(root, opts).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(951),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));
    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);
    let transport = pool
        .acquire_session(&cfg)
        .await
        .expect("acquire pooled transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp client");
    (pool, sftp, metrics, task, cfg)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_plan_computes_add_overwrite_delete_unchanged_and_dry_run_is_zero_mutation() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_root = TempDir::new().expect("local tempdir");

    // Remote baseline tree.
    fs::write(remote_root.path().join("unchanged.txt"), b"identical").expect("remote unchanged");
    fs::write(
        remote_root.path().join("overwrite.txt"),
        b"remote-old-longer",
    )
    .expect("remote overwrite");
    fs::write(remote_root.path().join("extra.txt"), b"remote only").expect("remote extra");

    // Local tree.
    fs::write(local_root.path().join("unchanged.txt"), b"identical").expect("local unchanged");
    fs::write(local_root.path().join("overwrite.txt"), b"local-new").expect("local overwrite");
    fs::write(local_root.path().join("added.txt"), b"brand new").expect("local added");
    fs::create_dir(local_root.path().join("nested")).expect("local nested dir");
    fs::write(
        local_root.path().join("nested").join("file.txt"),
        b"nested body",
    )
    .expect("local nested file");

    let (pool, sftp, _metrics, server_task, _cfg) =
        connect_test_sftp(remote_root.path(), SftpTestServerOpts::default()).await;

    let cancel = AtomicBool::new(false);
    let plan = compute_sync_plan(
        &sftp,
        local_root.path(),
        "/",
        SyncPlanOptions::default(),
        &cancel,
    )
    .await
    .expect("compute sync plan");

    assert_eq!(plan.add_count(), 2, "plan entries: {:?}", plan.entries);
    assert_eq!(
        plan.overwrite_count(),
        1,
        "plan entries: {:?}",
        plan.entries
    );
    assert_eq!(
        plan.delete_extraneous_count(),
        1,
        "plan entries: {:?}",
        plan.entries
    );
    assert_eq!(
        plan.unchanged_count(),
        1,
        "plan entries: {:?}",
        plan.entries
    );
    assert_eq!(plan.delete_paths(), vec!["/extra.txt".to_owned()]);

    let action_for = |rel: &str| {
        plan.entries
            .iter()
            .find(|e| e.relative_path == rel)
            .map(|e| e.action)
    };
    assert_eq!(action_for("added.txt"), Some(SftpSyncAction::Add));
    assert_eq!(action_for("nested/file.txt"), Some(SftpSyncAction::Add));
    assert_eq!(action_for("overwrite.txt"), Some(SftpSyncAction::Overwrite));
    assert_eq!(
        action_for("extra.txt"),
        Some(SftpSyncAction::DeleteExtraneous)
    );
    assert_eq!(action_for("unchanged.txt"), Some(SftpSyncAction::Unchanged));

    // Dry-run with delete enabled: exact report, ZERO remote mutations.
    let dry_report = execute_sync_plan(&sftp, &plan, true, true, &cancel, |_| {})
        .await
        .expect("dry run");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.added, 2);
    assert_eq!(dry_report.overwritten, 1);
    assert_eq!(dry_report.deleted, 1);
    assert_eq!(dry_report.unchanged, 1);
    assert_eq!(dry_report.bytes_transferred, 0);
    assert_eq!(
        fs::read(remote_root.path().join("overwrite.txt")).unwrap(),
        b"remote-old-longer"
    );
    assert!(remote_root.path().join("extra.txt").exists());
    assert!(!remote_root.path().join("added.txt").exists());
    assert!(!remote_root.path().join("nested").exists());

    // Real execution with delete disabled (safe default): overwrite + add only.
    let report_no_delete = execute_sync_plan(&sftp, &plan, false, false, &cancel, |_| {})
        .await
        .expect("execute without delete");
    assert_eq!(report_no_delete.added, 2);
    assert_eq!(report_no_delete.overwritten, 1);
    assert_eq!(report_no_delete.deleted, 0);
    assert_eq!(
        fs::read(remote_root.path().join("overwrite.txt")).unwrap(),
        b"local-new"
    );
    assert_eq!(
        fs::read(remote_root.path().join("added.txt")).unwrap(),
        b"brand new"
    );
    assert_eq!(
        fs::read(remote_root.path().join("nested").join("file.txt")).unwrap(),
        b"nested body"
    );
    assert!(
        remote_root.path().join("extra.txt").exists(),
        "delete-disabled sync must NEVER remove extraneous remote files"
    );

    // Recompute: only the extraneous file remains actionable; explicit delete removes it.
    let plan2 = compute_sync_plan(
        &sftp,
        local_root.path(),
        "/",
        SyncPlanOptions::default(),
        &cancel,
    )
    .await
    .expect("recompute sync plan");
    assert_eq!(plan2.add_count(), 0);
    assert_eq!(plan2.overwrite_count(), 0);
    assert_eq!(plan2.unchanged_count(), 4);
    assert_eq!(plan2.delete_extraneous_count(), 1);

    let report_delete = execute_sync_plan(&sftp, &plan2, true, false, &cancel, |_| {})
        .await
        .expect("execute with delete");
    assert_eq!(report_delete.deleted, 1);
    assert!(!remote_root.path().join("extra.txt").exists());

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_streaming_is_bounded_reports_progress_and_preserves_sibling_pty() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir(remote_root.path().join("logs")).expect("logs dir");
    fs::write(
        remote_root.path().join("logs").join("app.log"),
        b"hello logs",
    )
    .expect("seed log");

    let payload: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let opts = SftpTestServerOpts {
        exec_behavior: ExecBehavior::Stream {
            payload: Arc::new(payload.clone()),
            chunk_size: 8 * 1024,
            delay_ms: 0,
        },
        ..Default::default()
    };
    let (pool, sftp, metrics, server_task, cfg) =
        connect_test_sftp(remote_root.path(), opts.clone()).await;

    // Open a sibling PTY channel on the same Transport Session before archiving.
    let mut pty = pool.open_pty(&cfg).await.expect("open sibling PTY");
    let banner = tokio::time::timeout(Duration::from_secs(3), pty.rx_pty_output.recv())
        .await
        .expect("PTY banner timeout")
        .expect("PTY banner");
    assert!(String::from_utf8_lossy(&banner).contains("PTY-READY"));

    let out_dir = TempDir::new().expect("out tempdir");
    let archive_path = out_dir.path().join("logs.tar.gz");
    let cancel = AtomicBool::new(false);
    let mut progress = Vec::new();
    let result = sftp
        .download_dir_archive_streaming("/logs", &archive_path, &cancel, |p| progress.push(p))
        .await
        .expect("stream archive");

    assert!(!result.used_fallback);
    assert_eq!(result.local_path, archive_path);
    assert_eq!(result.bytes_written, payload.len() as u64);
    assert!(
        result.peak_buffered_bytes <= ARCHIVE_MAX_BUFFERED_BYTES,
        "peak buffered {} exceeded bound {}",
        result.peak_buffered_bytes,
        ARCHIVE_MAX_BUFFERED_BYTES
    );
    assert!(!progress.is_empty(), "progress callbacks must be reported");
    assert_eq!(
        progress.last().unwrap().bytes_transferred,
        payload.len() as u64
    );
    assert!(progress.iter().all(|p| !p.used_fallback));
    assert_eq!(fs::read(&archive_path).expect("read archive"), payload);

    let commands = opts.exec_commands.lock().unwrap().clone();
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0], "tar -czf - -C '/' 'logs'");
    assert_eq!(
        metrics.new_client_count.load(Ordering::SeqCst),
        1,
        "archive exec must reuse the shared Transport Session"
    );

    // Verify sibling PTY + SFTP channels on the same pooled transport still work after archive.
    let mut pty2 = pool
        .open_pty(&cfg)
        .await
        .expect("open sibling PTY after archive");
    let banner2 = tokio::time::timeout(Duration::from_secs(3), pty2.rx_pty_output.recv())
        .await
        .expect("PTY2 banner timeout")
        .expect("PTY2 banner");
    assert!(String::from_utf8_lossy(&banner2).contains("PTY-READY"));
    assert_eq!(metrics.new_client_count.load(Ordering::SeqCst), 1);
    let entries = sftp
        .list_dir("/logs")
        .await
        .expect("sftp still works after exec archive");
    assert_eq!(entries.len(), 1);

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_falls_back_to_recursive_sftp_when_tar_is_unavailable_or_rejected() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir(remote_root.path().join("site")).expect("site dir");
    fs::write(
        remote_root.path().join("site").join("index.html"),
        b"<h1>hi</h1>",
    )
    .expect("index");
    fs::create_dir(remote_root.path().join("site").join("assets")).expect("assets dir");
    fs::write(
        remote_root
            .path()
            .join("site")
            .join("assets")
            .join("app.js"),
        b"console.log('ok');",
    )
    .expect("app.js");

    for behavior in [ExecBehavior::Unavailable, ExecBehavior::Rejected] {
        let opts = SftpTestServerOpts {
            exec_behavior: behavior,
            ..Default::default()
        };
        let (pool, sftp, _metrics, server_task, _cfg) =
            connect_test_sftp(remote_root.path(), opts).await;
        let out_dir = TempDir::new().expect("out tempdir");
        let archive_path = out_dir.path().join("site.tar.gz");
        let cancel = AtomicBool::new(false);
        let mut progress = Vec::new();
        let result = sftp
            .download_dir_archive_streaming("/site", &archive_path, &cancel, |p| progress.push(p))
            .await
            .expect("fallback download");

        assert!(result.used_fallback, "expected recursive SFTP fallback");
        assert_eq!(result.local_path, out_dir.path().join("site"));
        assert!(
            !archive_path.exists(),
            "partial archive must be removed on fallback"
        );
        assert_eq!(
            fs::read(out_dir.path().join("site").join("index.html")).unwrap(),
            b"<h1>hi</h1>"
        );
        assert_eq!(
            fs::read(out_dir.path().join("site").join("assets").join("app.js")).unwrap(),
            b"console.log('ok');"
        );
        assert_eq!(result.files_completed, 2);
        assert!(progress.iter().any(|p| p.used_fallback));

        sftp.close().await.expect("close sftp");
        pool.disconnect_all().await;
        server_task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_partial_tar_failure_discards_archive_and_falls_back_to_recursive_sftp() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir(remote_root.path().join("site")).expect("site dir");
    fs::write(
        remote_root.path().join("site").join("index.html"),
        b"<h1>fallback</h1>",
    )
    .expect("index");
    fs::create_dir(remote_root.path().join("site").join("assets")).expect("assets dir");
    fs::write(
        remote_root
            .path()
            .join("site")
            .join("assets")
            .join("app.js"),
        b"console.log('fallback');",
    )
    .expect("app.js");

    let partial_payload: Vec<u8> = vec![0x1f, 0x8b, 0x08, 0x00, 1, 2, 3, 4, 5, 6, 7, 8];
    let opts = SftpTestServerOpts {
        exec_behavior: ExecBehavior::StreamThenFail {
            payload: Arc::new(partial_payload),
            chunk_size: 4,
            exit_code: 2,
        },
        ..Default::default()
    };
    let (pool, sftp, _metrics, server_task, _cfg) =
        connect_test_sftp(remote_root.path(), opts).await;
    let out_dir = TempDir::new().expect("out tempdir");
    let archive_path = out_dir.path().join("site.tar.gz");
    let cancel = AtomicBool::new(false);
    let mut progress = Vec::new();
    let result = sftp
        .download_dir_archive_streaming("/site", &archive_path, &cancel, |p| progress.push(p))
        .await
        .expect("partial tar failure must fall back to recursive SFTP");

    assert!(result.used_fallback, "failed partial tar must fall back");
    assert_eq!(result.local_path, out_dir.path().join("site"));
    assert!(
        !archive_path.exists(),
        "partial/corrupt archive must be deleted before fallback"
    );
    assert_eq!(
        fs::read(out_dir.path().join("site").join("index.html")).unwrap(),
        b"<h1>fallback</h1>"
    );
    assert_eq!(
        fs::read(out_dir.path().join("site").join("assets").join("app.js")).unwrap(),
        b"console.log('fallback');"
    );
    assert_eq!(result.files_completed, 2);
    assert!(
        progress.iter().any(|p| p.used_fallback),
        "progress must report fallback after partial tar failure"
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_cancellation_aborts_cleanly_and_removes_partial_archive() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir(remote_root.path().join("big")).expect("big dir");
    fs::write(remote_root.path().join("big").join("file.bin"), b"x").expect("seed file");
    let payload: Vec<u8> = vec![0xAB; 2 * 1024 * 1024];
    let opts = SftpTestServerOpts {
        exec_behavior: ExecBehavior::Stream {
            payload: Arc::new(payload),
            chunk_size: 8 * 1024,
            delay_ms: 10,
        },
        ..Default::default()
    };
    let (pool, sftp, _metrics, server_task, _cfg) =
        connect_test_sftp(remote_root.path(), opts).await;
    let out_dir = TempDir::new().expect("out tempdir");
    let archive_path = out_dir.path().join("big.tar.gz");
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_bg = Arc::clone(&cancel);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_bg.store(true, Ordering::Release);
    });

    let result = sftp
        .download_dir_archive_streaming("/big", &archive_path, &cancel, |_| {})
        .await;
    assert!(
        matches!(result, Err(SftpError::Cancelled)),
        "got: {result:?}"
    );
    assert!(
        !archive_path.exists(),
        "cancelled archive must remove partial file"
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quick_preview_enforces_strict_byte_cap_and_rejects_binary() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::write(remote_root.path().join("app.log"), b"line 1\nline 2\n").expect("seed log");
    fs::write(remote_root.path().join("large.log"), vec![b'a'; 300]).expect("seed large");
    fs::write(remote_root.path().join("binary.dat"), b"abc\0def").expect("seed binary");

    let (pool, sftp, _metrics, server_task, _cfg) =
        connect_test_sftp(remote_root.path(), SftpTestServerOpts::default()).await;

    let preview = sftp
        .read_file_preview("/app.log", 128 * 1024)
        .await
        .expect("preview small log");
    assert_eq!(preview.content, "line 1\nline 2\n");
    assert_eq!(preview.byte_len, 14);

    let too_large = sftp.read_file_preview("/large.log", 256).await;
    assert!(
        matches!(
            too_large,
            Err(SftpError::PreviewTooLarge {
                size: 300,
                max_bytes: 256
            })
        ),
        "got: {too_large:?}"
    );
    let exact_cap = sftp.read_file_preview("/large.log", 300).await;
    assert!(exact_cap.is_ok(), "exact cap must be allowed");

    let binary = sftp.read_file_preview("/binary.dat", 1024).await;
    assert!(matches!(binary, Err(SftpError::NotText)), "got: {binary:?}");

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[test]
fn archive_command_quotes_spaces_and_single_quotes_robustly() {
    assert_eq!(
        sftp_core::archive::archive_command_for_remote_dir("/var/log/app's data"),
        "tar -czf - -C '/var/log' 'app'\\''s data'"
    );
    assert_eq!(
        sftp_core::archive::archive_command_for_remote_dir("/srv/www"),
        "tar -czf - -C '/srv' 'www'"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_to_local_incremental_sync_downloads_overwrites_and_deletes_local_extraneous() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir_all(remote_root.path().join("sync/sub")).expect("remote subdir");
    fs::write(remote_root.path().join("sync/sub/new.txt"), b"from-remote").expect("remote new");
    fs::write(
        remote_root.path().join("sync/changed.txt"),
        b"remote-v2-longer",
    )
    .expect("remote changed");
    fs::write(remote_root.path().join("sync/same.txt"), b"same-bytes").expect("remote same");

    let local_root = TempDir::new().expect("local tempdir");
    fs::write(local_root.path().join("changed.txt"), b"local-v1").expect("local changed");
    fs::write(local_root.path().join("same.txt"), b"same-bytes").expect("local same");
    fs::write(local_root.path().join("local_only.tmp"), b"extraneous").expect("local extra");

    let (pool, sftp, _metrics, server_task, _cfg) =
        connect_test_sftp(remote_root.path(), SftpTestServerOpts::default()).await;

    let cancel = AtomicBool::new(false);
    let plan = sftp_core::compute_sync_plan(
        &sftp,
        local_root.path(),
        "/sync",
        sftp_core::SyncPlanOptions {
            direction: app_kernel::SftpSyncDirection::RemoteToLocal,
            ..Default::default()
        },
        &cancel,
    )
    .await
    .expect("compute remote->local plan");
    assert_eq!(plan.direction, app_kernel::SftpSyncDirection::RemoteToLocal);
    assert_eq!(plan.add_count(), 1);
    assert_eq!(plan.overwrite_count(), 1);
    assert_eq!(plan.delete_extraneous_count(), 1);
    assert_eq!(plan.unchanged_count(), 1);
    assert_eq!(plan.delete_paths(), vec!["local_only.tmp".to_owned()]);

    // Execute without delete first: downloads new & overwrites changed, keeps local_only.tmp.
    let report = sftp_core::execute_sync_plan(&sftp, &plan, false, false, &cancel, |_| {})
        .await
        .expect("execute remote->local without delete");
    assert_eq!(report.added, 1);
    assert_eq!(report.overwritten, 1);
    assert_eq!(report.deleted, 0);
    assert_eq!(
        fs::read(local_root.path().join("sub/new.txt")).unwrap(),
        b"from-remote"
    );
    assert_eq!(
        fs::read(local_root.path().join("changed.txt")).unwrap(),
        b"remote-v2-longer"
    );
    assert!(local_root.path().join("local_only.tmp").exists());

    // Recompute and execute with delete enabled: removes local_only.tmp cleanly.
    let plan2 = sftp_core::compute_sync_plan(
        &sftp,
        local_root.path(),
        "/sync",
        sftp_core::SyncPlanOptions {
            direction: app_kernel::SftpSyncDirection::RemoteToLocal,
            ..Default::default()
        },
        &cancel,
    )
    .await
    .expect("recompute plan");
    let report2 = sftp_core::execute_sync_plan(&sftp, &plan2, true, false, &cancel, |_| {})
        .await
        .expect("execute remote->local with delete");
    assert_eq!(report2.deleted, 1);
    assert!(!local_root.path().join("local_only.tmp").exists());

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_cancel_closes_file_handle_and_removes_partial_archive_on_windows() {
    let remote_root = TempDir::new().expect("remote tempdir");
    let local_dir = TempDir::new().expect("local tempdir");
    let archive_path = local_dir.path().join("cancelled.tar.gz");

    let (pool, sftp, _metrics, server_task, _cfg) = connect_test_sftp(
        remote_root.path(),
        SftpTestServerOpts {
            exec_behavior: ExecBehavior::Stream {
                payload: Arc::new(vec![0x42; 1024 * 1024]),
                chunk_size: 16 * 1024,
                delay_ms: 15,
            },
            ..Default::default()
        },
    )
    .await;

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let res = sftp
        .download_dir_archive_streaming("/", &archive_path, &cancel, move |p| {
            if p.bytes_transferred > 0 {
                cancel_trigger.store(true, Ordering::Release);
            }
        })
        .await;
    assert!(
        matches!(res, Err(SftpError::Cancelled)),
        "expected Cancelled, got: {res:?}"
    );
    assert!(
        !archive_path.exists(),
        "partial archive file must be closed before remove_file so cleanup succeeds on Windows"
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_to_local_sync_skips_local_symlink_subdirectory_without_escaping_root() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir_all(remote_root.path().join("sync/sub")).expect("remote sub");
    fs::write(
        remote_root.path().join("sync/sub/escape.txt"),
        b"should-not-escape",
    )
    .expect("seed");
    fs::write(remote_root.path().join("sync/safe.txt"), b"safe-ok").expect("seed safe");

    let local_root = TempDir::new().expect("local tempdir");
    let outside_dir = TempDir::new().expect("outside tempdir");
    let symlink_sub = local_root.path().join("sub");

    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(outside_dir.path(), &symlink_sub);
    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_dir(outside_dir.path(), &symlink_sub);

    if link_res.is_err() {
        return;
    }

    let (pool, sftp, _metrics, server_task, _cfg) =
        connect_test_sftp(remote_root.path(), SftpTestServerOpts::default()).await;
    let cancel = AtomicBool::new(false);

    // RemoteToLocal with a missing remote root MUST return an error instead of treating the
    // remote directory as empty and planning to delete every local file.
    let missing_remote_err = sftp_core::compute_sync_plan(
        &sftp,
        local_root.path(),
        "/does-not-exist-remote",
        sftp_core::SyncPlanOptions {
            direction: app_kernel::SftpSyncDirection::RemoteToLocal,
            ..Default::default()
        },
        &cancel,
    )
    .await
    .expect_err("RemoteToLocal must error when remote_root does not exist");
    assert!(
        missing_remote_err.is_not_found(),
        "expected NoSuchFile, got: {missing_remote_err:?}"
    );

    let plan = sftp_core::compute_sync_plan(
        &sftp,
        local_root.path(),
        "/sync",
        sftp_core::SyncPlanOptions {
            direction: app_kernel::SftpSyncDirection::RemoteToLocal,
            ..Default::default()
        },
        &cancel,
    )
    .await
    .expect("compute plan");

    let report = sftp_core::execute_sync_plan(&sftp, &plan, false, false, &cancel, |_| {})
        .await
        .expect("execute sync");
    assert_eq!(report.added, 1, "only safe.txt should be written");
    assert!(local_root.path().join("safe.txt").exists());
    assert!(
        !outside_dir.path().join("escape.txt").exists(),
        "RemoteToLocal must never follow a local symlink directory outside local_root"
    );

    // A symlink local_root itself must be rejected before create_dir_all can traverse it.
    let symlink_root = local_root.path().join("root-link");
    #[cfg(unix)]
    let root_link_res = std::os::unix::fs::symlink(outside_dir.path(), &symlink_root);
    #[cfg(windows)]
    let root_link_res = std::os::windows::fs::symlink_dir(outside_dir.path(), &symlink_root);
    if root_link_res.is_ok() {
        let mut root_plan = plan.clone();
        root_plan.local_root = symlink_root.clone();
        let err = sftp_core::execute_sync_plan(&sftp, &root_plan, false, false, &cancel, |_| {})
            .await
            .expect_err("symlink local_root must be rejected");
        assert!(matches!(err, SftpError::InvalidPath(_)), "got: {err:?}");

        // download_dir_recursive must also reject a symlink local_dir root and skip pre-existing
        // symlink subdirectories without escaping local_dir.
        let rec_root_err = sftp
            .download_dir_recursive(
                "/sync",
                &symlink_root,
                TransferOptions::fresh(),
                &cancel,
                |_| {},
            )
            .await
            .expect_err("download_dir_recursive must reject symlink local_dir");
        assert!(matches!(rec_root_err, SftpError::InvalidPath(_)));

        let rec_dir = TempDir::new().expect("recursive tempdir");
        let rec_sub_link = rec_dir.path().join("sub");
        #[cfg(unix)]
        let rec_link_res = std::os::unix::fs::symlink(outside_dir.path(), &rec_sub_link);
        #[cfg(windows)]
        let rec_link_res = std::os::windows::fs::symlink_dir(outside_dir.path(), &rec_sub_link);
        if rec_link_res.is_ok() {
            sftp.download_dir_recursive(
                "/sync",
                rec_dir.path(),
                TransferOptions::fresh(),
                &cancel,
                |_| {},
            )
            .await
            .expect("recursive download completes safely");
            assert!(rec_dir.path().join("safe.txt").exists());
            assert!(
                !outside_dir.path().join("escape.txt").exists(),
                "download_dir_recursive must never write through a local symlink subdirectory"
            );
        }
    }

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_dir_detects_real_file_types_from_content_ignoring_spoofed_extensions() {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::create_dir(remote_root.path().join("subdir")).expect("subdir");
    fs::write(
        remote_root.path().join("avatar.txt"),
        b"\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR\x00\x00\x00\x01",
    )
    .expect("png disguised as txt");
    fs::write(
        remote_root.path().join("report.bin"),
        b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n",
    )
    .expect("pdf disguised as bin");
    fs::write(
        remote_root.path().join("deploy.jpg"),
        b"#!/usr/bin/env bash\necho ok\n",
    )
    .expect("shell script disguised as jpg");
    fs::write(
        remote_root.path().join("config.png"),
        b"{\"env\": \"prod\", \"port\": 443}",
    )
    .expect("json disguised as png");
    fs::write(
        remote_root.path().join("notes"),
        "plain utf-8 text without extension\n",
    )
    .expect("extensionless text");
    fs::write(
        remote_root.path().join("mystery.pdf"),
        b"\x01\x02\x00\xFF\xAA\xBB\xCC",
    )
    .expect("unknown binary disguised as pdf");
    fs::write(remote_root.path().join("empty.txt"), b"").expect("empty file");

    let (addr, _metrics, server_task) = start_sftp_server(remote_root.path()).await;
    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(998),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));

    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);

    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let entries = sftp.list_dir("/").await.expect("list_dir");
    let by_name: HashMap<&str, Option<&str>> = entries
        .iter()
        .map(|e| (e.name.as_str(), e.detected_type.as_deref()))
        .collect();

    assert_eq!(by_name.get("subdir").copied(), Some(None));
    assert_eq!(by_name.get("avatar.txt").copied(), Some(Some("PNG")));
    assert_eq!(by_name.get("report.bin").copied(), Some(Some("PDF")));
    assert_eq!(by_name.get("deploy.jpg").copied(), Some(Some("SH")));
    assert_eq!(by_name.get("config.png").copied(), Some(Some("JSON")));
    assert_eq!(by_name.get("notes").copied(), Some(Some("TXT")));
    assert_eq!(by_name.get("mystery.pdf").copied(), Some(None));
    assert_eq!(by_name.get("empty.txt").copied(), Some(None));

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_exec_header_probe_streams_types_without_touching_sftp_channel_and_falls_back_when_unavailable()
 {
    let remote_root = TempDir::new().expect("remote tempdir");
    fs::write(remote_root.path().join("a.txt"), b"hello").expect("write a");

    // 1. Exec returns framed `<idx>:<base64>\n` lines (PNG, PDF, JSON, empty/unknown):
    //    - 0: PNG header (`\x89PNG\r\n\x1a\n` -> `iVBORw0KGgo=`)
    //    - 1: PDF header (`%PDF-1.7\n` -> `JVBERi0xLjcK`)
    //    - 2: JSON (`{"ok":true}` -> `eyJvayI6dHJ1ZX0=`)
    //    - 3: empty/unreadable (``)
    let payload = b"0:iVBORw0KGgo=\n1:JVBERi0xLjcK\n2:eyJvayI6dHJ1ZX0=\n3:\n".to_vec();
    let exec_commands = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (addr, metrics, server_task) = start_sftp_server_full(
        remote_root.path(),
        SftpTestServerOpts {
            exec_behavior: ExecBehavior::Stream {
                payload: Arc::new(payload),
                chunk_size: 13,
                delay_ms: 0,
            },
            exec_commands: Arc::clone(&exec_commands),
            ..Default::default()
        },
    )
    .await;

    let kh_dir = TempDir::new().expect("kh tempdir");
    let mut cfg = SshConnectConfig::new(
        HostId(997),
        addr.ip().to_string(),
        addr.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg.known_hosts_path = Some(kh_dir.path().join("known_hosts"));
    let (pool, feed) = SessionPool::new(|| {});
    spawn_auto_tofu(feed.rx_auth_challenges);
    let transport = pool.acquire_session(&cfg).await.expect("acquire transport");
    let sftp = SftpClient::open_from_transport(&transport)
        .await
        .expect("open sftp");

    let targets = vec![
        sftp_core::FileTypeProbeTarget {
            path: "/fake.txt".to_owned(),
            size: 8,
            modified_epoch_secs: None,
        },
        sftp_core::FileTypeProbeTarget {
            path: "/doc.bin".to_owned(),
            size: 9,
            modified_epoch_secs: None,
        },
        sftp_core::FileTypeProbeTarget {
            path: "/cfg.png".to_owned(),
            size: 11,
            modified_epoch_secs: None,
        },
        sftp_core::FileTypeProbeTarget {
            path: "/unreadable.dat".to_owned(),
            size: 100,
            modified_epoch_secs: None,
        },
    ];
    let mut seen = HashMap::new();
    let count = sftp
        .probe_file_types_batch_exec_streaming(
            &targets,
            || false,
            |t, kind| {
                seen.insert(t.path.clone(), kind);
            },
        )
        .await;

    assert_eq!(count, sftp_core::BatchExecProbeOutcome::Completed(4));
    assert_eq!(seen.get("/fake.txt").copied(), Some(Some("PNG")));
    assert_eq!(seen.get("/doc.bin").copied(), Some(Some("PDF")));
    assert_eq!(seen.get("/cfg.png").copied(), Some(Some("JSON")));
    assert_eq!(seen.get("/unreadable.dat").copied(), Some(None));
    assert_eq!(
        metrics.sftp_subsystem_count.load(Ordering::SeqCst),
        1,
        "batch exec probe must never open a second SFTP subsystem channel"
    );

    sftp.close().await.expect("close sftp");
    pool.disconnect_all().await;
    server_task.abort();

    // 2. When exec is unavailable (exit 127), batch exec returns Unsupported so caller falls back.
    let (addr2, _metrics2, server_task2) = start_sftp_server_full(
        remote_root.path(),
        SftpTestServerOpts {
            exec_behavior: ExecBehavior::Unavailable,
            ..Default::default()
        },
    )
    .await;
    let mut cfg2 = SshConnectConfig::new(
        HostId(996),
        addr2.ip().to_string(),
        addr2.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg2.known_hosts_path = Some(kh_dir.path().join("known_hosts2"));
    let (pool2, feed2) = SessionPool::new(|| {});
    spawn_auto_tofu(feed2.rx_auth_challenges);
    let transport2 = pool2.acquire_session(&cfg2).await.expect("transport2");
    let sftp2 = SftpClient::open_from_transport(&transport2)
        .await
        .expect("sftp2");
    let fallback_res = sftp2
        .probe_file_types_batch_exec_streaming(&targets, || false, |_, _| {})
        .await;
    assert_eq!(fallback_res, sftp_core::BatchExecProbeOutcome::Unsupported);

    sftp2.close().await.expect("close sftp2");
    pool2.disconnect_all().await;
    server_task2.abort();

    // 3. Cancellation while remote exec stream is stalled aborts promptly with Cancelled (never
    //    Unsupported) and does not block for the 5s timeout.
    let slow_payload = b"0:iVBORw0KGgo=\n1:JVBERi0xLjcK\n".to_vec();
    let (addr3, _metrics3, server_task3) = start_sftp_server_full(
        remote_root.path(),
        SftpTestServerOpts {
            exec_behavior: ExecBehavior::Stream {
                payload: Arc::new(slow_payload),
                chunk_size: 4,
                delay_ms: 400,
            },
            ..Default::default()
        },
    )
    .await;
    let mut cfg3 = SshConnectConfig::new(
        HostId(995),
        addr3.ip().to_string(),
        addr3.port(),
        "ops",
        SshAuthMethod::Password("secret".to_owned()),
    );
    cfg3.known_hosts_path = Some(kh_dir.path().join("known_hosts3"));
    let (pool3, feed3) = SessionPool::new(|| {});
    spawn_auto_tofu(feed3.rx_auth_challenges);
    let transport3 = pool3.acquire_session(&cfg3).await.expect("transport3");
    let sftp3 = SftpClient::open_from_transport(&transport3)
        .await
        .expect("sftp3");
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel_flag);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel_trigger.store(true, Ordering::Release);
    });
    let started = std::time::Instant::now();
    let cancel_res = sftp3
        .probe_file_types_batch_exec_streaming(
            &targets,
            move || cancel_flag.load(Ordering::Acquire),
            |_, _| {},
        )
        .await;
    assert!(
        matches!(cancel_res, sftp_core::BatchExecProbeOutcome::Cancelled(_)),
        "expected Cancelled, got {cancel_res:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "cancellation must interrupt stalled exec stream promptly, elapsed={:?}",
        started.elapsed()
    );

    sftp3.close().await.expect("close sftp3");
    pool3.disconnect_all().await;
    server_task3.abort();
}
