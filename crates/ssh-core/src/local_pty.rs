//! Optional native OS local shell PTY transport (`ConPTY` on Windows, `openpty` on Unix)
//! inside the existing `ssh-core` crate, feeding the exact same bounded `64 x 16 KiB`
//! `tokio::sync::mpsc` channel contract used by SSH **Panes**.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use bytes::Bytes;
use tokio::sync::mpsc;
use vt_core::{PTY_OUTPUT_CHANNEL_CAPACITY, PtyOutbound, PtySignal};

use crate::error::SshError;

const LOCAL_PTY_READ_CHUNK_BYTES: usize = 16 * 1024;

/// Configuration for spawning a native OS local shell **Tab**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalShellConfig {
    /// Explicit shell executable (e.g. `powershell.exe`, `pwsh.exe`, `cmd.exe`, `/bin/zsh`).
    /// When `None`, resolves the OS default shell automatically.
    pub shell_program: Option<String>,
    /// Optional command-line arguments passed to the shell program.
    pub args: Vec<String>,
    /// Initial terminal width in columns.
    pub cols: u16,
    /// Initial terminal height in rows.
    pub rows: u16,
    /// Optional initial working directory.
    pub cwd: Option<PathBuf>,
}

impl Default for LocalShellConfig {
    fn default() -> Self {
        Self {
            shell_program: None,
            args: Vec::new(),
            cols: 80,
            rows: 24,
            cwd: None,
        }
    }
}

/// Resolves the default native OS shell executable name (`powershell.exe` / `COMSPEC` on Windows,
/// `$SHELL` / `/bin/sh` on Unix).
pub fn default_local_shell_program() -> String {
    #[cfg(windows)]
    {
        if let Ok(comspec) = std::env::var("VARD_LOCAL_SHELL")
            && !comspec.trim().is_empty()
        {
            return comspec;
        }
        "powershell.exe".to_owned()
    }
    #[cfg(unix)]
    {
        if let Ok(shell) = std::env::var("VARD_LOCAL_SHELL")
            && !shell.trim().is_empty()
        {
            return shell;
        }
        std::env::var("SHELL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/bin/sh".to_owned())
    }
}

/// Spawns a bounded (`64 x 16 KiB`) background tap thread forwarding PTY output chunks from
/// `rx_src` into a downstream `vt-core` channel while invoking `on_chunk` for each chunk (used
/// for off-UI `.cast` session recording without blocking the Rune UI thread).
pub fn spawn_pty_output_tap<F>(
    mut rx_src: mpsc::Receiver<Bytes>,
    mut on_chunk: F,
) -> (mpsc::Receiver<Bytes>, Option<JoinHandle<()>>)
where
    F: FnMut(&Bytes) + Send + 'static,
{
    let (tx_dst, rx_dst) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let handle = thread::Builder::new()
        .name("vard-pty-record-tap".to_owned())
        .spawn(move || {
            while let Some(chunk) = rx_src.blocking_recv() {
                on_chunk(&chunk);
                if tx_dst.blocking_send(chunk).is_err() {
                    break;
                }
            }
        })
        .ok();
    (rx_dst, handle)
}

/// Active native local shell PTY process streaming over bounded `64 x 16 KiB` channels.
pub struct LocalShellPty {
    inner: Option<PlatformLocalPty>,
    shell_label: String,
}

impl LocalShellPty {
    /// Spawns a responsive native local shell attached to an OS pseudo-terminal (`ConPTY` on
    /// Windows, `openpty` on Unix) and returns `(handle, rx_pty_output, tx_pty_input)`.
    pub fn spawn(
        config: LocalShellConfig,
    ) -> Result<(Self, mpsc::Receiver<Bytes>, mpsc::Sender<PtyOutbound>), SshError> {
        let (tx_pty_output, rx_pty_output) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let (tx_pty_input, rx_pty_input) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let (inner, shell_label) =
            spawn_platform_pty(config, tx_pty_output, tx_pty_input.clone(), rx_pty_input)?;
        Ok((
            Self {
                inner: Some(inner),
                shell_label,
            },
            rx_pty_output,
            tx_pty_input,
        ))
    }

    /// Human-readable name of the spawned local shell (e.g. `powershell.exe`, `bash`).
    pub fn shell_label(&self) -> &str {
        &self.shell_label
    }

    /// Terminates the local shell process cleanly and joins its I/O threads.
    ///
    /// Must be invoked off the Rune UI thread (e.g. inside `PaneRuntime::shutdown_nonblocking`).
    pub fn join(mut self) {
        if let Some(inner) = self.inner.take() {
            inner.shutdown();
        }
    }
}

impl Drop for LocalShellPty {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            // A `LocalShellPty` may be dropped while the Rune UI object graph is being torn down.
            // Keep the platform shutdown and thread joins off that thread, matching the normal
            // `PaneRuntime::shutdown_nonblocking` lifecycle.
            let _ = thread::Builder::new()
                .name("vard-local-pty-reaper".to_owned())
                .spawn(move || inner.shutdown());
        }
    }
}

// ================================================================================================
// Windows ConPTY Implementation
// ================================================================================================

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::Mutex;

    type Handle = *mut c_void;
    type Hpcon = *mut c_void;

    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: Handle,
        h_std_output: Handle,
        h_std_error: Handle,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        lp_attribute_list: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: Handle,
        h_thread: Handle,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreatePipe(
            h_read_pipe: *mut Handle,
            h_write_pipe: *mut Handle,
            lp_pipe_attributes: *const SecurityAttributes,
            n_size: u32,
        ) -> i32;
        fn CreatePseudoConsole(
            size: Coord,
            h_input: Handle,
            h_output: Handle,
            dw_flags: u32,
            ph_pc: *mut Hpcon,
        ) -> i32;
        fn ResizePseudoConsole(h_pc: Hpcon, size: Coord) -> i32;
        fn ClosePseudoConsole(h_pc: Hpcon);
        fn InitializeProcThreadAttributeList(
            lp_attribute_list: *mut c_void,
            dw_attribute_count: u32,
            dw_flags: u32,
            lp_size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            lp_attribute_list: *mut c_void,
            dw_flags: u32,
            attribute: usize,
            lp_value: *mut c_void,
            cb_size: usize,
            lp_previous_value: *mut c_void,
            lp_return_size: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const SecurityAttributes,
            lp_thread_attributes: *const SecurityAttributes,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
        fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> i32;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn GetLastError() -> u32;
    }

    #[derive(Clone, Copy)]
    struct SendHandle(Handle);
    unsafe impl Send for SendHandle {}
    unsafe impl Sync for SendHandle {}

    struct SharedConPty {
        hpc: Mutex<Option<Hpcon>>,
        process: Mutex<Option<Handle>>,
        closed: AtomicBool,
    }
    unsafe impl Send for SharedConPty {}
    unsafe impl Sync for SharedConPty {}

    impl SharedConPty {
        fn resize(&self, cols: u16, rows: u16) {
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            let guard = self.hpc.lock().expect("conpty lock");
            if let Some(hpc) = *guard {
                let coord = Coord {
                    x: cols.clamp(1, i16::MAX as u16) as i16,
                    y: rows.clamp(1, i16::MAX as u16) as i16,
                };
                // SAFETY: `hpc` is a valid HPCON kept alive under the mutex until `close_all`.
                let _ = unsafe { ResizePseudoConsole(hpc, coord) };
            }
        }

        fn terminate_process(&self) {
            let guard = self.process.lock().expect("process lock");
            if let Some(h_proc) = *guard {
                // SAFETY: `h_proc` is a valid process handle owned by `SharedConPty`.
                let _ = unsafe { TerminateProcess(h_proc, 1) };
            }
        }

        fn close_pseudo_console(&self) {
            self.closed.store(true, Ordering::Release);
            let hpc = self.hpc.lock().expect("conpty lock").take();
            if let Some(hpc) = hpc {
                // SAFETY: called strictly once; closes the pseudo-console and signals pipe EOF.
                unsafe { ClosePseudoConsole(hpc) };
            }
        }

        fn close_process_handle(&self) {
            let h_proc = self.process.lock().expect("process lock").take();
            if let Some(h_proc) = h_proc {
                // SAFETY: valid owned process handle.
                unsafe {
                    let _ = WaitForSingleObject(h_proc, 1_500);
                    let _ = CloseHandle(h_proc);
                }
            }
        }
    }

    pub(super) struct PlatformLocalPty {
        shared: Arc<SharedConPty>,
        h_thread: Option<SendHandle>,
        pty_in_write: Arc<Mutex<Option<SendHandle>>>,
        tx_wake_writer: Option<mpsc::Sender<PtyOutbound>>,
        reader_thread: Option<JoinHandle<()>>,
        writer_thread: Option<JoinHandle<()>>,
    }

    impl PlatformLocalPty {
        pub(super) fn shutdown(mut self) {
            self.shared.closed.store(true, Ordering::Release);
            if let Some(h_in) = self.pty_in_write.lock().expect("in lock").take() {
                // SAFETY: closes our write pipe to unblock any in-flight `WriteFile` and signal
                // EOF to the child process.
                unsafe {
                    let _ = CloseHandle(h_in.0);
                }
            }
            if let Some(tx) = self.tx_wake_writer.take() {
                // Wake `writer_thread` out of `blocking_recv()` even if the caller still holds
                // its own `tx_pty_input` clone (prevents drop-order deadlock with `VtWorkerHandle`).
                let _ = tx.try_send(PtyOutbound::Signal(PtySignal::Kill));
            }
            self.shared.terminate_process();
            // MSDN ConPTY rule: close the pseudo-console while the reader thread is still draining
            // `pty_out_read` so `ClosePseudoConsole` never deadlocks on a full output buffer.
            self.shared.close_pseudo_console();
            if let Some(writer) = self.writer_thread.take() {
                let _ = writer.join();
            }
            if let Some(reader) = self.reader_thread.take() {
                let _ = reader.join();
            }
            self.shared.close_process_handle();
            if let Some(h_thread) = self.h_thread.take() {
                // SAFETY: valid owned thread handle from `CreateProcessW`.
                unsafe {
                    let _ = CloseHandle(h_thread.0);
                }
            }
        }
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn build_windows_command_line(program: &str, args: &[String]) -> String {
        let mut cmd = if program.contains(' ') {
            format!("\"{program}\"")
        } else {
            program.to_owned()
        };
        if args.is_empty() && program.eq_ignore_ascii_case("powershell.exe") {
            cmd.push_str(" -NoLogo");
        } else {
            for arg in args {
                cmd.push(' ');
                if arg.contains(' ') || arg.contains('"') {
                    let escaped = arg.replace('"', "\\\"");
                    cmd.push('"');
                    cmd.push_str(&escaped);
                    cmd.push('"');
                } else {
                    cmd.push_str(arg);
                }
            }
        }
        cmd
    }

    pub(super) fn spawn_platform_pty(
        config: LocalShellConfig,
        tx_pty_output: mpsc::Sender<Bytes>,
        tx_wake_writer: mpsc::Sender<PtyOutbound>,
        mut rx_pty_input: mpsc::Receiver<PtyOutbound>,
    ) -> Result<(PlatformLocalPty, String), SshError> {
        let mut pty_in_read: Handle = null_mut();
        let mut pty_in_write: Handle = null_mut();
        let mut pty_out_read: Handle = null_mut();
        let mut pty_out_write: Handle = null_mut();

        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: null_mut(),
            b_inherit_handle: 0,
        };

        // SAFETY: `CreatePipe` writes valid handles on success.
        unsafe {
            if CreatePipe(&mut pty_in_read, &mut pty_in_write, &sa, 0) == 0 {
                return Err(SshError::LocalPty(format!(
                    "创建 ConPTY 输入管道失败 (Win32={})",
                    GetLastError()
                )));
            }
            if CreatePipe(&mut pty_out_read, &mut pty_out_write, &sa, 0) == 0 {
                let _ = CloseHandle(pty_in_read);
                let _ = CloseHandle(pty_in_write);
                return Err(SshError::LocalPty(format!(
                    "创建 ConPTY 输出管道失败 (Win32={})",
                    GetLastError()
                )));
            }
        }

        let size = Coord {
            x: config.cols.clamp(1, i16::MAX as u16) as i16,
            y: config.rows.clamp(1, i16::MAX as u16) as i16,
        };
        let mut hpc: Hpcon = null_mut();
        // SAFETY: `pty_in_read` and `pty_out_write` are valid pipe handles.
        let hr = unsafe { CreatePseudoConsole(size, pty_in_read, pty_out_write, 0, &mut hpc) };
        if hr != 0 || hpc.is_null() {
            unsafe {
                let _ = CloseHandle(pty_in_read);
                let _ = CloseHandle(pty_in_write);
                let _ = CloseHandle(pty_out_read);
                let _ = CloseHandle(pty_out_write);
            }
            return Err(SshError::LocalPty(format!(
                "初始化 Windows ConPTY 失败 (HRESULT=0x{:08x})",
                hr as u32
            )));
        }

        let mut attr_size: usize = 0;
        // SAFETY: first call queries required byte size for 1 attribute.
        unsafe {
            let _ = InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size);
        }
        let mut attr_buf: Vec<u8> = vec![0u8; attr_size.max(64)];
        let attr_list = attr_buf.as_mut_ptr().cast::<c_void>();

        let init_ok = unsafe {
            InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) != 0
                && UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                    hpc,
                    std::mem::size_of::<Hpcon>(),
                    null_mut(),
                    null_mut(),
                ) != 0
        };
        if !init_ok {
            unsafe {
                DeleteProcThreadAttributeList(attr_list);
                ClosePseudoConsole(hpc);
                let _ = CloseHandle(pty_in_read);
                let _ = CloseHandle(pty_in_write);
                let _ = CloseHandle(pty_out_read);
                let _ = CloseHandle(pty_out_write);
            }
            return Err(SshError::LocalPty(format!(
                "配置 ConPTY 进程属性列表失败 (Win32={})",
                unsafe { GetLastError() }
            )));
        }

        let primary_program = config
            .shell_program
            .clone()
            .unwrap_or_else(default_local_shell_program);
        let candidates: Vec<(String, Vec<String>)> = if config.shell_program.is_some() {
            vec![(primary_program, config.args.clone())]
        } else {
            vec![
                (primary_program, config.args.clone()),
                ("cmd.exe".to_owned(), Vec::new()),
            ]
        };

        let cwd_wide = config
            .cwd
            .as_deref()
            .filter(|p| p.is_dir())
            .map(|p| to_wide_null(p.as_os_str()));

        let mut proc_info = ProcessInformation {
            h_process: null_mut(),
            h_thread: null_mut(),
            dw_process_id: 0,
            dw_thread_id: 0,
        };
        let mut launched_program: Option<String> = None;
        let mut last_err: u32 = 0;

        for (prog, args) in &candidates {
            let cmd_str = build_windows_command_line(prog, args);
            let mut cmd_wide = to_wide_null(OsStr::new(&cmd_str));
            let si_ex = StartupInfoExW {
                startup_info: StartupInfoW {
                    cb: std::mem::size_of::<StartupInfoExW>() as u32,
                    lp_reserved: null_mut(),
                    lp_desktop: null_mut(),
                    lp_title: null_mut(),
                    dw_x: 0,
                    dw_y: 0,
                    dw_x_size: 0,
                    dw_y_size: 0,
                    dw_x_count_chars: 0,
                    dw_y_count_chars: 0,
                    dw_fill_attribute: 0,
                    dw_flags: STARTF_USESTDHANDLES,
                    w_show_window: 0,
                    cb_reserved2: 0,
                    lp_reserved2: null_mut(),
                    h_std_input: INVALID_HANDLE_VALUE,
                    h_std_output: INVALID_HANDLE_VALUE,
                    h_std_error: INVALID_HANDLE_VALUE,
                },
                lp_attribute_list: attr_list,
            };
            // SAFETY: `si_ex` is initialized with `cb = size_of::<StartupInfoExW>()` and valid
            // `lp_attribute_list`; `cmd_wide` is NUL-terminated mutable UTF-16.
            let ok = unsafe {
                CreateProcessW(
                    null(),
                    cmd_wide.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                    null(),
                    cwd_wide.as_ref().map_or(null(), |v| v.as_ptr()),
                    (&raw const si_ex.startup_info),
                    &mut proc_info,
                )
            };
            if ok != 0 {
                launched_program = Some(prog.clone());
                break;
            }
            last_err = unsafe { GetLastError() };
        }

        // SAFETY: attribute list and PTY-side pipe endpoints are no longer needed by the parent.
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
            let _ = CloseHandle(pty_in_read);
            let _ = CloseHandle(pty_out_write);
        }

        let Some(shell_label) = launched_program else {
            unsafe {
                ClosePseudoConsole(hpc);
                let _ = CloseHandle(pty_in_write);
                let _ = CloseHandle(pty_out_read);
            }
            return Err(SshError::LocalPty(format!(
                "启动本地终端进程失败 (Win32={last_err})"
            )));
        };

        let shared = Arc::new(SharedConPty {
            hpc: Mutex::new(Some(hpc)),
            process: Mutex::new(Some(proc_info.h_process)),
            closed: AtomicBool::new(false),
        });
        let pty_in_write_arc = Arc::new(Mutex::new(Some(SendHandle(pty_in_write))));
        let pty_out_read_send = SendHandle(pty_out_read);

        let reader_shared = Arc::clone(&shared);
        let reader_thread = thread::Builder::new()
            .name("vard-local-pty-read".to_owned())
            .spawn(move || {
                let out_handle = pty_out_read_send;
                let mut buf = vec![0u8; LOCAL_PTY_READ_CHUNK_BYTES];
                loop {
                    let mut read_bytes: u32 = 0;
                    // SAFETY: `out_handle` is owned exclusively by this reader thread.
                    let ok = unsafe {
                        ReadFile(
                            out_handle.0,
                            buf.as_mut_ptr(),
                            buf.len() as u32,
                            &mut read_bytes,
                            null_mut(),
                        )
                    };
                    if ok == 0 || read_bytes == 0 {
                        break;
                    }
                    if reader_shared.closed.load(Ordering::Acquire) {
                        // Drain remaining ConPTY output without blocking on a full/dead receiver
                        // so `ClosePseudoConsole` always finishes immediately.
                        continue;
                    }
                    let chunk = Bytes::copy_from_slice(&buf[..read_bytes as usize]);
                    if tx_pty_output.blocking_send(chunk).is_err() {
                        break;
                    }
                }
                // SAFETY: reader owns `out_handle` until EOF.
                unsafe {
                    let _ = CloseHandle(out_handle.0);
                }
            })
            .map_err(|err| SshError::LocalPty(format!("无法启动本地终端读取线程: {err}")))?;

        let shared_for_writer = Arc::clone(&shared);
        let pty_in_for_writer = Arc::clone(&pty_in_write_arc);
        let writer_thread = thread::Builder::new()
            .name("vard-local-pty-write".to_owned())
            .spawn(move || {
                while let Some(msg) = rx_pty_input.blocking_recv() {
                    if shared_for_writer.closed.load(Ordering::Acquire) {
                        break;
                    }
                    match msg {
                        PtyOutbound::Bytes(bytes) => {
                            let Some(h_in) = *pty_in_for_writer.lock().expect("in lock") else {
                                break;
                            };
                            let mut offset = 0usize;
                            while offset < bytes.len() {
                                let mut written: u32 = 0;
                                let remaining = &bytes[offset..];
                                // SAFETY: `h_in` is a valid write pipe handle while present.
                                let ok = unsafe {
                                    WriteFile(
                                        h_in.0,
                                        remaining.as_ptr(),
                                        remaining.len().min(u32::MAX as usize) as u32,
                                        &mut written,
                                        null_mut(),
                                    )
                                };
                                if ok == 0 || written == 0 {
                                    return;
                                }
                                offset += written as usize;
                            }
                        }
                        PtyOutbound::Resize { cols, rows, .. } => {
                            shared_for_writer.resize(cols, rows);
                        }
                        PtyOutbound::Signal(PtySignal::Int) => {
                            if let Some(h_in) = *pty_in_for_writer.lock().expect("in lock") {
                                let ctrl_c = [0x03u8];
                                let mut written: u32 = 0;
                                // SAFETY: writes Ctrl+C byte to ConPTY input pipe.
                                unsafe {
                                    let _ = WriteFile(
                                        h_in.0,
                                        ctrl_c.as_ptr(),
                                        1,
                                        &mut written,
                                        null_mut(),
                                    );
                                }
                            }
                        }
                        PtyOutbound::Signal(PtySignal::Term | PtySignal::Kill) => {
                            shared_for_writer.terminate_process();
                            break;
                        }
                        PtyOutbound::Signal(_) => {}
                    }
                }
            })
            .map_err(|err| SshError::LocalPty(format!("无法启动本地终端写入线程: {err}")))?;

        Ok((
            PlatformLocalPty {
                shared,
                h_thread: Some(SendHandle(proc_info.h_thread)),
                pty_in_write: pty_in_write_arc,
                tx_wake_writer: Some(tx_wake_writer),
                reader_thread: Some(reader_thread),
                writer_thread: Some(writer_thread),
            },
            shell_label,
        ))
    }
}

// ================================================================================================
// Unix openpty Implementation
// ================================================================================================

#[cfg(unix)]
mod platform {
    use super::*;
    use std::ffi::{CString, c_char, c_int, c_ulong, c_ushort, c_void};
    use std::ptr::{null, null_mut};

    #[repr(C)]
    struct Winsize {
        ws_row: c_ushort,
        ws_col: c_ushort,
        ws_xpixel: c_ushort,
        ws_ypixel: c_ushort,
    }

    #[cfg(target_os = "macos")]
    const TIOCSWINSZ: c_ulong = 0x8008_7467;
    #[cfg(not(target_os = "macos"))]
    const TIOCSWINSZ: c_ulong = 0x5414;

    #[cfg(target_os = "macos")]
    const TIOCSCTTY: c_ulong = 0x2000_7461;
    #[cfg(not(target_os = "macos"))]
    const TIOCSCTTY: c_ulong = 0x540E;

    const SIGHUP: c_int = 1;
    const SIGKILL: c_int = 9;
    const SIGTERM: c_int = 15;
    const WNOHANG: c_int = 1;

    #[cfg_attr(target_os = "linux", link(name = "util"))]
    unsafe extern "C" {
        fn openpty(
            amaster: *mut c_int,
            aslave: *mut c_int,
            name: *mut c_char,
            termp: *const c_void,
            winp: *const Winsize,
        ) -> c_int;
    }

    unsafe extern "C" {
        fn fork() -> c_int;
        fn setsid() -> c_int;
        fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
        fn close(fd: c_int) -> c_int;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn execvp(file: *const c_char, argv: *const *const c_char) -> c_int;
        fn chdir(path: *const c_char) -> c_int;
        fn kill(pid: c_int, sig: c_int) -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        fn _exit(status: c_int) -> !;
    }

    pub(super) struct PlatformLocalPty {
        master_fd: c_int,
        child_pid: c_int,
        closed: Arc<AtomicBool>,
        tx_wake_writer: Option<mpsc::Sender<PtyOutbound>>,
        reader_thread: Option<JoinHandle<()>>,
        writer_thread: Option<JoinHandle<()>>,
    }

    impl PlatformLocalPty {
        pub(super) fn shutdown(mut self) {
            self.closed.store(true, Ordering::Release);
            if let Some(tx) = self.tx_wake_writer.take() {
                let _ = tx.try_send(PtyOutbound::Signal(PtySignal::Kill));
            }
            // Interactive Unix shells ignore SIGTERM; signal SIGHUP + SIGTERM to both the child
            // process group and PID, close master_fd, then escalate to SIGKILL if still alive so
            // `reader_thread` is guaranteed to observe EOF and exit promptly.
            unsafe {
                let _ = kill(-self.child_pid, SIGHUP);
                let _ = kill(self.child_pid, SIGHUP);
                let _ = kill(-self.child_pid, SIGTERM);
                let _ = kill(self.child_pid, SIGTERM);
                let _ = close(self.master_fd);
            }
            let mut exited = false;
            for _ in 0..10 {
                let mut status: c_int = 0;
                if unsafe { waitpid(self.child_pid, &mut status, WNOHANG) } != 0 {
                    exited = true;
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(5));
            }
            if !exited {
                unsafe {
                    let _ = kill(-self.child_pid, SIGKILL);
                    let _ = kill(self.child_pid, SIGKILL);
                }
            }
            if let Some(writer) = self.writer_thread.take() {
                let _ = writer.join();
            }
            if let Some(reader) = self.reader_thread.take() {
                let _ = reader.join();
            }
            if !exited {
                unsafe {
                    let mut status: c_int = 0;
                    let _ = waitpid(self.child_pid, &mut status, 0);
                }
            }
        }
    }

    pub(super) fn spawn_platform_pty(
        config: LocalShellConfig,
        tx_pty_output: mpsc::Sender<Bytes>,
        tx_wake_writer: mpsc::Sender<PtyOutbound>,
        mut rx_pty_input: mpsc::Receiver<PtyOutbound>,
    ) -> Result<(PlatformLocalPty, String), SshError> {
        let mut master_fd: c_int = -1;
        let mut slave_fd: c_int = -1;
        let ws = Winsize {
            ws_row: config.rows.max(1),
            ws_col: config.cols.max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        if unsafe { openpty(&mut master_fd, &mut slave_fd, null_mut(), null(), &ws) } != 0 {
            return Err(SshError::LocalPty("openpty 创建本地伪终端失败".to_owned()));
        }

        let program = config
            .shell_program
            .clone()
            .unwrap_or_else(default_local_shell_program);
        let prog_c = CString::new(program.as_str())
            .map_err(|_| SshError::LocalPty("无效的本地 Shell 路径".to_owned()))?;
        let mut argv_c: Vec<CString> = Vec::with_capacity(config.args.len() + 1);
        argv_c.push(prog_c.clone());
        for a in &config.args {
            if let Ok(c) = CString::new(a.as_str()) {
                argv_c.push(c);
            }
        }
        let mut argv_ptrs: Vec<*const c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(null());
        let cwd_c = config
            .cwd
            .as_deref()
            .and_then(|p| p.to_str())
            .and_then(|s| CString::new(s).ok());

        let pid = unsafe { fork() };
        if pid < 0 {
            unsafe {
                let _ = close(master_fd);
                let _ = close(slave_fd);
            }
            return Err(SshError::LocalPty("fork 启动本地终端失败".to_owned()));
        }
        if pid == 0 {
            unsafe {
                let _ = close(master_fd);
                let _ = setsid();
                let _ = ioctl(slave_fd, TIOCSCTTY, 0 as c_int);
                let _ = dup2(slave_fd, 0);
                let _ = dup2(slave_fd, 1);
                let _ = dup2(slave_fd, 2);
                if slave_fd > 2 {
                    let _ = close(slave_fd);
                }
                if let Some(ref c) = cwd_c {
                    let _ = chdir(c.as_ptr());
                }
                execvp(prog_c.as_ptr(), argv_ptrs.as_ptr());
                _exit(127);
            }
        }

        unsafe {
            let _ = close(slave_fd);
        }

        let closed = Arc::new(AtomicBool::new(false));
        let closed_reader = Arc::clone(&closed);
        let reader_thread = thread::Builder::new()
            .name("vard-local-pty-read".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; LOCAL_PTY_READ_CHUNK_BYTES];
                loop {
                    let n =
                        unsafe { read(master_fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
                    if n <= 0 {
                        break;
                    }
                    if tx_pty_output
                        .blocking_send(Bytes::copy_from_slice(&buf[..n as usize]))
                        .is_err()
                    {
                        break;
                    }
                    if closed_reader.load(Ordering::Acquire) {
                        break;
                    }
                }
            })
            .map_err(|err| SshError::LocalPty(format!("无法启动本地终端读取线程: {err}")))?;

        let closed_writer = Arc::clone(&closed);
        let writer_thread = thread::Builder::new()
            .name("vard-local-pty-write".to_owned())
            .spawn(move || {
                while let Some(msg) = rx_pty_input.blocking_recv() {
                    if closed_writer.load(Ordering::Acquire) {
                        break;
                    }
                    match msg {
                        PtyOutbound::Bytes(bytes) => {
                            let mut offset = 0usize;
                            while offset < bytes.len() {
                                let n = unsafe {
                                    write(
                                        master_fd,
                                        bytes[offset..].as_ptr().cast::<c_void>(),
                                        bytes.len() - offset,
                                    )
                                };
                                if n <= 0 {
                                    return;
                                }
                                offset += n as usize;
                            }
                        }
                        PtyOutbound::Resize { cols, rows, .. } => {
                            let ws = Winsize {
                                ws_row: rows.max(1),
                                ws_col: cols.max(1),
                                ws_xpixel: 0,
                                ws_ypixel: 0,
                            };
                            unsafe {
                                let _ = ioctl(master_fd, TIOCSWINSZ, &ws);
                            }
                        }
                        PtyOutbound::Signal(PtySignal::Int) => {
                            let ctrl_c = [0x03u8];
                            unsafe {
                                let _ = write(master_fd, ctrl_c.as_ptr().cast::<c_void>(), 1);
                            }
                        }
                        PtyOutbound::Signal(PtySignal::Term) => {
                            unsafe {
                                let _ = kill(pid, SIGTERM);
                            }
                            break;
                        }
                        PtyOutbound::Signal(PtySignal::Kill) => {
                            unsafe {
                                let _ = kill(pid, SIGKILL);
                            }
                            break;
                        }
                        PtyOutbound::Signal(_) => {}
                    }
                }
            })
            .map_err(|err| SshError::LocalPty(format!("无法启动本地终端写入线程: {err}")))?;

        Ok((
            PlatformLocalPty {
                master_fd,
                child_pid: pid,
                closed,
                tx_wake_writer: Some(tx_wake_writer),
                reader_thread: Some(reader_thread),
                writer_thread: Some(writer_thread),
            },
            program,
        ))
    }
}

use platform::{PlatformLocalPty, spawn_platform_pty};
