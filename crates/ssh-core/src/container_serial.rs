//! Bounded adapters for adjacent terminal transports.
//!
//! Container sessions intentionally use the same native PTY implementation as the local shell.
//! This keeps `docker exec -it` and `kubectl exec -it` inside the existing VT Worker contract,
//! `.cast` tap, Danger Guard, and Pane teardown path without adding a Tier-2 crate.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use app_kernel::Environment;
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};
use vt_core::{PTY_OUTPUT_CHANNEL_CAPACITY, PtyOutbound};

use crate::error::SshError;
use crate::local_pty::{LocalShellConfig, LocalShellPty};

const STREAM_CHUNK_BYTES: usize = 16 * 1024;

/// Selects the CLI used for a container exec **Channel**.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainerExecKind {
    Docker,
    Kubernetes,
}

/// Validated metadata for an interactive container exec session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerExecConfig {
    pub kind: ContainerExecKind,
    pub target: String,
    pub command: Vec<String>,
    pub namespace: Option<String>,
    pub container: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub environment: Environment,
}

impl ContainerExecConfig {
    pub fn docker(target: impl Into<String>, command: Vec<String>) -> Self {
        Self {
            kind: ContainerExecKind::Docker,
            target: target.into(),
            command,
            namespace: None,
            container: None,
            cols: 80,
            rows: 24,
            environment: Environment::Dev,
        }
    }

    pub fn kubernetes(target: impl Into<String>, command: Vec<String>) -> Self {
        Self {
            kind: ContainerExecKind::Kubernetes,
            target: target.into(),
            command,
            namespace: None,
            container: None,
            cols: 80,
            rows: 24,
            environment: Environment::Dev,
        }
    }

    fn validate(&self) -> Result<(), SshError> {
        let target = self.target.trim();
        if target.is_empty() || target.starts_with('-') || target.chars().any(char::is_control) {
            return Err(SshError::LocalPty(
                "容器或 Pod 名称无效（不能为空、不能以 '-' 开头或包含控制字符）".to_owned(),
            ));
        }
        if self.command.is_empty() || self.command.iter().any(|arg| arg.contains('\0')) {
            return Err(SshError::LocalPty(
                "容器命令不能为空或包含无效字符".to_owned(),
            ));
        }
        for value in [self.namespace.as_deref(), self.container.as_deref()]
            .into_iter()
            .flatten()
        {
            let trimmed = value.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || trimmed.chars().any(char::is_control)
            {
                return Err(SshError::LocalPty(
                    "容器参数无效（不能为空、不能以 '-' 开头或包含控制字符）".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Builds an interactive CLI invocation. Every argument remains a separate process argument.
pub fn build_container_command(
    config: &ContainerExecConfig,
) -> Result<(String, Vec<String>), SshError> {
    config.validate()?;
    let target = config.target.trim().to_owned();
    let mut args = vec!["exec".to_owned(), "-it".to_owned()];
    match config.kind {
        ContainerExecKind::Docker => {
            args.push(target);
        }
        ContainerExecKind::Kubernetes => {
            if let Some(namespace) = &config.namespace {
                args.extend(["--namespace".to_owned(), namespace.trim().to_owned()]);
            }
            args.push(target);
            if let Some(container) = &config.container {
                args.extend(["--container".to_owned(), container.trim().to_owned()]);
            }
            args.push("--".to_owned());
        }
    }
    args.extend(config.command.iter().cloned());
    Ok((
        match config.kind {
            ContainerExecKind::Docker => "docker".to_owned(),
            ContainerExecKind::Kubernetes => "kubectl".to_owned(),
        },
        args,
    ))
}

/// Interactive container process using the exact local PTY bounded I/O contract.
pub struct ContainerExecPty {
    inner: Option<LocalShellPty>,
    label: String,
}

impl ContainerExecPty {
    pub fn spawn(
        config: ContainerExecConfig,
    ) -> Result<(Self, mpsc::Receiver<Bytes>, mpsc::Sender<PtyOutbound>), SshError> {
        let (program, args) = build_container_command(&config)?;
        Self::spawn_process(program, args, config.cols, config.rows)
    }

    /// Real child-process seam used by integration tests and by alternate container runtimes.
    /// The process still uses the same ConPTY/openpty implementation and bounded channels.
    pub fn spawn_process(
        program: String,
        args: Vec<String>,
        cols: u16,
        rows: u16,
    ) -> Result<(Self, mpsc::Receiver<Bytes>, mpsc::Sender<PtyOutbound>), SshError> {
        let (inner, rx, tx) = LocalShellPty::spawn(LocalShellConfig {
            shell_program: Some(program),
            args,
            cols,
            rows,
            cwd: None,
        })?;
        Ok((
            Self {
                inner: Some(inner),
                label: "容器终端".to_owned(),
            },
            rx,
            tx,
        ))
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn join(mut self) {
        if let Some(inner) = self.inner.take() {
            inner.join();
        }
    }
}

impl Drop for ContainerExecPty {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let _ = thread::Builder::new()
                .name("vard-container-exec-reaper".to_owned())
                .spawn(move || inner.join());
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialDataBits {
    Five = 5,
    Six = 6,
    Seven = 7,
    Eight = 8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialParity {
    None,
    Odd,
    Even,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialStopBits {
    One,
    Two,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialFlowControl {
    None,
    Software,
    Hardware,
}

/// Local serial console settings. Application of OS-specific termios/DCB flags lives in the
/// background adapter, so the Rune UI only carries this serializable value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerialConfig {
    pub port_name: PathBuf,
    pub baud_rate: u32,
    pub data_bits: SerialDataBits,
    pub parity: SerialParity,
    pub stop_bits: SerialStopBits,
    pub flow_control: SerialFlowControl,
    pub environment: Environment,
}

impl SerialConfig {
    pub fn validate(&self) -> Result<(), SshError> {
        if self.port_name.as_os_str().is_empty() || self.baud_rate == 0 {
            return Err(SshError::LocalPty("串口名称和波特率不能为空".to_owned()));
        }
        Ok(())
    }
}

struct SerialThreads {
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<()>>,
}

/// Bounded local serial byte-stream adapter. The reader and writer always run off the UI thread.
pub struct SerialConsole {
    threads: Option<SerialThreads>,
    label: String,
}

impl SerialConsole {
    pub fn spawn(
        config: SerialConfig,
    ) -> Result<(Self, mpsc::Receiver<Bytes>, mpsc::Sender<PtyOutbound>), SshError> {
        config.validate()?;
        let path = serial_port_open_path(&config.port_name);
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOCTTY);
        }
        let reader = options.open(&path)?;
        configure_serial_port(&reader, &config)?;
        let writer = reader.try_clone()?;
        Self::spawn_io_inner(
            reader,
            writer,
            config.port_name.display().to_string(),
            false,
        )
    }

    pub fn spawn_io<R, W>(
        reader: R,
        writer: W,
        label: String,
    ) -> Result<(Self, mpsc::Receiver<Bytes>, mpsc::Sender<PtyOutbound>), SshError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        Self::spawn_io_inner(reader, writer, label, true)
    }

    fn spawn_io_inner<R, W>(
        mut reader: R,
        mut writer: W,
        label: String,
        zero_read_is_eof: bool,
    ) -> Result<(Self, mpsc::Receiver<Bytes>, mpsc::Sender<PtyOutbound>), SshError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let (tx_out, rx_out) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let (tx_in, mut rx_in) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let stop = Arc::new(AtomicBool::new(false));
        let reader_stop = Arc::clone(&stop);
        let reader_thread = thread::Builder::new()
            .name("vard-serial-read".to_owned())
            .spawn(move || {
                let mut buffer = vec![0; STREAM_CHUNK_BYTES];
                while !reader_stop.load(Ordering::Acquire) {
                    match reader.read(&mut buffer) {
                        Ok(0) if zero_read_is_eof => break,
                        Ok(0) => continue,
                        Ok(size) => {
                            if !try_send_bounded_backpressure(
                                &tx_out,
                                Bytes::copy_from_slice(&buffer[..size]),
                                &reader_stop,
                            ) {
                                break;
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })
            .map_err(|err| {
                SshError::LocalPty(format!("无法启动串口读取线程：{}", zh_io_error(&err)))
            })?;
        let writer_stop = Arc::clone(&stop);
        let writer_thread = match thread::Builder::new()
            .name("vard-serial-write".to_owned())
            .spawn(move || {
                loop {
                    if writer_stop.load(Ordering::Acquire) {
                        break;
                    }
                    match rx_in.try_recv() {
                        Ok(PtyOutbound::Bytes(bytes)) => {
                            if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(TryRecvError::Empty) => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(TryRecvError::Disconnected) => break,
                    }
                }
            }) {
            Ok(thread) => thread,
            Err(err) => {
                stop.store(true, Ordering::Release);
                let _ = reader_thread.join();
                return Err(SshError::LocalPty(format!(
                    "无法启动串口写入线程：{}",
                    zh_io_error(&err)
                )));
            }
        };
        Ok((
            Self {
                threads: Some(SerialThreads {
                    stop,
                    reader: Some(reader_thread),
                    writer: Some(writer_thread),
                }),
                label,
            },
            rx_out,
            tx_in,
        ))
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn join(mut self) {
        if let Some(mut threads) = self.threads.take() {
            threads.stop.store(true, Ordering::Release);
            if let Some(thread) = threads.writer.take() {
                let _ = thread.join();
            }
            if let Some(thread) = threads.reader.take() {
                let _ = thread.join();
            }
        }
    }
}

impl Drop for SerialConsole {
    fn drop(&mut self) {
        if let Some(threads) = self.threads.take() {
            threads.stop.store(true, Ordering::Release);
            let _ = thread::Builder::new()
                .name("vard-serial-reaper".to_owned())
                .spawn(move || {
                    if let Some(thread) = threads.writer {
                        let _ = thread.join();
                    }
                    if let Some(thread) = threads.reader {
                        let _ = thread.join();
                    }
                });
        }
    }
}

/// Pushes async output into the bounded `64 x 16 KiB` channel without `blocking_send`.
///
/// The dedicated OS reader thread pauses while the bounded queue is full (applying backpressure
/// to the serial port instead of growing memory or blocking the UI thread) and exits promptly
/// when the console is stopping or the consumer drops the receiver.
fn try_send_bounded_backpressure(
    tx: &mpsc::Sender<Bytes>,
    mut chunk: Bytes,
    stop: &AtomicBool,
) -> bool {
    loop {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        match tx.try_send(chunk) {
            Ok(()) => return true,
            Err(TrySendError::Full(returned)) => {
                chunk = returned;
                thread::sleep(Duration::from_millis(1));
            }
            Err(TrySendError::Closed(_)) => return false,
        }
    }
}

fn serial_port_open_path(port: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = port.to_string_lossy();
        let upper = raw.to_ascii_uppercase();
        let is_bare_com = upper
            .strip_prefix("COM")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()));
        if is_bare_com && !raw.starts_with(r"\\.\") {
            return PathBuf::from(format!(r"\\.\{raw}"));
        }
    }
    port.to_path_buf()
}

#[cfg(windows)]
fn configure_serial_port(file: &File, config: &SerialConfig) -> Result<(), SshError> {
    serial_platform::apply(file, config)
}

#[cfg(unix)]
fn configure_serial_port(file: &File, config: &SerialConfig) -> Result<(), SshError> {
    serial_platform::apply(file, config)
}

#[cfg(not(any(windows, unix)))]
fn configure_serial_port(_file: &File, _config: &SerialConfig) -> Result<(), SshError> {
    Err(SshError::LocalPty("当前平台不支持本地串口配置".to_owned()))
}

#[cfg(windows)]
mod serial_platform {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Devices::Communication::{
        COMMTIMEOUTS, DCB, EVENPARITY, GetCommState, NOPARITY, ODDPARITY, ONESTOPBIT, SetCommState,
        SetCommTimeouts, TWOSTOPBITS,
    };

    use super::*;

    const F_BINARY: u32 = 1 << 0;
    const F_PARITY: u32 = 1 << 1;
    const F_OUTX_CTS_FLOW: u32 = 1 << 2;
    const F_DTR_MASK: u32 = 0b11 << 4;
    const F_DTR_ENABLE: u32 = 0b01 << 4;
    const F_OUT_X: u32 = 1 << 8;
    const F_IN_X: u32 = 1 << 9;
    const F_RTS_MASK: u32 = 0b11 << 12;
    const F_RTS_ENABLE: u32 = 0b01 << 12;
    const F_RTS_HANDSHAKE: u32 = 0b10 << 12;

    pub(super) fn apply(file: &File, config: &SerialConfig) -> Result<(), SshError> {
        let handle = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        // SAFETY: `DCB` is a plain Win32 C struct whose all-zero representation is valid, and
        // `DCBlength` is initialized before calling `GetCommState` as required by Win32.
        let mut dcb = unsafe { std::mem::zeroed::<DCB>() };
        dcb.DCBlength = std::mem::size_of::<DCB>() as u32;
        // SAFETY: `handle` is borrowed from an open `File` for the duration of this call, and
        // `&mut dcb` points to an initialized `DCB` with `DCBlength` set.
        if unsafe { GetCommState(handle, &mut dcb) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        fill_dcb(&mut dcb, config);
        // SAFETY: `handle` is valid and `dcb` was populated by `GetCommState` + `fill_dcb`.
        if unsafe { SetCommState(handle, &dcb) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let timeouts = COMMTIMEOUTS {
            ReadIntervalTimeout: u32::MAX,
            ReadTotalTimeoutMultiplier: 0,
            ReadTotalTimeoutConstant: 100,
            WriteTotalTimeoutMultiplier: 0,
            WriteTotalTimeoutConstant: 1000,
        };
        // SAFETY: `handle` is valid and `&timeouts` points to an initialized `COMMTIMEOUTS`.
        if unsafe { SetCommTimeouts(handle, &timeouts) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    pub(super) fn fill_dcb(dcb: &mut DCB, config: &SerialConfig) {
        dcb.DCBlength = std::mem::size_of::<DCB>() as u32;
        dcb.BaudRate = config.baud_rate;
        dcb.ByteSize = config.data_bits as u8;
        dcb.Parity = match config.parity {
            SerialParity::None => NOPARITY,
            SerialParity::Odd => ODDPARITY,
            SerialParity::Even => EVENPARITY,
        };
        dcb.StopBits = match config.stop_bits {
            SerialStopBits::One => ONESTOPBIT,
            SerialStopBits::Two => TWOSTOPBITS,
        };
        let mut flags = dcb._bitfield;
        flags &=
            !(F_BINARY | F_PARITY | F_OUTX_CTS_FLOW | F_DTR_MASK | F_OUT_X | F_IN_X | F_RTS_MASK);
        flags |= F_BINARY | F_DTR_ENABLE;
        if config.parity != SerialParity::None {
            flags |= F_PARITY;
        }
        match config.flow_control {
            SerialFlowControl::None => {
                flags |= F_RTS_ENABLE;
            }
            SerialFlowControl::Software => {
                flags |= F_OUT_X | F_IN_X | F_RTS_ENABLE;
                dcb.XonLim = 2048;
                dcb.XoffLim = 512;
                dcb.XonChar = 0x11;
                dcb.XoffChar = 0x13;
            }
            SerialFlowControl::Hardware => {
                flags |= F_OUTX_CTS_FLOW | F_RTS_HANDSHAKE;
            }
        }
        dcb._bitfield = flags;
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn config(
            parity: SerialParity,
            stop_bits: SerialStopBits,
            flow: SerialFlowControl,
        ) -> SerialConfig {
            SerialConfig {
                port_name: PathBuf::from(r"\\.\COM1"),
                baud_rate: 115_200,
                data_bits: SerialDataBits::Eight,
                parity,
                stop_bits,
                flow_control: flow,
                environment: Environment::Dev,
            }
        }

        #[test]
        fn dcb_mapping_applies_8n1_and_hardware_flow() {
            // SAFETY: `DCB` is a plain Win32 C struct whose zeroed representation is valid.
            let mut dcb = unsafe { std::mem::zeroed::<DCB>() };
            fill_dcb(
                &mut dcb,
                &config(
                    SerialParity::None,
                    SerialStopBits::One,
                    SerialFlowControl::Hardware,
                ),
            );
            assert_eq!(dcb.DCBlength, std::mem::size_of::<DCB>() as u32);
            assert_eq!(dcb.BaudRate, 115_200);
            assert_eq!(dcb.ByteSize, 8);
            assert_eq!(dcb.Parity, NOPARITY);
            assert_eq!(dcb.StopBits, ONESTOPBIT);
            assert_ne!(dcb._bitfield & F_BINARY, 0);
            assert_eq!(dcb._bitfield & F_PARITY, 0);
            assert_ne!(dcb._bitfield & F_OUTX_CTS_FLOW, 0);
            assert_eq!(dcb._bitfield & F_RTS_MASK, F_RTS_HANDSHAKE);
            assert_eq!(dcb._bitfield & (F_OUT_X | F_IN_X), 0);
        }

        #[test]
        fn dcb_mapping_applies_even_parity_two_stop_and_software_flow() {
            // SAFETY: `DCB` is a plain Win32 C struct whose zeroed representation is valid.
            let mut dcb = unsafe { std::mem::zeroed::<DCB>() };
            fill_dcb(
                &mut dcb,
                &config(
                    SerialParity::Even,
                    SerialStopBits::Two,
                    SerialFlowControl::Software,
                ),
            );
            assert_eq!(dcb.Parity, EVENPARITY);
            assert_eq!(dcb.StopBits, TWOSTOPBITS);
            assert_ne!(dcb._bitfield & F_PARITY, 0);
            assert_ne!(dcb._bitfield & F_OUT_X, 0);
            assert_ne!(dcb._bitfield & F_IN_X, 0);
            assert_eq!(dcb.XonChar, 0x11);
            assert_eq!(dcb.XoffChar, 0x13);
            assert_eq!(dcb._bitfield & F_RTS_MASK, F_RTS_ENABLE);
        }
    }
}

#[cfg(unix)]
mod serial_platform {
    use std::os::unix::io::AsRawFd;

    use super::*;

    fn baud_constant(rate: u32) -> Result<libc::speed_t, SshError> {
        Ok(match rate {
            110 => libc::B110,
            300 => libc::B300,
            600 => libc::B600,
            1200 => libc::B1200,
            2400 => libc::B2400,
            4800 => libc::B4800,
            9600 => libc::B9600,
            19200 => libc::B19200,
            38400 => libc::B38400,
            57600 => libc::B57600,
            115200 => libc::B115200,
            other => {
                return Err(SshError::LocalPty(format!("不支持的串口波特率：{other}")));
            }
        })
    }

    pub(super) fn apply(file: &File, config: &SerialConfig) -> Result<(), SshError> {
        let fd = file.as_raw_fd();
        let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is borrowed from an open `File` and `termios.as_mut_ptr()` is valid for write.
        if unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `tcgetattr` succeeded above and initialized the entire `libc::termios` struct.
        let mut termios = unsafe { termios.assume_init() };
        termios.c_iflag &= !(libc::IGNBRK
            | libc::BRKINT
            | libc::PARMRK
            | libc::ISTRIP
            | libc::INLCR
            | libc::IGNCR
            | libc::ICRNL
            | libc::IXON
            | libc::IXOFF
            | libc::IXANY);
        termios.c_oflag &= !libc::OPOST;
        termios.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN);
        termios.c_cflag &= !(libc::CSIZE | libc::PARENB | libc::PARODD | libc::CSTOPB);
        termios.c_cflag |= libc::CLOCAL | libc::CREAD;
        termios.c_cflag |= match config.data_bits {
            SerialDataBits::Five => libc::CS5,
            SerialDataBits::Six => libc::CS6,
            SerialDataBits::Seven => libc::CS7,
            SerialDataBits::Eight => libc::CS8,
        };
        if config.parity != SerialParity::None {
            termios.c_cflag |= libc::PARENB;
            if config.parity == SerialParity::Odd {
                termios.c_cflag |= libc::PARODD;
            }
        }
        if config.stop_bits == SerialStopBits::Two {
            termios.c_cflag |= libc::CSTOPB;
        }
        match config.flow_control {
            SerialFlowControl::None => {}
            SerialFlowControl::Software => {
                termios.c_iflag |= libc::IXON | libc::IXOFF | libc::IXANY;
            }
            SerialFlowControl::Hardware => {
                #[cfg(any(
                    target_os = "linux",
                    target_os = "android",
                    target_os = "freebsd",
                    target_os = "netbsd",
                    target_os = "openbsd",
                    target_os = "dragonfly"
                ))]
                {
                    termios.c_cflag |= libc::CRTSCTS;
                }
                #[cfg(target_os = "macos")]
                {
                    termios.c_cflag |= libc::CCTS_OFLOW | libc::CRTS_IFLOW;
                }
            }
        }
        termios.c_cc[libc::VTIME] = 1;
        termios.c_cc[libc::VMIN] = 0;
        let speed = baud_constant(config.baud_rate)?;
        // SAFETY: `termios` is initialized and `speed` is a valid `libc::B*` baud constant.
        if unsafe { libc::cfsetispeed(&mut termios, speed) } != 0
            || unsafe { libc::cfsetospeed(&mut termios, speed) } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `fd` is an open file descriptor and `&termios` points to an initialized struct.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &termios) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `fd` is an open file descriptor; flushing serial queues has no memory preconditions.
        let _ = unsafe { libc::tcflush(fd, libc::TCIOFLUSH) };
        Ok(())
    }
}

/// Discovered local Docker container or Kubernetes pod candidate for quick-fill selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredContainerTarget {
    pub kind: ContainerExecKind,
    pub target: String,
    pub namespace: Option<String>,
    pub container: Option<String>,
    pub detail: String,
}

const MAX_DISCOVERED_TARGETS: usize = 64;
const MAX_DISCOVERY_STDOUT_BYTES: usize = 64 * 1024;
const MAX_DISCOVERY_STDERR_BYTES: usize = 8 * 1024;
const DISCOVERY_CLI_TIMEOUT: Duration = Duration::from_secs(5);

fn read_pipe_bounded<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let _ = thread::Builder::new()
        .name("vard-cli-pipe-reader".to_owned())
        .spawn(move || {
            let mut collected = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if collected.len() < max_bytes {
                            let keep = n.min(max_bytes - collected.len());
                            collected.extend_from_slice(&buf[..keep]);
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(collected);
        });
    rx
}

fn reap_child_bounded(mut child: std::process::Child) {
    let _ = child.kill();
    // Poll briefly so normal terminated child processes are reaped inline without spawning a thread;
    // if the child is stuck in uninterruptible I/O, hand reaping off to a detached background thread
    // so discovery callers never block indefinitely.
    for _ in 0..5 {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => thread::sleep(Duration::from_millis(20)),
        }
    }
    let _ = thread::Builder::new()
        .name("vard-cli-reaper".to_owned())
        .spawn(move || {
            let _ = child.wait();
        });
}

fn zh_io_error(err: &std::io::Error) -> &'static str {
    match err.kind() {
        std::io::ErrorKind::NotFound => "未找到对应命令或设备",
        std::io::ErrorKind::PermissionDenied => "权限不足",
        std::io::ErrorKind::TimedOut => "操作超时",
        std::io::ErrorKind::InvalidInput => "参数无效",
        std::io::ErrorKind::BrokenPipe => "管道已断开",
        _ => "系统调用失败",
    }
}

fn run_bounded_cli(program: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("无法执行 `{program}`：{}", zh_io_error(&err)))?;
    let stdout_rx = child
        .stdout
        .take()
        .map(|out| read_pipe_bounded(out, MAX_DISCOVERY_STDOUT_BYTES));
    let stderr_rx = child
        .stderr
        .take()
        .map(|err| read_pipe_bounded(err, MAX_DISCOVERY_STDERR_BYTES));

    let deadline = std::time::Instant::now() + DISCOVERY_CLI_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    reap_child_bounded(child);
                    return Err(format!("`{program}` 探测超时，请检查本机服务状态。"));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                reap_child_bounded(child);
                return Err(format!("等待 `{program}` 失败：{}", zh_io_error(&err)));
            }
        }
    };

    let pipe_grace = Duration::from_millis(500);
    let stdout_bytes = stdout_rx
        .and_then(|rx| rx.recv_timeout(pipe_grace).ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_rx
        .and_then(|rx| rx.recv_timeout(pipe_grace).ok())
        .unwrap_or_default();

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(localize_cli_stderr(program, status.code(), stderr.trim()));
    }
    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

fn localize_cli_stderr(program: &str, code: Option<i32>, stderr: &str) -> String {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("forbidden") {
        format!("`{program}` 权限不足，请检查当前用户权限或集群访问授权")
    } else if lower.contains("unauthorized")
        || lower.contains("credentials")
        || lower.contains("logged in")
    {
        format!("`{program}` 认证失败或凭据已过期，请重新登录后重试")
    } else if lower.contains("cannot connect to the docker daemon")
        || lower.contains("is the docker daemon running")
        || lower.contains("connection refused")
        || lower.contains("dial tcp")
        || lower.contains("unable to connect to the server")
    {
        format!("无法连接到 `{program}` 服务，请确认守护进程或集群服务已启动")
    } else if lower.contains("no such container")
        || lower.contains("not found")
        || lower.contains("notfound")
    {
        format!("`{program}` 未找到目标容器、Pod 或命名空间")
    } else if lower.contains("timeout") || lower.contains("timed out") {
        format!("`{program}` 执行超时，请检查服务响应后重试")
    } else if lower.contains("no context") || lower.contains("kubeconfig") {
        format!("`{program}` 缺少可用的集群上下文配置，请检查 kubeconfig")
    } else {
        match code {
            Some(code) => format!("`{program}` 执行失败（退出码 {code}）"),
            None => format!("`{program}` 执行失败（进程被信号终止）"),
        }
    }
}

/// Discovers running local Docker containers off the UI thread (`docker ps`).
pub fn discover_docker_containers() -> Result<Vec<DiscoveredContainerTarget>, String> {
    let stdout = run_bounded_cli(
        "docker",
        &["ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"],
    )?;
    let mut out = Vec::new();
    for line in stdout.lines() {
        if out.len() >= MAX_DISCOVERED_TARGETS {
            break;
        }
        let mut parts = line.split('\t');
        let name = parts.next().unwrap_or("").trim();
        if name.is_empty() || name.starts_with('-') {
            continue;
        }
        let image = parts.next().unwrap_or("").trim();
        let status = parts.next().unwrap_or("").trim();
        let detail = if !image.is_empty() && !status.is_empty() {
            format!("{image} · {status}")
        } else if !image.is_empty() {
            image.to_owned()
        } else {
            status.to_owned()
        };
        out.push(DiscoveredContainerTarget {
            kind: ContainerExecKind::Docker,
            target: name.to_owned(),
            namespace: None,
            container: None,
            detail,
        });
    }
    Ok(out)
}

/// Discovers Kubernetes pods off the UI thread (`kubectl get pods`).
pub fn discover_kubernetes_pods(
    namespace: Option<&str>,
) -> Result<Vec<DiscoveredContainerTarget>, String> {
    let ns_trimmed = match namespace.map(str::trim).filter(|ns| !ns.is_empty()) {
        Some(ns)
            if ns.starts_with('-') || ns.chars().any(|c| c.is_whitespace() || c.is_control()) =>
        {
            return Err("命名空间名称包含非法字符或以 `-` 开头。".to_owned());
        }
        other => other,
    };
    let jsonpath = "jsonpath={range .items[*]}{.metadata.namespace}{\"\\t\"}{.metadata.name}{\"\\t\"}{.spec.containers[0].name}{\"\\t\"}{.status.phase}{\"\\n\"}{end}";
    let stdout = if let Some(ns) = ns_trimmed {
        run_bounded_cli(
            "kubectl",
            &["get", "pods", "--namespace", ns, "-o", jsonpath],
        )?
    } else {
        run_bounded_cli(
            "kubectl",
            &["get", "pods", "--all-namespaces", "-o", jsonpath],
        )?
    };
    let mut out = Vec::new();
    for line in stdout.lines() {
        if out.len() >= MAX_DISCOVERED_TARGETS {
            break;
        }
        let mut parts = line.split('\t');
        let ns = parts.next().unwrap_or("").trim();
        let pod = parts.next().unwrap_or("").trim();
        if pod.is_empty() || pod.starts_with('-') {
            continue;
        }
        let container = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
            .map(str::to_owned);
        let phase = parts.next().unwrap_or("").trim();
        out.push(DiscoveredContainerTarget {
            kind: ContainerExecKind::Kubernetes,
            target: pod.to_owned(),
            namespace: (!ns.is_empty()).then(|| ns.to_owned()),
            container,
            detail: if !ns.is_empty() && !phase.is_empty() {
                format!("{ns} · {phase}")
            } else {
                ns.to_owned()
            },
        });
    }
    Ok(out)
}

/// Discovers locally attached OS serial ports off the UI thread (zero blocking on Rune thread).
pub fn discover_serial_ports() -> Vec<String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Devices::Communication::GetCommPorts;
        const ERROR_MORE_DATA: u32 = 234;
        const MAX_COM_PORT_SLOTS: usize = 4096;
        let mut capacity = 64usize;
        loop {
            let mut ports = vec![0u32; capacity];
            let mut found = 0u32;
            // SAFETY: `ports.as_mut_ptr()` has capacity for `ports.len()` u32 elements and
            // `&mut found` is a valid non-null output pointer for `GetCommPorts`.
            let status =
                unsafe { GetCommPorts(ports.as_mut_ptr(), ports.len() as u32, &mut found) };
            if status == 0 {
                let count = (found as usize).min(ports.len());
                let mut numbers: Vec<u32> =
                    ports[..count].iter().copied().filter(|&n| n > 0).collect();
                numbers.sort_unstable();
                numbers.dedup();
                return numbers.into_iter().map(|n| format!("COM{n}")).collect();
            }
            if status == ERROR_MORE_DATA && capacity < MAX_COM_PORT_SLOTS {
                capacity = (capacity * 2).min(MAX_COM_PORT_SLOTS);
                continue;
            }
            return Vec::new();
        }
    }
    #[cfg(unix)]
    {
        let Ok(entries) = std::fs::read_dir("/dev") else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let matches = name.starts_with("ttyUSB")
                || name.starts_with("ttyACM")
                || name.starts_with("ttyS")
                || name.starts_with("tty.usb")
                || name.starts_with("cu.usb")
                || name.starts_with("cu.SLAB");
            if matches {
                names.push(format!("/dev/{name}"));
            }
            if names.len() >= MAX_DISCOVERED_TARGETS {
                break;
            }
        }
        names.sort();
        names
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::discover_kubernetes_pods;

    #[test]
    fn discover_kubernetes_pods_rejects_flag_or_control_namespaces() {
        assert!(discover_kubernetes_pods(Some("--all-namespaces")).is_err());
        assert!(discover_kubernetes_pods(Some("-n")).is_err());
        assert!(discover_kubernetes_pods(Some("prod\nfoo")).is_err());
        assert!(discover_kubernetes_pods(Some("prod foo")).is_err());
    }
}
