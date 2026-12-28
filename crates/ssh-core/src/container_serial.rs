//! Bounded adapters for adjacent terminal transports.
//!
//! Container sessions intentionally use the same native PTY implementation as the local shell.
//! This keeps `docker exec -it` and `kubectl exec -it` inside the existing VT Worker contract,
//! `.cast` tap, Danger Guard, and Pane teardown path without adding a Tier-2 crate.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use bytes::Bytes;
use tokio::sync::mpsc;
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
        }
    }

    fn validate(&self) -> Result<(), SshError> {
        if self.target.trim().is_empty() {
            return Err(SshError::LocalPty("容器名称不能为空".to_owned()));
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
            if value.trim().is_empty() || value.contains('\0') {
                return Err(SshError::LocalPty("容器参数无效".to_owned()));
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
    let mut args = vec!["exec".to_owned(), "-it".to_owned()];
    match config.kind {
        ContainerExecKind::Docker => {
            args.push(config.target.clone());
        }
        ContainerExecKind::Kubernetes => {
            if let Some(namespace) = &config.namespace {
                args.extend(["--namespace".to_owned(), namespace.clone()]);
            }
            args.push(config.target.clone());
            if let Some(container) = &config.container {
                args.extend(["--container".to_owned(), container.clone()]);
            }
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
        let reader = OpenOptions::new().read(true).open(&config.port_name)?;
        let writer = reader.try_clone()?;
        Self::spawn_io(reader, writer, config.port_name.display().to_string())
    }

    pub fn spawn_io<R, W>(
        mut reader: R,
        mut writer: W,
        label: String,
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
                        Ok(0) => break,
                        Ok(size) => {
                            if tx_out
                                .blocking_send(Bytes::copy_from_slice(&buffer[..size]))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|err| SshError::LocalPty(format!("无法启动串口读取线程: {err}")))?;
        let writer_stop = Arc::clone(&stop);
        let writer_thread = thread::Builder::new()
            .name("vard-serial-write".to_owned())
            .spawn(move || {
                while let Some(message) = rx_in.blocking_recv() {
                    if writer_stop.load(Ordering::Acquire) {
                        break;
                    }
                    if let PtyOutbound::Bytes(bytes) = message
                        && writer.write_all(&bytes).is_err()
                    {
                        break;
                    }
                    if writer.flush().is_err() {
                        break;
                    }
                }
            })
            .map_err(|err| SshError::LocalPty(format!("无法启动串口写入线程: {err}")))?;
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
            let _ = thread::Builder::new()
                .name("vard-serial-reaper".to_owned())
                .spawn(move || {
                    threads.stop.store(true, Ordering::Release);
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
