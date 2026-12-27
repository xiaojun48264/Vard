use super::Target;
use crossbeam_channel::{Receiver, TryRecvError, bounded};
use parking_lot::Mutex;
use rune::Waker;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use vault_core::{
    SecretString, VaultData,
    sync::{self, Conflict, RemoteBlob, Resolution, SyncTransport},
};

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct Request {
    pub target: Target,
    pub password: SecretString,
    pub test: bool,
    pub choices: Vec<Resolution>,
}

pub enum Outcome {
    Applied,
    Tested(bool),
    Conflicts(Vec<Conflict>),
    Synced(Box<VaultData>),
}
pub type Reply = Result<Outcome, String>;

struct Cancellable {
    inner: Box<dyn SyncTransport>,
    cancelled: Arc<AtomicBool>,
}
impl SyncTransport for Cancellable {
    fn pull(&mut self) -> Result<Option<RemoteBlob>, String> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err("同步已取消".into());
        }
        self.inner.pull()
    }
    fn push(&mut self, revision: Option<&str>, bytes: &[u8]) -> Result<(), String> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err("同步已取消".into());
        }
        self.inner.push(revision, bytes)
    }
}

fn execute(request: Request, mut data: Option<VaultData>, cancelled: Arc<AtomicBool>) -> Reply {
    let mut transport = Cancellable {
        inner: request.target.open()?,
        cancelled,
    };
    if request.test {
        return Ok(Outcome::Tested(transport.pull()?.is_some()));
    }
    let mut data = data.take().ok_or("请先解锁凭据库")?;
    let conflicts = sync::synchronize(
        &mut data,
        &request.password,
        &mut transport,
        now(),
        &request.choices,
    )?;
    if conflicts.is_empty() {
        Ok(Outcome::Synced(Box::new(data)))
    } else {
        Ok(Outcome::Conflicts(conflicts))
    }
}

pub(crate) struct Worker {
    waker: Arc<Mutex<Option<Waker>>>,
    pending: Option<(Receiver<Reply>, Arc<AtomicBool>)>,
}
impl Worker {
    pub fn new(waker: Arc<Mutex<Option<Waker>>>) -> Self {
        Self {
            waker,
            pending: None,
        }
    }
    pub fn start(&mut self, request: Request, data: Option<VaultData>) -> Result<(), String> {
        if self.pending.is_some() {
            return Err("上次同步尚未结束，请稍后重试".into());
        }
        let (tx, rx) = bounded(1);
        let waker = self.waker.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = cancelled.clone();
        std::thread::Builder::new()
            .name("vard-vault-sync".into())
            .spawn(move || {
                let result = execute(request, data, stop);
                let _ = tx.try_send(result);
                if let Some(wake) = waker.lock().as_ref() {
                    wake();
                }
            })
            .map_err(|_| "无法启动同步任务")?;
        self.pending = Some((rx, cancelled));
        Ok(())
    }
    pub fn cancel(&self) {
        if let Some((_, flag)) = &self.pending {
            flag.store(true, Ordering::Release);
        }
    }
    pub fn poll(&mut self) -> Option<Reply> {
        let (rx, cancelled) = self.pending.as_ref()?;
        let reply = match rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return None,
            Err(_) => Err("同步任务意外结束".into()),
        };
        let stale = cancelled.load(Ordering::Acquire);
        self.pending = None;
        Some(if stale {
            Err("本机数据已更改，请重新同步".into())
        } else {
            reply
        })
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel();
    }
}
