use super::{CHANGED, INVALID, MAX_SYNC_BYTES, RemoteBlob, SyncTransport};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

/// Local peer writers lock a stable sibling across revision check and atomic rename.
/// External folder replication services still need their own conflict handling.
pub struct FolderTransport(PathBuf);

impl FolderTransport {
    pub fn new(directory: impl AsRef<Path>) -> Result<Self, String> {
        let directory = directory.as_ref();
        if !directory.is_absolute() || !directory.is_dir() {
            return Err("请选择有效的同步文件夹绝对路径".into());
        }
        Ok(Self(directory.to_owned()))
    }
}

impl SyncTransport for FolderTransport {
    fn pull(&mut self) -> Result<Option<RemoteBlob>, String> {
        let path = self.0.join("vault.vard.sync");
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Ok(m) if m.is_file() && m.len() <= MAX_SYNC_BYTES as u64 => (),
            _ => return Err(INVALID.into()),
        }
        let mut bytes = Vec::new();
        File::open(path)
            .and_then(|f| f.take(MAX_SYNC_BYTES as u64 + 1).read_to_end(&mut bytes))
            .map_err(|_| "同步文件读取失败")?;
        if bytes.len() > MAX_SYNC_BYTES {
            return Err(INVALID.into());
        }
        use base64::Engine;
        let revision = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&bytes));
        Ok(Some(RemoteBlob { bytes, revision }))
    }
    fn push(&mut self, expected: Option<&str>, encrypted: &[u8]) -> Result<(), String> {
        if encrypted.len() > MAX_SYNC_BYTES {
            return Err(INVALID.into());
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.0.join(".vault.vard.sync.lock"))
            .map_err(|_| "无法锁定同步文件夹")?;
        lock.try_lock().map_err(|_| CHANGED)?;
        if self.pull()?.as_ref().map(|blob| blob.revision.as_str()) != expected {
            return Err(CHANGED.into());
        }
        crate::atomic_write_private(&self.0.join("vault.vard.sync"), encrypted)
            .map_err(|_| "同步文件写入失败".into())
    }
}
