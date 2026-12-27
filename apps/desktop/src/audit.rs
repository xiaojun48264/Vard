//! Serial local audit writer. Append, query, recording discovery, and export share FIFO
//! ordering, so an immediate export includes the decision that just returned to the UI.
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};

use app_kernel::{
    Environment,
    audit::{AuditFilter, AuditKind, AuditRow},
};
use crossbeam_channel::{Receiver, Sender, bounded};
use parking_lot::Mutex;
use rune::Waker;

pub(crate) const PAGE_SIZE: usize = 50;
const MAX_RECORDING_LIST: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Json,
    Csv,
}

impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingEntry {
    pub path: PathBuf,
    pub file_name: String,
    pub size_bytes: u64,
    pub modified_secs: u64,
}

pub(crate) enum Request {
    Page(AuditFilter, usize),
    Export(AuditFilter, PathBuf, Format),
    ListRecordings(PathBuf),
}

pub(crate) enum Reply {
    Page(Vec<AuditRow>, usize),
    Exported(usize),
    Recordings(Vec<RecordingEntry>),
}

pub(crate) type Response = Result<Reply, &'static str>;

enum Job {
    Append(AuditRow),
    Query(Request, Sender<Response>),
}

#[derive(Clone)]
pub(crate) struct AuditLog {
    jobs: Sender<Job>,
    failed: Arc<AtomicBool>,
    wake: Arc<Mutex<Option<Waker>>>,
}

impl AuditLog {
    pub fn new(path: Option<PathBuf>, wake: Arc<Mutex<Option<Waker>>>) -> Self {
        let (jobs, rx) = bounded(1024);
        let log = Self {
            jobs,
            failed: Arc::default(),
            wake: wake.clone(),
        };
        let failed = log.failed.clone();
        let result = std::thread::Builder::new()
            .name("audit-log".into())
            .spawn(move || {
                // Ephemeral workspaces and headless scenes must never use the user's real log.
                let mut memory = Vec::new();
                for job in rx {
                    match job {
                        Job::Append(row) => {
                            if let Some(path) = &path {
                                if append(path, &row).is_err() {
                                    failed.store(true, Ordering::Release);
                                }
                            } else {
                                if memory.len() == 4096 {
                                    memory.remove(0);
                                }
                                memory.push(row);
                            }
                            continue;
                        }
                        Job::Query(request, reply) => {
                            if reply.is_full() {
                                continue;
                            }
                            let source = Source {
                                path: path.as_deref(),
                                memory: &memory,
                            };
                            let response = match request {
                                Request::Page(filter, page) => source
                                    .page(&filter, page)
                                    .map_err(|_| "无法读取审计日志，请检查文件格式和访问权限"),
                                Request::Export(filter, to, format) => source
                                    .export(&filter, &to, format)
                                    .map_err(|_| "无法导出审计日志，请检查文件名和写入权限"),
                                Request::ListRecordings(dir) => {
                                    Ok(Reply::Recordings(list_cast_recordings(&dir)))
                                }
                            };
                            let _ = reply.try_send(response);
                        }
                    }
                    if let Some(wake) = wake.lock().clone() {
                        wake();
                    }
                }
            });
        if result.is_err() {
            log.failed.store(true, Ordering::Release);
        }
        log
    }

    pub fn record(&self, alias: &str, env: Environment, kind: AuditKind) {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.record_at(timestamp, alias, env, kind);
    }

    pub fn record_at(&self, timestamp: u64, alias: &str, env: Environment, kind: AuditKind) {
        if self
            .jobs
            .try_send(Job::Append(AuditRow::new(timestamp, alias, env, kind)))
            .is_err()
        {
            self.failed.store(true, Ordering::Release);
        }
    }

    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn waker(&self) -> impl Fn() + Send + 'static {
        let wake = self.wake.clone();
        move || {
            if let Some(wake) = wake.lock().clone() {
                wake();
            }
        }
    }

    pub fn request(&self, request: Request) -> Result<Receiver<Response>, &'static str> {
        let (tx, rx) = bounded(1);
        self.jobs
            .try_send(Job::Query(request, tx))
            .map_err(|_| "日志队列繁忙，请重试")?;
        Ok(rx)
    }
}

fn list_cast_recordings(dir: &Path) -> Vec<RecordingEntry> {
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for entry in read_dir.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cast"))
        {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let file_name = entry.file_name().to_string_lossy().into_owned();
        entries.push(RecordingEntry {
            path,
            file_name,
            size_bytes: meta.len(),
            modified_secs,
        });
    }
    entries.sort_by(|a, b| {
        b.modified_secs
            .cmp(&a.modified_secs)
            .then_with(|| a.file_name.cmp(&b.file_name))
    });
    entries.truncate(MAX_RECORDING_LIST);
    entries
}

fn append(path: &Path, row: &AuditRow) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut data = serde_json::to_vec(row)?;
    data.push(b'\n');
    options.open(path)?.write_all(&data)
}

struct Source<'a> {
    path: Option<&'a Path>,
    memory: &'a [AuditRow],
}

impl Source<'_> {
    fn scan(
        &self,
        filter: &AuditFilter,
        mut visit: impl FnMut(AuditRow) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(path) = self.path {
            let file = match File::open(path) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            };
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let row: AuditRow = serde_json::from_str(&line)?;
                if filter.matches(&row) {
                    visit(row)?;
                }
            }
        } else {
            for row in self.memory.iter().filter(|r| filter.matches(r)) {
                visit(row.clone())?;
            }
        }
        Ok(())
    }

    fn page(&self, filter: &AuditFilter, page: usize) -> io::Result<Reply> {
        let mut total: usize = 0;
        self.scan(filter, |_| {
            total += 1;
            Ok(())
        })?;
        let end = total.saturating_sub(page.saturating_mul(PAGE_SIZE));
        let range = end.saturating_sub(PAGE_SIZE)..end;
        let mut rows = Vec::with_capacity(PAGE_SIZE);
        let mut index = 0;
        self.scan(filter, |row| {
            if range.contains(&index) {
                rows.push(row);
            }
            index += 1;
            Ok(())
        })?;
        rows.reverse();
        Ok(Reply::Page(rows, total))
    }

    fn export(&self, filter: &AuditFilter, path: &Path, format: Format) -> io::Result<Reply> {
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(format.extension()))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        let mut out = BufWriter::new(&mut tmp);
        match format {
            Format::Json => write!(out, "[")?,
            Format::Csv => write!(out, "timestamp,host,environment,kind,summary\r\n")?,
        }
        let mut count = 0;
        self.scan(filter, |row| {
            match format {
                Format::Json => {
                    if count > 0 {
                        write!(out, ",")?;
                    }
                    serde_json::to_writer(&mut out, &row)?;
                }
                Format::Csv => {
                    // All string fields come from a closed schema or the alias allowlist.
                    write!(
                        out,
                        "{},\"{}\",{},{},\"{}\"\r\n",
                        row.timestamp,
                        row.host(),
                        serde_json::to_string(&row.environment)?,
                        serde_json::to_string(&row.kind)?,
                        row.summary()
                    )?;
                }
            }
            count += 1;
            Ok(())
        })?;
        if matches!(format, Format::Json) {
            writeln!(out, "]")?;
        }
        out.flush()?;
        drop(out);
        tmp.as_file().sync_all()?;
        tmp.persist(path)?;
        Ok(Reply::Exported(count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_fifo_persistence_pagination_and_filtered_exports() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::new(Some(path.clone()), Arc::default());
        for _ in 0..PAGE_SIZE {
            log.record("web", Environment::Dev, AuditKind::SftpUpload);
        }
        log.record(
            "password=secret",
            Environment::Prod,
            AuditKind::DangerOverride,
        );
        let request = |request| {
            log.request(request)
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
                .unwrap()
        };
        let Reply::Page(rows, total) = request(Request::Page(AuditFilter::default(), 0)) else {
            panic!()
        };
        assert_eq!(total, PAGE_SIZE + 1);
        assert_eq!(rows.len(), PAGE_SIZE);
        assert_eq!(rows[0].host(), "[已隐藏]");
        let Reply::Page(rows, _) = request(Request::Page(AuditFilter::default(), 1)) else {
            panic!()
        };
        assert_eq!(rows.len(), 1);
        assert!(!std::fs::read_to_string(path).unwrap().contains("secret"));
        for format in [Format::Json, Format::Csv] {
            let filter = AuditFilter {
                environment: Some(Environment::Prod),
                ..Default::default()
            };
            let file = dir.path().join("report").with_extension(format.extension());
            assert!(matches!(
                request(Request::Export(filter, file.clone(), format)),
                Reply::Exported(1)
            ));
            let data = std::fs::read_to_string(file).unwrap();
            assert!(
                !data.contains("secret")
                    && !data.contains("web")
                    && data.contains("danger_override")
            );
            match format {
                Format::Csv => assert_eq!(data.lines().count(), 2),
                Format::Json => {
                    assert_eq!(
                        serde_json::from_str::<Vec<AuditRow>>(&data).unwrap().len(),
                        1
                    )
                }
            }
        }
    }

    #[test]
    fn list_recordings_discovers_only_cast_files_off_ui_thread() {
        let dir = tempfile::tempdir().unwrap();
        let cast_a = dir.path().join("prod-01.cast");
        let ignored = dir.path().join("notes.txt");
        std::fs::write(&cast_a, "{\"version\":2,\"width\":80,\"height\":24}\n").unwrap();
        std::fs::write(&ignored, "ignore").unwrap();

        let log = AuditLog::new(None, Arc::default());
        let reply = log
            .request(Request::ListRecordings(dir.path().to_path_buf()))
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .unwrap();
        let Reply::Recordings(list) = reply else {
            panic!("expected recordings reply");
        };
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].file_name, "prod-01.cast");
    }
}
