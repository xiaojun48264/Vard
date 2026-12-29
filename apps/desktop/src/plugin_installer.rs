//! Off-UI-thread local plugin installer (folder / `.zip`) and uninstaller (`ADR-0006`,
//! Red Line #3 bounded channels, Red Line #4 zero UI-thread sync I/O).
//!
//! Security guarantees:
//! - Strictly rejects zip-slip path traversal (`..`, absolute paths, drive prefixes, symlinks),
//!   excessive file counts, and uncompressed byte-budget overruns before committing anything.
//! - Validates `plugin.json` and entry script via `plugin_runtime::scan_plugin_dir(..., false)`
//!   so external plugins can never shadow reserved built-in IDs or escape their directory.
//! - Commits atomically into `<user_plugins_dir>/<id>/` without ever auto-trusting the plugin.
//! - Verifies strict path containment inside `<user_plugins_dir>` before uninstalling.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};

use app_kernel::{PluginCapability, is_reserved_builtin_plugin_id, is_valid_plugin_id};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use parking_lot::Mutex;
use plugin_runtime::{MAX_PLUGIN_ENTRY_BYTES, MAX_PLUGIN_MANIFEST_BYTES, scan_plugin_dir};
use rune::Waker;
use zip::ZipArchive;

const INSTALLER_JOB_QUEUE_CAPACITY: usize = 8;
const INSTALLER_OUTCOME_QUEUE_CAPACITY: usize = 8;

/// Maximum number of files accepted inside a local plugin folder or `.zip` archive.
pub const MAX_PLUGIN_ARCHIVE_FILES: usize = 64;
/// Maximum total uncompressed byte budget accepted when installing a local plugin (2 MiB).
pub const MAX_PLUGIN_ARCHIVE_BYTES: usize = 2 * 1024 * 1024;

static STAGE_NONCE: AtomicU64 = AtomicU64::new(1);

/// Validated metadata returned after atomically installing a local plugin into
/// `<user_plugins_dir>/<id>/` (always entering quarantine until explicitly trusted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledPluginInfo {
    pub plugin_id: String,
    pub name: String,
    pub version: String,
    pub entry: String,
    pub capabilities: Vec<PluginCapability>,
    pub sha256: String,
    pub root_dir: PathBuf,
}

/// Outcome delivered from the background `"vard-plugin-installer"` thread to UI `Ingest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginInstallerOutcome {
    Installed(InstalledPluginInfo),
    Uninstalled {
        plugin_id: String,
    },
    Failed {
        plugin_id: Option<String>,
        reason: String,
    },
}

enum InstallerJob {
    Install {
        source_path: PathBuf,
        user_plugins_dir: PathBuf,
    },
    Uninstall {
        plugin_id: String,
        user_plugins_dir: PathBuf,
    },
    Shutdown,
}

/// Manages off-UI-thread plugin install/uninstall jobs over bounded channels.
pub struct DesktopPluginInstallerRuntime {
    tx_jobs: Option<Sender<InstallerJob>>,
    rx_outcomes: Receiver<PluginInstallerOutcome>,
    handle: Option<JoinHandle<()>>,
    in_flight: usize,
}

impl DesktopPluginInstallerRuntime {
    pub fn new(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let (tx_jobs, rx_jobs) = bounded::<InstallerJob>(INSTALLER_JOB_QUEUE_CAPACITY);
        let (tx_outcomes, rx_outcomes) =
            bounded::<PluginInstallerOutcome>(INSTALLER_OUTCOME_QUEUE_CAPACITY);

        let handle = thread::Builder::new()
            .name("vard-plugin-installer".to_owned())
            .spawn(move || {
                while let Ok(job) = rx_jobs.recv() {
                    let outcome = match job {
                        InstallerJob::Install {
                            source_path,
                            user_plugins_dir,
                        } => match install_local_plugin_into_dir(&source_path, &user_plugins_dir) {
                            Ok(info) => PluginInstallerOutcome::Installed(info),
                            Err(reason) => PluginInstallerOutcome::Failed {
                                plugin_id: None,
                                reason,
                            },
                        },
                        InstallerJob::Uninstall {
                            plugin_id,
                            user_plugins_dir,
                        } => {
                            match uninstall_external_plugin_from_dir(&plugin_id, &user_plugins_dir)
                            {
                                Ok(()) => PluginInstallerOutcome::Uninstalled { plugin_id },
                                Err(reason) => PluginInstallerOutcome::Failed {
                                    plugin_id: Some(plugin_id),
                                    reason,
                                },
                            }
                        }
                        InstallerJob::Shutdown => break,
                    };
                    let _ = tx_outcomes.try_send(outcome);
                    if let Some(waker) = waker_slot.lock().as_ref() {
                        waker();
                    }
                }
            })
            .expect("failed to spawn vard-plugin-installer thread");

        Self {
            tx_jobs: Some(tx_jobs),
            rx_outcomes,
            handle: Some(handle),
            in_flight: 0,
        }
    }

    pub fn submit_install(&mut self, source_path: PathBuf, user_plugins_dir: PathBuf) -> bool {
        let Some(tx) = self.tx_jobs.as_ref() else {
            return false;
        };
        match tx.try_send(InstallerJob::Install {
            source_path,
            user_plugins_dir,
        }) {
            Ok(()) => {
                self.in_flight = self.in_flight.saturating_add(1);
                true
            }
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }

    pub fn submit_uninstall(&mut self, plugin_id: String, user_plugins_dir: PathBuf) -> bool {
        let Some(tx) = self.tx_jobs.as_ref() else {
            return false;
        };
        match tx.try_send(InstallerJob::Uninstall {
            plugin_id,
            user_plugins_dir,
        }) {
            Ok(()) => {
                self.in_flight = self.in_flight.saturating_add(1);
                true
            }
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }

    pub fn drain_outcomes(&mut self) -> Vec<PluginInstallerOutcome> {
        let mut out = Vec::new();
        while let Ok(outcome) = self.rx_outcomes.try_recv() {
            self.in_flight = self.in_flight.saturating_sub(1);
            out.push(outcome);
        }
        out
    }

    pub fn is_in_flight(&self) -> bool {
        self.in_flight > 0
    }
}

impl Drop for DesktopPluginInstallerRuntime {
    fn drop(&mut self) {
        if let Some(tx) = self.tx_jobs.take() {
            let _ = tx.try_send(InstallerJob::Shutdown);
            drop(tx);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Validates and atomically installs a local plugin directory, `plugin.json` parent directory, or
/// `.zip` archive into `user_plugins_dir/<plugin_id>/`.
///
/// Strictly off the UI thread. Never auto-trusts the installed plugin.
pub fn install_local_plugin_into_dir(
    source_path: &Path,
    user_plugins_dir: &Path,
) -> Result<InstalledPluginInfo, String> {
    if !source_path.exists() {
        return Err(format!("未找到所选路径：{}", source_path.display()));
    }
    fs::create_dir_all(user_plugins_dir).map_err(|err| format!("无法创建用户插件目录：{}", err))?;
    let canon_root = fs::canonicalize(user_plugins_dir)
        .map_err(|err| format!("无法解析用户插件目录：{}", err))?;

    let nonce = STAGE_NONCE.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let stage_dir = canon_root.join(format!(".vard-install-stage-{pid}-{nonce}"));
    fs::create_dir_all(&stage_dir).map_err(|err| format!("无法创建临时暂存目录：{err}"))?;
    let mut stage_guard = TempDirGuard::new(stage_dir.clone());

    if source_path.is_dir() {
        copy_plugin_dir_safely(source_path, &stage_dir)?;
    } else if source_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("plugin.json"))
    {
        let parent = source_path
            .parent()
            .ok_or_else(|| "无法确定 plugin.json 所在目录。".to_owned())?;
        copy_plugin_dir_safely(parent, &stage_dir)?;
    } else if source_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    {
        unpack_plugin_zip_safely(source_path, &stage_dir)?;
    } else {
        return Err("仅支持安装包含 plugin.json 的本地目录或 .zip 插件压缩包。".to_owned());
    }

    // Validate manifest, entry script, UTF-8, size limits, reserved built-in ID rejection, and
    // SHA-256 digest using the canonical plugin-runtime validator (`allow_builtin_override = false`).
    let discovered = scan_plugin_dir(&stage_dir, false)
        .ok_or_else(|| "所选插件缺少有效的 plugin.json 清单文件。".to_owned())?;
    if let Some(err) = discovered.error {
        return Err(format!(
            "插件清单或脚本校验失败：{}",
            format_plugin_error_zh(&err)
        ));
    }
    let manifest = discovered
        .manifest
        .ok_or_else(|| "无法解析插件清单 plugin.json。".to_owned())?;
    let sha256 = discovered
        .sha256
        .ok_or_else(|| "无法计算插件 SHA-256 指纹。".to_owned())?;

    if !is_valid_plugin_id(&manifest.id) {
        return Err(format!("无效的插件标识「{}」。", manifest.id));
    }
    if is_reserved_builtin_plugin_id(&manifest.id) {
        return Err(format!(
            "插件标识「{}」为内置保留标识，禁止覆盖。",
            manifest.id
        ));
    }

    let target_dir = canon_root.join(&manifest.id);
    if target_dir.parent() != Some(canon_root.as_path()) {
        return Err("插件目标路径超出用户插件目录范围。".to_owned());
    }

    // Atomic replacement: move existing directory (if any) aside as backup before swapping in stage.
    let mut backup_dir: Option<PathBuf> = None;
    if fs::symlink_metadata(&target_dir).is_ok() {
        let meta = fs::symlink_metadata(&target_dir)
            .map_err(|err| format!("无法检查已安装插件目录：{err}"))?;
        if meta.file_type().is_symlink() {
            return Err("目标插件路径为符号链接，已拒绝覆盖。".to_owned());
        }
        let backup = canon_root.join(format!(
            ".vard-install-backup-{}-{pid}-{nonce}",
            manifest.id
        ));
        fs::rename(&target_dir, &backup)
            .map_err(|err| format!("无法准备更新现有插件目录：{err}"))?;
        backup_dir = Some(backup);
    }

    if let Err(err) = fs::rename(&stage_dir, &target_dir) {
        if let Some(backup) = backup_dir {
            let _ = fs::rename(&backup, &target_dir);
        }
        return Err(format!("无法将插件写入用户插件目录：{err}"));
    }

    stage_guard.disarm();
    if let Some(backup) = backup_dir {
        let _ = fs::remove_dir_all(&backup);
    }

    Ok(InstalledPluginInfo {
        plugin_id: manifest.id,
        name: manifest.name,
        version: manifest.version,
        entry: manifest.entry,
        capabilities: manifest.capabilities,
        sha256,
        root_dir: target_dir,
    })
}

/// Safely removes `<user_plugins_dir>/<plugin_id>/` after verifying strict containment inside
/// `user_plugins_dir` and rejecting symlinks or reserved built-in IDs.
pub fn uninstall_external_plugin_from_dir(
    plugin_id: &str,
    user_plugins_dir: &Path,
) -> Result<(), String> {
    if !is_valid_plugin_id(plugin_id) {
        return Err(format!("无效的插件标识「{plugin_id}」。"));
    }
    if is_reserved_builtin_plugin_id(plugin_id) {
        return Err("内置核心插件不可卸载。".to_owned());
    }
    let canon_root = fs::canonicalize(user_plugins_dir)
        .map_err(|_| "用户插件目录不存在，无法执行卸载。".to_owned())?;
    let target = canon_root.join(plugin_id);
    let sym_meta = fs::symlink_metadata(&target).map_err(|_| {
        format!("未在用户插件目录中找到插件「{plugin_id}」（仅支持卸载用户插件目录中的扩展插件）。")
    })?;
    if sym_meta.file_type().is_symlink() {
        return Err("目标插件目录为符号链接，已拒绝删除。".to_owned());
    }
    if !sym_meta.is_dir() {
        return Err("目标插件路径不是目录，已拒绝删除。".to_owned());
    }
    let canon_target =
        fs::canonicalize(&target).map_err(|err| format!("无法解析待卸载插件目录：{err}"))?;
    if !canon_target.starts_with(&canon_root)
        || canon_target == canon_root
        || canon_target.parent() != Some(canon_root.as_path())
    {
        return Err("目标路径超出用户插件目录边界，已拒绝删除。".to_owned());
    }
    fs::remove_dir_all(&canon_target).map_err(|err| format!("卸载插件目录失败：{err}"))?;
    Ok(())
}

fn copy_plugin_dir_safely(source_dir: &Path, stage_dir: &Path) -> Result<(), String> {
    let source_meta =
        fs::symlink_metadata(source_dir).map_err(|err| format!("无法访问插件目录：{err}"))?;
    if source_meta.file_type().is_symlink() {
        return Err("不支持直接从符号链接目录安装插件。".to_owned());
    }
    let canon_src =
        fs::canonicalize(source_dir).map_err(|err| format!("无法解析插件目录：{err}"))?;
    let canon_stage =
        fs::canonicalize(stage_dir).map_err(|err| format!("无法解析暂存目录：{err}"))?;

    let mut file_count = 0usize;
    let mut total_bytes = 0usize;
    copy_dir_recursive(
        &canon_src,
        &canon_src,
        &canon_stage,
        &mut file_count,
        &mut total_bytes,
    )
}

fn copy_dir_recursive(
    canon_root: &Path,
    current_src: &Path,
    current_dst: &Path,
    file_count: &mut usize,
    total_bytes: &mut usize,
) -> Result<(), String> {
    let entries = fs::read_dir(current_src).map_err(|err| format!("读取插件目录失败：{err}"))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| format!("遍历插件目录失败：{err}"))?;
        let name = entry.file_name();
        let name_str = name
            .to_str()
            .ok_or_else(|| "插件目录包含无效文件名。".to_owned())?;
        if !is_safe_relative_segment(name_str) {
            return Err(format!("插件目录包含不安全文件名「{name_str}」。"));
        }
        let src_path = entry.path();
        let sym_meta =
            fs::symlink_metadata(&src_path).map_err(|err| format!("检查插件文件失败：{err}"))?;
        if sym_meta.file_type().is_symlink() {
            return Err(format!("插件目录包含符号链接「{name_str}」，已拒绝安装。"));
        }
        let canon_child =
            fs::canonicalize(&src_path).map_err(|err| format!("解析插件文件路径失败：{err}"))?;
        if !canon_child.starts_with(canon_root) {
            return Err("检测到越界文件路径，已拒绝安装。".to_owned());
        }
        let dst_path = current_dst.join(name_str);
        if sym_meta.is_dir() {
            fs::create_dir_all(&dst_path).map_err(|err| format!("创建插件子目录失败：{err}"))?;
            copy_dir_recursive(canon_root, &canon_child, &dst_path, file_count, total_bytes)?;
        } else if sym_meta.is_file() {
            *file_count += 1;
            if *file_count > MAX_PLUGIN_ARCHIVE_FILES {
                return Err(format!(
                    "插件文件数量超过安全上限（最多 {MAX_PLUGIN_ARCHIVE_FILES} 个文件）。"
                ));
            }
            let max_single = single_file_byte_limit(name_str);
            let len = sym_meta.len() as usize;
            if len > max_single {
                return Err(format!("插件文件「{name_str}」体积超过安全上限。"));
            }
            let file =
                File::open(&canon_child).map_err(|err| format!("读取插件文件失败：{err}"))?;
            let mut bytes = Vec::with_capacity(len.min(max_single));
            file.take((max_single as u64).saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|err| format!("读取插件文件失败：{err}"))?;
            if bytes.len() > max_single {
                return Err(format!("插件文件「{name_str}」体积超过安全上限。"));
            }
            *total_bytes = total_bytes.saturating_add(bytes.len());
            if *total_bytes > MAX_PLUGIN_ARCHIVE_BYTES {
                return Err("插件总大小超过安全上限（2 MiB）。".to_owned());
            }
            fs::write(&dst_path, bytes).map_err(|err| format!("写入暂存插件文件失败：{err}"))?;
        }
    }
    Ok(())
}

fn unpack_plugin_zip_safely(zip_path: &Path, stage_dir: &Path) -> Result<(), String> {
    let file = File::open(zip_path).map_err(|err| format!("无法打开插件压缩包：{err}"))?;
    let mut archive =
        ZipArchive::new(file).map_err(|err| format!("插件压缩包格式无效或已损坏：{err}"))?;

    if archive.is_empty() {
        return Err("插件压缩包为空。".to_owned());
    }
    if archive.len() > MAX_PLUGIN_ARCHIVE_FILES * 2 {
        return Err(format!(
            "插件压缩包条目过多（超过安全上限 {}）。",
            MAX_PLUGIN_ARCHIVE_FILES
        ));
    }

    // First pass: validate EVERY archive entry name for zip-slip, symlinks, and detect whether
    // entries live inside a single top-level wrapper folder (e.g. `my-plugin/plugin.json`).
    let mut sanitized_paths: Vec<(usize, PathBuf, bool)> = Vec::with_capacity(archive.len());
    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|err| format!("读取压缩包条目失败：{err}"))?;
        let raw_name = entry.name().to_owned();
        if let Some(mode) = entry.unix_mode()
            && (mode & 0o170000) == 0o120000
        {
            return Err(format!(
                "压缩包包含符号链接条目「{raw_name}」，已拒绝安装。"
            ));
        }
        let rel = validate_zip_entry_path(&raw_name, entry.enclosed_name())?;
        sanitized_paths.push((idx, rel, entry.is_dir()));
    }

    // Determine optional single top-level wrapper prefix when `plugin.json` is not at root.
    let has_root_manifest = sanitized_paths
        .iter()
        .any(|(_, p, is_dir)| !*is_dir && p == Path::new("plugin.json"));
    let strip_prefix: Option<String> = if has_root_manifest {
        None
    } else {
        let mut first_components: Vec<String> = sanitized_paths
            .iter()
            .filter_map(|(_, p, _)| {
                p.components().next().and_then(|c| match c {
                    Component::Normal(s) => s.to_str().map(str::to_owned),
                    _ => None,
                })
            })
            .collect();
        first_components.sort();
        first_components.dedup();
        if first_components.len() == 1 {
            Some(first_components.remove(0))
        } else {
            None
        }
    };

    let canon_stage =
        fs::canonicalize(stage_dir).map_err(|err| format!("无法解析暂存目录：{err}"))?;
    let mut file_count = 0usize;
    let mut total_bytes = 0usize;

    for (idx, rel, is_dir) in sanitized_paths {
        let effective_rel = if let Some(prefix) = &strip_prefix {
            match rel.strip_prefix(prefix) {
                Ok(stripped) if !stripped.as_os_str().is_empty() => stripped.to_path_buf(),
                _ => continue,
            }
        } else {
            rel
        };

        let dst = canon_stage.join(&effective_rel);
        if !dst.starts_with(&canon_stage) {
            return Err("检测到压缩包路径穿越攻击，已拒绝安装。".to_owned());
        }

        if is_dir {
            fs::create_dir_all(&dst).map_err(|err| format!("创建插件子目录失败：{err}"))?;
            continue;
        }

        file_count += 1;
        if file_count > MAX_PLUGIN_ARCHIVE_FILES {
            return Err(format!(
                "插件压缩包文件数量超过安全上限（最多 {MAX_PLUGIN_ARCHIVE_FILES} 个文件）。"
            ));
        }

        let file_name = effective_rel
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let max_single = single_file_byte_limit(file_name);

        let entry = archive
            .by_index(idx)
            .map_err(|err| format!("解压插件条目失败：{err}"))?;
        if entry.size() as usize > max_single {
            return Err(format!("插件文件「{file_name}」体积超过安全上限。"));
        }

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|err| format!("创建插件目录失败：{err}"))?;
            let canon_parent =
                fs::canonicalize(parent).map_err(|err| format!("校验插件目录失败：{err}"))?;
            if !canon_parent.starts_with(&canon_stage) {
                return Err("检测到压缩包路径穿越攻击，已拒绝安装。".to_owned());
            }
        }

        let mut buf = Vec::new();
        let mut limited = entry.take((max_single as u64).saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .map_err(|err| format!("解压插件文件内容失败：{err}"))?;
        if buf.len() > max_single {
            return Err(format!("插件文件「{file_name}」解压后超过安全体积上限。"));
        }
        total_bytes = total_bytes.saturating_add(buf.len());
        if total_bytes > MAX_PLUGIN_ARCHIVE_BYTES {
            return Err("插件压缩包解压后总大小超过安全上限（2 MiB）。".to_owned());
        }

        let mut out = File::create(&dst).map_err(|err| format!("写入解压插件文件失败：{err}"))?;
        out.write_all(&buf)
            .map_err(|err| format!("写入解压插件文件失败：{err}"))?;
    }

    Ok(())
}

fn validate_zip_entry_path(raw: &str, enclosed: Option<PathBuf>) -> Result<PathBuf, String> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains("..")
        || raw.contains(':')
        || raw.contains('\0')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!("检测到不安全的压缩包路径「{raw}」，已拒绝安装。"));
    }
    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();
    for segment in normalized.split('/') {
        if segment.is_empty() {
            continue;
        }
        if !is_safe_relative_segment(segment) {
            return Err(format!("检测到不安全的压缩包路径「{raw}」，已拒绝安装。"));
        }
        clean.push(segment);
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("检测到无效压缩包路径「{raw}」，已拒绝安装。"));
    }
    let enclosed_path =
        enclosed.ok_or_else(|| format!("检测到不安全的压缩包路径「{raw}」，已拒绝安装。"))?;
    for comp in enclosed_path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!("检测到不安全的压缩包路径「{raw}」，已拒绝安装。"));
        }
    }
    Ok(clean)
}

fn is_safe_relative_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains(':')
        && !seg.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn single_file_byte_limit(file_name: &str) -> usize {
    if file_name.eq_ignore_ascii_case("plugin.json") {
        MAX_PLUGIN_MANIFEST_BYTES
    } else {
        MAX_PLUGIN_ENTRY_BYTES
    }
}

/// Formats raw manifest, runtime, or host-provider plugin errors into clean Simplified Chinese
/// copy for desktop UI display without exposing internal Rust/VM jargon.
pub fn format_plugin_error_zh(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "插件发生未知错误。".to_owned();
    }
    if ssh_core::error::is_clean_chinese_message_with_path_suffix(trimmed) {
        return trimmed.to_owned();
    }

    let first_bt = extract_nth_backtick(trimmed, 0);
    let last_bt = extract_last_backtick(trimmed);

    if trimmed.contains("collides with a reserved built-in plugin") {
        return match first_bt {
            Some(id) => format!("插件标识「{id}」与内置核心插件冲突，禁止覆盖。"),
            None => "插件标识与内置核心插件冲突，禁止覆盖。".to_owned(),
        };
    }
    if trimmed.contains("invalid plugin id") {
        return match first_bt {
            Some(id) => format!(
                "插件标识「{id}」格式无效（仅支持小写字母、数字、连字符和下划线，且须以字母或数字开头）。"
            ),
            None => {
                "插件标识格式无效（仅支持小写字母、数字、连字符和下划线，且须以字母或数字开头）。"
                    .to_owned()
            }
        };
    }
    if trimmed.contains("plugin name must not be empty") {
        return "插件名称不能为空。".to_owned();
    }
    if trimmed.contains("plugin version must not be empty") {
        return "插件版本号不能为空。".to_owned();
    }
    if trimmed.contains("unsupported plugin api_version") {
        return "插件接口版本不兼容（当前仅支持 api_version = 1）。".to_owned();
    }
    if trimmed.contains("invalid plugin entry path") {
        return "插件入口脚本路径不安全，仅允许插件根目录内的单个文件名。".to_owned();
    }
    if trimmed.contains("must declare at least one capability") {
        return "插件清单至少需要声明一项能力权限。".to_owned();
    }
    if trimmed.contains("declares duplicate capability") {
        return match first_bt {
            Some(cap) => format!("插件清单重复声明了能力「{cap}」。"),
            None => "插件清单包含重复的能力声明。".to_owned(),
        };
    }
    if trimmed.contains("duplicate plugin id") {
        return match first_bt {
            Some(id) => format!("检测到重复的插件标识「{id}」，已忽略冲突项。"),
            None => "检测到重复的插件标识，已忽略冲突项。".to_owned(),
        };
    }
    if trimmed.contains("escapes the plugin directory") {
        return "插件脚本路径超出插件目录边界，已拒绝加载。".to_owned();
    }
    if trimmed.contains("exceeds maximum size") {
        return "插件清单或脚本文件体积超过安全上限。".to_owned();
    }
    if trimmed.contains("valid UTF-8") {
        return "插件入口脚本必须使用有效的 UTF-8 编码。".to_owned();
    }
    if trimmed.contains("invalid plugin.json") {
        return "plugin.json 清单解析失败，请检查 JSON 语法与字段格式。".to_owned();
    }
    if trimmed.contains("must be a regular file strictly inside") {
        return "plugin.json 必须是插件根目录内的常规文件。".to_owned();
    }
    if trimmed.contains("failed to resolve plugin entry") {
        return "找不到插件清单指定的入口脚本文件。".to_owned();
    }
    if trimmed.contains("missing required export") {
        return match last_bt {
            Some(export_name) => format!("插件缺少声明能力所需的导出函数「{export_name}」。"),
            None => "插件缺少声明能力所需的导出函数。".to_owned(),
        };
    }
    if trimmed.contains("must export an object") {
        return "插件入口脚本必须通过 module.exports 导出对象。".to_owned();
    }
    if trimmed.contains("must be a function") {
        return match last_bt {
            Some(export_name) => format!("插件导出的「{export_name}」必须是函数。"),
            None => "插件导出的处理入口必须是函数。".to_owned(),
        };
    }
    if trimmed.contains("execution budget exceeded")
        || trimmed.contains("StepExceeded")
        || trimmed.contains("SliceExceeded")
        || trimmed.contains("MemoryLimitExceeded")
        || trimmed.contains("budget violation")
    {
        return "插件执行超出安全计算或内存配额，已自动中止并隔离。".to_owned();
    }
    if trimmed.contains("plugin compile error") {
        return "插件脚本语法编译失败，请检查脚本代码。".to_owned();
    }
    if trimmed.contains("discoverHosts") {
        return "只读主机清单脚本执行失败或返回格式无效，请检查插件代码。".to_owned();
    }
    if trimmed.contains("listCommands") {
        return "命令面板插件返回数据格式无效，已自动忽略异常条目。".to_owned();
    }
    if trimmed.contains("recognizeHover") {
        return "终端悬停识别插件返回数据格式无效，已自动忽略。".to_owned();
    }
    if trimmed.contains("plugin runtime error") {
        return "插件运行过程中发生异常，已自动隔离。".to_owned();
    }
    "插件加载或运行发生异常，请检查插件清单与脚本内容。".to_owned()
}

fn extract_nth_backtick(text: &str, idx: usize) -> Option<&str> {
    let mut parts = text.split('`');
    let _ = parts.next()?;
    for current in 0..=idx {
        let token = parts.next()?;
        if current == idx {
            let trimmed = token.trim();
            return (!trimmed.is_empty()).then_some(trimmed);
        }
        let _ = parts.next()?;
    }
    None
}

fn extract_last_backtick(text: &str) -> Option<&str> {
    let mut last = None;
    let mut parts = text.split('`');
    let _ = parts.next()?;
    while let Some(token) = parts.next() {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            last = Some(trimmed);
        }
        if parts.next().is_none() {
            break;
        }
    }
    last
}

/// Ensures no stray `io::Error` warnings when importing `io` helpers.
#[allow(dead_code)]
fn _assert_io_result_type(_: io::Result<()>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_plugin_error_zh_preserves_host_provider_chinese_diagnostics() {
        for diag in [
            "清单文件过大（超过上限 512 KiB）：C:\\Users\\demo\\providers\\aws.json",
            "清单文件必须是清单目录内的普通文件（不支持符号链接或越界路径）：/tmp/my app/aws.json",
            "解析 JSON 清单文件失败（/tmp/my app/aws.json）：JSON 格式无效",
            "清单文件不是有效的 UTF-8 文本（/tmp/providers/k8s.txt）",
        ] {
            assert_eq!(
                format_plugin_error_zh(diag),
                diag,
                "clean Chinese host-provider diagnostic must be preserved verbatim"
            );
        }

        // Mixed raw English OS error must still fall back to generic Chinese copy.
        let fallback = format_plugin_error_zh("读取失败：permission denied");
        assert_eq!(
            fallback,
            "插件加载或运行发生异常，请检查插件清单与脚本内容。"
        );
    }
}
