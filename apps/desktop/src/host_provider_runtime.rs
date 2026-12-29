//! Off-UI-thread background worker and merged projection cache for `host-provider` plugins
//! (`ADR-0006`, Red Line #3 bounded channels, Red Line #4 zero UI-thread sync I/O).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use app_kernel::{
    AppEvent, HostAuthMode, HostId, HostProviderRefreshResult, HostProviderStatusSummary,
    HostProxySummary, HostSource, HostSummary, PluginHostEntry, synthetic_plugin_provider_host_id,
};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use parking_lot::Mutex;
use plugin_runtime::{HostProviderInput, VmLimits, evaluate_host_providers_with_configs};
use rune::Waker;

const HOST_PROVIDER_JOB_QUEUE_CAPACITY: usize = 8;
const HOST_PROVIDER_RESULT_QUEUE_CAPACITY: usize = 8;
const MAX_PROVIDER_INVENTORY_BYTES: u64 = 256 * 1024;

fn provider_inventory_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("VARD_HOST_INVENTORY_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir));
    }
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|home| !home.is_empty())
        .map(|home| PathBuf::from(home).join(".vard").join("inventories"))
}

fn is_secret_field_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "password",
        "passphrase",
        "secret",
        "token",
        "privatekey",
        "private_key",
        "accesskey",
        "access_key",
        "apikey",
        "api_key",
        "credential",
        "authorization",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn scrub_secret_json_fields(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => {
            items.retain(|item| {
                if let Some(obj) = item.as_object() {
                    let tag_key = obj
                        .get("Key")
                        .or_else(|| obj.get("key"))
                        .or_else(|| obj.get("TagKey"))
                        .or_else(|| obj.get("tagKey"))
                        .and_then(serde_json::Value::as_str);
                    if tag_key.is_some_and(is_secret_field_name) {
                        return false;
                    }
                }
                true
            });
            for item in items {
                scrub_secret_json_fields(item);
            }
        }
        serde_json::Value::Object(map) => {
            map.retain(|key, _| !is_secret_field_name(key));
            for child in map.values_mut() {
                scrub_secret_json_fields(child);
            }
        }
        _ => {}
    }
}

fn zh_inventory_io_error(err: &std::io::Error) -> &'static str {
    match err.kind() {
        std::io::ErrorKind::NotFound => "文件不存在",
        std::io::ErrorKind::PermissionDenied => "没有读取权限",
        std::io::ErrorKind::InvalidInput => "文件路径无效",
        _ => "读取文件失败",
    }
}

fn read_bounded_inventory_bytes(dir: &Path, path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let (file, _meta) = app_kernel::fs_guard::open_regular_file_no_follow_within(Some(dir), path)
        .map_err(|err| match err {
        app_kernel::fs_guard::FsGuardError::SymlinkOrSpecial
        | app_kernel::fs_guard::FsGuardError::EscapesRoot => format!(
            "清单文件必须是清单目录内的普通文件（不支持符号链接或越界路径）：{}",
            path.display()
        ),
        app_kernel::fs_guard::FsGuardError::Io(io_err) => format!(
            "读取清单文件失败（{}）：{}",
            path.display(),
            zh_inventory_io_error(&io_err)
        ),
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_PROVIDER_INVENTORY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            format!(
                "读取清单文件失败（{}）：{}",
                path.display(),
                zh_inventory_io_error(&err)
            )
        })?;
    if bytes.len() as u64 > MAX_PROVIDER_INVENTORY_BYTES {
        return Err(format!(
            "清单文件过大（超过上限 {} KiB）：{}",
            MAX_PROVIDER_INVENTORY_BYTES / 1024,
            path.display()
        ));
    }
    Ok(bytes)
}

fn load_provider_config_from_dir(
    dir: &Path,
    provider_id: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut config = BTreeMap::new();
    if provider_id.is_empty()
        || provider_id.contains(['/', '\\', ':'])
        || provider_id.contains("..")
    {
        return Err(format!("无效的主机清单提供方标识：{provider_id}"));
    }
    let json_path = dir.join(format!("{provider_id}.json"));
    match fs::symlink_metadata(&json_path) {
        Ok(meta) => {
            if sftp_core::is_symlink_or_junction(&meta) || !meta.is_file() {
                return Err(format!(
                    "清单文件必须是普通文件（不支持符号链接或目录）：{}",
                    json_path.display()
                ));
            }
            if meta.len() > MAX_PROVIDER_INVENTORY_BYTES {
                return Err(format!(
                    "清单文件过大（{} 字节，上限 {} KiB）：{}",
                    meta.len(),
                    MAX_PROVIDER_INVENTORY_BYTES / 1024,
                    json_path.display()
                ));
            }
            let bytes = read_bounded_inventory_bytes(dir, &json_path)?;
            let mut parsed = serde_json::from_slice::<serde_json::Value>(&bytes).map_err(|_| {
                format!(
                    "解析 JSON 清单文件失败（{}）：JSON 格式无效",
                    json_path.display()
                )
            })?;
            if let serde_json::Value::Object(map) = &parsed {
                for key in ["inventory", "region", "tailnet", "cluster"] {
                    if let Some(value) = map.get(key).and_then(serde_json::Value::as_str) {
                        config.insert(key.to_owned(), value.to_owned());
                    }
                }
            }
            // Native cloud CLI exports (e.g. `aws ec2 describe-instances`, `aliyun ecs
            // DescribeInstances`, `tailscale status --json`, `kubectl get nodes -o json`) do not
            // wrap their payload inside an `"inventory"` string; scrub secret-looking keys and
            // forward the sanitized JSON text to the read-only plugin VM.
            if !config.contains_key("inventory")
                && matches!(
                    parsed,
                    serde_json::Value::Object(_) | serde_json::Value::Array(_)
                )
            {
                scrub_secret_json_fields(&mut parsed);
                if let Ok(serialized) = serde_json::to_string(&parsed) {
                    config.insert("inventory".to_owned(), serialized);
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "无法访问清单文件（{}）：{}",
                json_path.display(),
                zh_inventory_io_error(&err)
            ));
        }
    }
    if !config.contains_key("inventory") {
        let txt_path = dir.join(format!("{provider_id}.txt"));
        match fs::symlink_metadata(&txt_path) {
            Ok(meta) => {
                if sftp_core::is_symlink_or_junction(&meta) || !meta.is_file() {
                    return Err(format!(
                        "清单文件必须是普通文件（不支持符号链接或目录）：{}",
                        txt_path.display()
                    ));
                }
                if meta.len() > MAX_PROVIDER_INVENTORY_BYTES {
                    return Err(format!(
                        "清单文件过大（{} 字节，上限 {} KiB）：{}",
                        meta.len(),
                        MAX_PROVIDER_INVENTORY_BYTES / 1024,
                        txt_path.display()
                    ));
                }
                let bytes = read_bounded_inventory_bytes(dir, &txt_path)?;
                let text = String::from_utf8(bytes).map_err(|_| {
                    format!("清单文件不是有效的 UTF-8 文本（{}）", txt_path.display())
                })?;
                config.insert("inventory".to_owned(), text);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "无法访问清单文件（{}）：{}",
                    txt_path.display(),
                    zh_inventory_io_error(&err)
                ));
            }
        }
    }
    Ok(config)
}

enum HostProviderJob {
    Refresh {
        generation: u64,
        providers: Vec<HostProviderInput>,
        limits: VmLimits,
    },
    Shutdown,
}

struct HostProviderBatchOutcome {
    generation: u64,
    results: Vec<HostProviderRefreshResult>,
}

struct HostProviderWorker {
    tx_jobs: Option<Sender<HostProviderJob>>,
    rx_outcomes: Receiver<HostProviderBatchOutcome>,
    handle: Option<JoinHandle<()>>,
}

impl HostProviderWorker {
    fn spawn(waker_slot: Arc<Mutex<Option<Waker>>>, inventory_dir: Option<PathBuf>) -> Self {
        let (tx_jobs, rx_jobs) = bounded::<HostProviderJob>(HOST_PROVIDER_JOB_QUEUE_CAPACITY);
        let (tx_outcomes, rx_outcomes) =
            bounded::<HostProviderBatchOutcome>(HOST_PROVIDER_RESULT_QUEUE_CAPACITY);

        let handle = thread::Builder::new()
            .name("vard-host-provider".to_owned())
            .spawn(move || {
                while let Ok(job) = rx_jobs.recv() {
                    match job {
                        HostProviderJob::Refresh {
                            generation,
                            providers,
                            limits,
                        } => {
                            let now_epoch_secs = current_unix_epoch_secs();
                            let mut configs = HashMap::new();
                            let mut config_errors = HashMap::new();
                            let mut runnable_providers = Vec::with_capacity(providers.len());
                            for p in &providers {
                                match inventory_dir.as_deref() {
                                    Some(dir) => {
                                        match load_provider_config_from_dir(dir, &p.provider_id) {
                                            Ok(config) => {
                                                configs.insert(p.provider_id.clone(), config);
                                                runnable_providers.push(p.clone());
                                            }
                                            Err(err) => {
                                                config_errors.insert(p.provider_id.clone(), err);
                                            }
                                        }
                                    }
                                    None => {
                                        configs.insert(p.provider_id.clone(), BTreeMap::new());
                                        runnable_providers.push(p.clone());
                                    }
                                }
                            }
                            let evaluated = evaluate_host_providers_with_configs(
                                &runnable_providers,
                                now_epoch_secs,
                                limits,
                                |input| {
                                    configs.get(&input.provider_id).cloned().unwrap_or_default()
                                },
                            );
                            let mut evaluated_by_id: HashMap<String, HostProviderRefreshResult> =
                                evaluated
                                    .into_iter()
                                    .map(|r| (r.provider_id.clone(), r))
                                    .collect();
                            let results = providers
                                .into_iter()
                                .filter_map(|p| {
                                    if let Some(err) = config_errors.remove(&p.provider_id) {
                                        Some(HostProviderRefreshResult {
                                            provider_id: p.provider_id,
                                            provider_name: p.provider_name,
                                            hosts: Vec::new(),
                                            error: Some(err),
                                            refreshed_epoch_secs: now_epoch_secs,
                                        })
                                    } else {
                                        evaluated_by_id.remove(&p.provider_id)
                                    }
                                })
                                .collect();
                            let _ = tx_outcomes.try_send(HostProviderBatchOutcome {
                                generation,
                                results,
                            });
                            if let Some(waker) = waker_slot.lock().as_ref() {
                                waker();
                            }
                        }
                        HostProviderJob::Shutdown => break,
                    }
                }
            })
            .expect("failed to spawn vard-host-provider thread");

        Self {
            tx_jobs: Some(tx_jobs),
            rx_outcomes,
            handle: Some(handle),
        }
    }

    fn try_submit(&self, job: HostProviderJob) -> bool {
        let Some(tx) = self.tx_jobs.as_ref() else {
            return false;
        };
        match tx.try_send(job) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }
}

impl Drop for HostProviderWorker {
    fn drop(&mut self) {
        if let Some(tx) = self.tx_jobs.take() {
            let _ = tx.try_send(HostProviderJob::Shutdown);
            drop(tx);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Manages off-UI-thread refresh execution and read-only host projections for trusted
/// `host-provider` plugins.
pub struct DesktopHostProviderRuntime {
    last_provider_signature: Vec<(String, String, i32)>,
    provider_order: Vec<String>,
    provider_names: BTreeMap<String, String>,
    provider_results: BTreeMap<String, HostProviderRefreshResult>,
    latest_generation: u64,
    refresh_in_flight: bool,
    worker: HostProviderWorker,
}

impl DesktopHostProviderRuntime {
    pub fn new(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        Self::new_with_inventory_dir(waker_slot, provider_inventory_dir())
    }

    fn new_with_inventory_dir(
        waker_slot: Arc<Mutex<Option<Waker>>>,
        inventory_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            last_provider_signature: Vec::new(),
            provider_order: Vec::new(),
            provider_names: BTreeMap::new(),
            provider_results: BTreeMap::new(),
            latest_generation: 0,
            refresh_in_flight: false,
            worker: HostProviderWorker::spawn(waker_slot, inventory_dir),
        }
    }

    /// Compares the active trusted `host-provider` set against the previous snapshot and triggers
    /// a non-blocking background refresh whenever plugins are added, approved, updated, reordered,
    /// disabled, or revoked.
    pub fn sync_providers_if_changed(
        &mut self,
        providers: Vec<HostProviderInput>,
        limits: VmLimits,
    ) -> bool {
        let next_sig: Vec<(String, String, i32)> = providers
            .iter()
            .map(|p| (p.provider_id.clone(), p.sha256.clone(), p.priority))
            .collect();
        if next_sig == self.last_provider_signature {
            return false;
        }
        self.last_provider_signature = next_sig;

        let active_ids: HashSet<String> = providers.iter().map(|p| p.provider_id.clone()).collect();
        self.provider_order = providers.iter().map(|p| p.provider_id.clone()).collect();
        self.provider_names = providers
            .iter()
            .map(|p| (p.provider_id.clone(), p.provider_name.clone()))
            .collect();
        self.provider_results
            .retain(|id, _| active_ids.contains(id));

        if providers.is_empty() {
            self.latest_generation = self.latest_generation.saturating_add(1);
            self.refresh_in_flight = false;
            return true;
        }

        self.trigger_refresh(providers, limits)
    }

    /// Triggers a non-blocking background refresh of `providers`.
    pub fn trigger_refresh(&mut self, providers: Vec<HostProviderInput>, limits: VmLimits) -> bool {
        self.last_provider_signature = providers
            .iter()
            .map(|p| (p.provider_id.clone(), p.sha256.clone(), p.priority))
            .collect();
        let active_ids: HashSet<String> = providers.iter().map(|p| p.provider_id.clone()).collect();
        self.provider_order = providers.iter().map(|p| p.provider_id.clone()).collect();
        self.provider_names = providers
            .iter()
            .map(|p| (p.provider_id.clone(), p.provider_name.clone()))
            .collect();
        self.provider_results
            .retain(|id, _| active_ids.contains(id));

        if providers.is_empty() {
            self.latest_generation = self.latest_generation.saturating_add(1);
            self.refresh_in_flight = false;
            return false;
        }

        self.latest_generation = self.latest_generation.saturating_add(1);
        let submitted = self.worker.try_submit(HostProviderJob::Refresh {
            generation: self.latest_generation,
            providers,
            limits,
        });
        if submitted {
            self.refresh_in_flight = true;
        }
        submitted
    }

    /// Phase 1 (`Ingest`): non-blockingly drains completed provider refresh batches.
    pub fn ingest(&mut self, out_events: &mut Vec<AppEvent>) -> bool {
        let mut changed = false;
        while let Ok(outcome) = self.worker.rx_outcomes.try_recv() {
            if outcome.generation < self.latest_generation {
                continue;
            }
            self.refresh_in_flight = false;
            let active_ids: HashSet<&str> =
                self.provider_order.iter().map(String::as_str).collect();
            let mut total_hosts = 0usize;
            let mut provider_count = 0usize;

            for result in outcome.results {
                if !active_ids.contains(result.provider_id.as_str()) {
                    continue;
                }
                provider_count += 1;
                total_hosts += result.hosts.len();
                if let Some(reason) = &result.error {
                    out_events.push(AppEvent::HostProviderRefreshFailed {
                        provider_id: result.provider_id.clone(),
                        reason: reason.clone(),
                    });
                }
                self.provider_results
                    .insert(result.provider_id.clone(), result);
            }

            out_events.push(AppEvent::HostProvidersRefreshed {
                provider_count,
                host_count: total_hosts,
            });
            changed = true;
        }
        changed
    }

    /// Projects discovered read-only hosts into [`HostSummary`] entries, skipping any `alias`
    /// already claimed by `taken_aliases` (ensuring Vault entries always take precedence).
    pub fn host_summaries(&self, taken_aliases: &HashSet<String>) -> Vec<HostSummary> {
        let mut seen_aliases = taken_aliases.clone();
        let mut out = Vec::new();
        for provider_id in &self.provider_order {
            let Some(result) = self.provider_results.get(provider_id) else {
                continue;
            };
            for entry in &result.hosts {
                if !seen_aliases.insert(entry.alias.clone()) {
                    continue;
                }
                out.push(plugin_entry_to_summary(
                    &result.provider_id,
                    &result.provider_name,
                    entry,
                ));
            }
        }
        out
    }

    /// Looks up a discovered read-only host by its deterministic synthetic [`HostId`].
    pub fn find_host(&self, host_id: HostId) -> Option<(&str, &str, &PluginHostEntry)> {
        for provider_id in &self.provider_order {
            let Some(result) = self.provider_results.get(provider_id) else {
                continue;
            };
            for entry in &result.hosts {
                if synthetic_plugin_provider_host_id(&result.provider_id, &entry.alias) == host_id {
                    return Some((&result.provider_id, &result.provider_name, entry));
                }
            }
        }
        None
    }

    /// Read-only per-provider status & diagnostic summaries for `PluginRuntimeStatusProjection`.
    pub fn status_summaries(&self) -> Vec<HostProviderStatusSummary> {
        self.provider_order
            .iter()
            .map(|provider_id| {
                let provider_name = self
                    .provider_names
                    .get(provider_id)
                    .cloned()
                    .unwrap_or_else(|| provider_id.clone());
                if let Some(res) = self.provider_results.get(provider_id) {
                    HostProviderStatusSummary {
                        provider_id: res.provider_id.clone(),
                        provider_name: res.provider_name.clone(),
                        host_count: res.hosts.len(),
                        last_refreshed_epoch_secs: Some(res.refreshed_epoch_secs),
                        last_error: res.error.clone(),
                        refreshing: self.refresh_in_flight,
                    }
                } else {
                    HostProviderStatusSummary {
                        provider_id: provider_id.clone(),
                        provider_name,
                        host_count: 0,
                        last_refreshed_epoch_secs: None,
                        last_error: None,
                        refreshing: self.refresh_in_flight,
                    }
                }
            })
            .collect()
    }

    pub fn is_refresh_in_flight(&self) -> bool {
        self.refresh_in_flight
    }
}

fn plugin_entry_to_summary(
    provider_id: &str,
    provider_name: &str,
    entry: &PluginHostEntry,
) -> HostSummary {
    HostSummary {
        host_id: synthetic_plugin_provider_host_id(provider_id, &entry.alias),
        alias: entry.alias.clone(),
        label: entry.label.clone(),
        hostname: entry.hostname.clone(),
        port: entry.port,
        user: entry.user.clone(),
        environment: entry.environment,
        group_id: None,
        jump_chain: entry.jump_chain.clone(),
        auth_mode: HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: false,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: HostProxySummary::default(),
        tags: entry.tags.clone(),
        source: HostSource::PluginProvider {
            provider_id: provider_id.to_owned(),
            provider_name: provider_name.to_owned(),
            group_name: entry.group_name.clone(),
        },
    }
}

fn current_unix_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_config_reads_bounded_local_inventory_json_and_text() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("official-aws-ec2-hosts.json"),
            r#"{"inventory":"prod-web-01|10.0.0.1|22|ec2-user|prod|AWS EC2|web","region":"ap-east-1","ignored":"x"}"#,
        )
        .expect("write json inventory");
        fs::write(
            dir.path().join("official-tailscale-hosts.txt"),
            "dev-box|100.64.0.5|22|root|dev|Tailscale|\n",
        )
        .expect("write txt inventory");
        let aws = load_provider_config_from_dir(dir.path(), "official-aws-ec2-hosts")
            .expect("valid aws json");
        assert_eq!(aws.get("region").map(String::as_str), Some("ap-east-1"));
        assert!(
            aws.get("inventory")
                .is_some_and(|v| v.contains("prod-web-01"))
        );
        assert!(!aws.contains_key("ignored"));
        let tailscale = load_provider_config_from_dir(dir.path(), "official-tailscale-hosts")
            .expect("valid tailscale txt");
        assert!(
            tailscale
                .get("inventory")
                .is_some_and(|v| v.contains("dev-box"))
        );
        assert!(load_provider_config_from_dir(dir.path(), "../escape").is_err());
        assert!(load_provider_config_from_dir(dir.path(), "C:drive").is_err());

        // Oversized inventory (> 256 KiB) must surface an explicit error instead of silently returning empty.
        let oversized = vec![b'a'; (MAX_PROVIDER_INVENTORY_BYTES as usize) + 1];
        fs::write(dir.path().join("official-k8s-nodes-hosts.txt"), oversized)
            .expect("write oversized inventory");
        let err = load_provider_config_from_dir(dir.path(), "official-k8s-nodes-hosts")
            .expect_err("oversized inventory must fail visibly");
        assert!(err.contains("过大"), "expected size error, got: {err}");
    }

    #[test]
    fn runtime_worker_loads_official_inventory_file_and_projects_read_only_hosts() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("official-aws-ec2-hosts.json"),
            r#"{"inventory":"prod-web-01|10.10.1.11|2222|deploy|prod|生产集群|web,edge","region":"ap-east-1"}"#,
        )
        .expect("write inventory");
        let official = plugin_runtime::bundled_official_plugins();
        let pack = official
            .into_iter()
            .find(|p| p.id() == "official-aws-ec2-hosts")
            .expect("official aws pack");
        let manifest = pack.manifest.as_ref().expect("manifest");
        let input = HostProviderInput {
            provider_id: manifest.id.clone(),
            provider_name: manifest.name.clone(),
            sha256: pack.sha256.clone().expect("sha"),
            source: pack.source.clone().expect("source"),
            priority: manifest.priority,
        };
        let waker_slot = Arc::new(Mutex::new(None));
        let mut runtime = DesktopHostProviderRuntime::new_with_inventory_dir(
            waker_slot,
            Some(dir.path().to_path_buf()),
        );
        assert!(runtime.sync_providers_if_changed(vec![input], VmLimits::default()));

        let mut events = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if runtime.ingest(&mut events) {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            events.iter().any(|event| matches!(
                event,
                AppEvent::HostProvidersRefreshed {
                    provider_count: 1,
                    host_count: 1
                }
            )),
            "expected one projected host from local inventory, got {events:?}"
        );
        let statuses = runtime.status_summaries();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].host_count, 1);
        assert!(statuses[0].last_error.is_none());
        let hosts = runtime.host_summaries(&HashSet::new());
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].alias, "prod-web-01");
        assert_eq!(hosts[0].hostname, "10.10.1.11");
        assert_eq!(hosts[0].port, 2222);
        assert_eq!(hosts[0].environment, app_kernel::Environment::Prod);
        assert!(hosts[0].tags.contains(&"ap-east-1".to_owned()));
    }
}
