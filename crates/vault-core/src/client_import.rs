//! Pure local importers for legacy SSH clients (**Xshell** and **FinalShell**) and deterministic
//! conflict-resolved merge into the encrypted **Vault** (`ADR-0002`).
//!
//! Security invariants:
//! - Zero network/cloud calls; every parser only reads local files from an explicit directory.
//! - Imported passwords/passphrases/legacy encrypted blobs are NEVER retained, logged, or returned
//!   as plaintext. Only a coarse [`ImportCredentialStatus`] flag is exposed so the UI can prompt
//!   the user to bind an SSH key or enter credentials on first connect.
//! - `~/.ssh/config` is never read or written by this module; imported entries merge exclusively
//!   into [`VaultData`].

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use zeroize::{Zeroize, Zeroizing};

use app_kernel::{Environment, HostAuthMode, HostId, TunnelId};
use serde_json::Value;

use crate::model::{GroupId, HostGroup, TunnelKind, TunnelRecord, VaultData, VaultHostEntry};

const MAX_WALK_DEPTH: usize = 32;
const MAX_REPORT_WARNINGS: usize = 64;
const VAULT_HOST_ID_LIMIT: u64 = 1u64 << 62;

/// Legacy client format supported by the local one-click importer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientImportSource {
    Xshell,
    FinalShell,
}

impl ClientImportSource {
    pub const ALL: [Self; 2] = [Self::Xshell, Self::FinalShell];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xshell => "xshell",
            Self::FinalShell => "finalshell",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Xshell => "Xshell",
            Self::FinalShell => "FinalShell",
        }
    }
}

/// Coarse credential-import outcome; legacy secret values are intentionally discarded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImportCredentialStatus {
    #[default]
    None,
    /// A password/passphrase field was present (or left empty); user must enter credentials or
    /// bind an SSH key on first connect.
    NeedsUserInput,
    /// Legacy password blob looks encrypted/unsupported; user must bind an SSH key or re-enter
    /// credentials manually.
    UnsupportedEncryptedBlob,
}

impl ImportCredentialStatus {
    pub const fn needs_credentials(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Imported **Tunnel** rule attached to an imported **Host**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedTunnel {
    pub kind: TunnelKind,
}

impl ImportedTunnel {
    pub fn name(&self) -> String {
        match &self.kind {
            TunnelKind::Local {
                bind_addr,
                bind_port,
                target_host,
                target_port,
            } => format!("-L {bind_addr}:{bind_port} → {target_host}:{target_port}"),
            TunnelKind::Remote {
                bind_addr,
                bind_port,
                target_host,
                target_port,
            } => format!("-R {bind_addr}:{bind_port} → {target_host}:{target_port}"),
            TunnelKind::Dynamic {
                bind_addr,
                bind_port,
            } => format!("-D {bind_addr}:{bind_port}"),
        }
    }
}

/// Parsed **Host** candidate ready for preview/conflict resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedHost {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: Option<String>,
    pub group_path: Option<String>,
    pub tunnels: Vec<ImportedTunnel>,
    pub credential_status: ImportCredentialStatus,
    pub source_file: String,
}

/// Result of scanning one legacy client directory. Individual malformed files are skipped with
/// warnings instead of aborting the whole import.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientImportReport {
    pub hosts: Vec<ImportedHost>,
    pub warnings: Vec<String>,
    pub skipped_files: usize,
}

impl ClientImportReport {
    /// Sorted unique group hierarchy paths (including parent groups) referenced by parsed hosts.
    pub fn group_paths(&self) -> Vec<String> {
        let mut paths = Vec::new();
        for host in &self.hosts {
            if let Some(path) = host.group_path.as_deref() {
                let segments: Vec<&str> = path
                    .split('/')
                    .map(str::trim)
                    .filter(|segment| !segment.is_empty())
                    .collect();
                for len in 1..=segments.len() {
                    let joined = segments[..len].join("/");
                    if !paths.contains(&joined) {
                        paths.push(joined);
                    }
                }
            }
        }
        paths.sort();
        paths
    }

    pub fn tunnel_count(&self) -> usize {
        self.hosts.iter().map(|host| host.tunnels.len()).sum()
    }

    fn push_warning(&mut self, warning: String) {
        if self.warnings.len() < MAX_REPORT_WARNINGS {
            self.warnings.push(warning);
        }
    }
}

/// Per-batch duplicate resolution policy for importing into the **Vault**.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClientImportConflictPolicy {
    /// Skip imported hosts whose alias already exists in the **Vault** (case-insensitive).
    #[default]
    SkipDuplicate,
    /// Import conflicting hosts under deterministic unique aliases (`<alias>-imported`, `-2`, …).
    RenameImported,
    /// Update non-secret connection fields of the existing **Vault** entry while preserving its
    /// stored credentials, authentication mode, and existing tunnels.
    MergeUpdate,
}

/// Summary of one atomic in-memory **Vault** import apply (persisted by the desktop worker).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientImportApplySummary {
    pub added_hosts: usize,
    pub updated_hosts: usize,
    pub skipped_hosts: usize,
    pub added_groups: usize,
    pub added_tunnels: usize,
}

impl ClientImportApplySummary {
    pub const fn has_changes(self) -> bool {
        self.added_hosts > 0
            || self.updated_hosts > 0
            || self.added_groups > 0
            || self.added_tunnels > 0
    }
}

/// Parses a local legacy client directory (`Xshell` session tree or `FinalShell` conn tree).
pub fn parse_client_import_directory(
    source: ClientImportSource,
    root: &Path,
) -> ClientImportReport {
    match source {
        ClientImportSource::Xshell => parse_xshell_directory(root),
        ClientImportSource::FinalShell => parse_finalshell_directory(root),
    }
}

/// Parses an **Xshell** session directory tree containing `.xsh` INI files (UTF-8 / UTF-16LE).
pub fn parse_xshell_directory(root: &Path) -> ClientImportReport {
    let mut report = ClientImportReport::default();
    if !root.is_dir() {
        report.push_warning(format!("目录不存在或无法读取：{}", root.display()));
        return report;
    }
    let mut files = Vec::new();
    collect_files_by_extension(root, root, "xsh", 0, &mut files, &mut report);
    for file in files {
        let bytes = match fs::read(&file.path) {
            Ok(bytes) => bytes,
            Err(err) => {
                report.skipped_files += 1;
                report.push_warning(format!("无法读取 {}：{err}", file.relative));
                continue;
            }
        };
        let Some(text) = decode_text_bytes(&bytes) else {
            report.skipped_files += 1;
            report.push_warning(format!("{} 编码无法识别，已跳过", file.relative));
            continue;
        };
        let text = Zeroizing::new(text);
        let parsed = parse_xshell_ini(
            &text,
            &file.relative,
            &file.file_stem,
            file.group_path.as_deref(),
        );
        match parsed {
            Some(host) => report.hosts.push(host),
            None => {
                report.skipped_files += 1;
                report.push_warning(format!("{} 缺少有效主机地址，已跳过", file.relative));
            }
        }
    }
    report
}

/// Parses a **FinalShell** `conn/*.json` directory or exported session bundle directory.
pub fn parse_finalshell_directory(root: &Path) -> ClientImportReport {
    let mut report = ClientImportReport::default();
    if !root.is_dir() {
        report.push_warning(format!("目录不存在或无法读取：{}", root.display()));
        return report;
    }
    let conn_root = if root.join("conn").is_dir() {
        root.join("conn")
    } else {
        root.to_path_buf()
    };
    let mut files = Vec::new();
    collect_files_by_extension(&conn_root, &conn_root, "json", 0, &mut files, &mut report);
    for file in files {
        let bytes = match fs::read(&file.path) {
            Ok(bytes) => bytes,
            Err(err) => {
                report.skipped_files += 1;
                report.push_warning(format!("无法读取 {}：{err}", file.relative));
                continue;
            }
        };
        let bytes = Zeroizing::new(bytes.to_vec());
        let bytes_slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
        let mut value: Value = match serde_json::from_slice(bytes_slice) {
            Ok(value) => value,
            Err(err) => {
                report.skipped_files += 1;
                report.push_warning(format!("{} JSON 无效，已跳过：{err}", file.relative));
                continue;
            }
        };
        let before = report.hosts.len();
        parse_finalshell_value(
            &value,
            &file.relative,
            &file.file_stem,
            file.group_path.as_deref(),
            &mut report,
        );
        zeroize_json_secrets(&mut value);
        if report.hosts.len() == before {
            report.skipped_files += 1;
        }
    }
    report
}

struct CollectedFile {
    path: PathBuf,
    relative: String,
    file_stem: String,
    group_path: Option<String>,
}

fn collect_files_by_extension(
    root: &Path,
    dir: &Path,
    extension: &str,
    depth: usize,
    out: &mut Vec<CollectedFile>,
    report: &mut ClientImportReport,
) {
    if depth > MAX_WALK_DEPTH {
        report.push_warning(format!("目录层级过深，已跳过：{}", dir.display()));
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        report.push_warning(format!("无法读取目录：{}", dir.display()));
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_files_by_extension(root, &path, extension, depth + 1, out, report);
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let matches_ext = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case(extension));
        if !matches_ext {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let file_stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("")
            .trim()
            .to_owned();
        let group_path = path
            .parent()
            .and_then(|parent| parent.strip_prefix(root).ok())
            .map(|parent| {
                parent
                    .components()
                    .filter_map(|component| component.as_os_str().to_str())
                    .map(str::trim)
                    .filter(|segment| !segment.is_empty() && *segment != ".")
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .filter(|path| !path.is_empty());
        out.push(CollectedFile {
            path,
            relative,
            file_stem,
            group_path,
        });
    }
}

fn decode_text_bytes(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[lo, hi]| u16::from_le_bytes([*lo, *hi]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[hi, lo]| u16::from_be_bytes([*hi, *lo]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if bytes.len() >= 4 {
        let sample_len = bytes.len().min(64);
        let odd_zeroes = bytes[1..sample_len]
            .iter()
            .step_by(2)
            .filter(|&&b| b == 0)
            .count();
        let even_non_zero = bytes[..sample_len]
            .iter()
            .step_by(2)
            .filter(|&&b| b != 0)
            .count();
        if odd_zeroes >= sample_len / 6 && even_non_zero > 0 {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[lo, hi]| u16::from_le_bytes([*lo, *hi]))
                .collect();
            return Some(String::from_utf16_lossy(&units));
        }
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(bytes.to_vec()).ok()
}

fn parse_xshell_ini(
    text: &str,
    relative: &str,
    file_stem: &str,
    group_path: Option<&str>,
) -> Option<ImportedHost> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut credential_status = ImportCredentialStatus::None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with('#')
            || line.starts_with('[')
        {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let value = value.trim();
        if key.contains("password") || key.contains("passphrase") {
            if !value.is_empty() && looks_encrypted_secret(&key, value) {
                credential_status = ImportCredentialStatus::UnsupportedEncryptedBlob;
            } else if credential_status == ImportCredentialStatus::None {
                credential_status = ImportCredentialStatus::NeedsUserInput;
            }
            // Never keep imported credential plaintext in parser memory structures.
            continue;
        }
        entries.push((key, value.to_owned()));
    }

    let get_first = |keys: &[&str]| -> Option<String> {
        for key in keys {
            if let Some((_, value)) = entries
                .iter()
                .find(|(entry_key, value)| entry_key == key && !value.trim().is_empty())
            {
                return Some(value.trim().to_owned());
            }
        }
        None
    };

    let alias = file_stem.trim();
    if alias.is_empty() {
        return None;
    }
    let hostname = get_first(&["host", "hostname", "address"])?;
    let port = get_first(&["port"])
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| (1..=65535).contains(port))
        .unwrap_or(22);
    let user = get_first(&["username", "user"]);
    let mut tunnels = Vec::new();
    for (key, value) in &entries {
        if !key.contains("forward") && !key.contains("tunnel") {
            continue;
        }
        let hint = if key.contains("local") {
            Some(TunnelFlag::Local)
        } else if key.contains("remote") {
            Some(TunnelFlag::Remote)
        } else if key.contains("dynamic") || key.contains("socks") {
            Some(TunnelFlag::Dynamic)
        } else {
            None
        };
        for segment in value.split([';', '\n']) {
            if let Some(tunnel) = parse_tunnel_rule(segment, hint)
                && !tunnels.contains(&tunnel)
            {
                tunnels.push(tunnel);
            }
        }
    }
    Some(ImportedHost {
        alias: alias.to_owned(),
        hostname,
        port,
        user,
        group_path: group_path.map(str::to_owned),
        tunnels,
        credential_status,
        source_file: relative.to_owned(),
    })
}

fn parse_finalshell_value(
    value: &Value,
    relative: &str,
    file_stem: &str,
    base_group: Option<&str>,
    report: &mut ClientImportReport,
) {
    match value {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                parse_finalshell_item(
                    item,
                    relative,
                    &format!("{file_stem}-{}", index + 1),
                    base_group,
                    report,
                );
            }
        }
        Value::Object(map) => {
            let bundle_key = ["hosts", "connections", "sessions", "items"]
                .iter()
                .find(|key| map.get(**key).is_some_and(Value::is_array));
            if let Some(key) = bundle_key
                && let Some(items) = map.get(*key).and_then(Value::as_array)
            {
                for (index, item) in items.iter().enumerate() {
                    parse_finalshell_item(
                        item,
                        relative,
                        &format!("{file_stem}-{}", index + 1),
                        base_group,
                        report,
                    );
                }
                return;
            }
            parse_finalshell_item(value, relative, file_stem, base_group, report);
        }
        _ => report.push_warning(format!("{relative} 不是有效的主机配置对象，已跳过")),
    }
}

fn parse_finalshell_item(
    value: &Value,
    relative: &str,
    fallback_alias: &str,
    base_group: Option<&str>,
    report: &mut ClientImportReport,
) {
    let Value::Object(map) = value else {
        report.push_warning(format!("{relative} 包含非对象会话条目，已跳过"));
        return;
    };
    let string_field = |keys: &[&str]| -> Option<String> {
        for key in keys {
            match map.get(*key) {
                Some(Value::String(text)) if !text.trim().is_empty() => {
                    return Some(text.trim().to_owned());
                }
                Some(Value::Number(number)) => return Some(number.to_string()),
                _ => {}
            }
        }
        None
    };
    let alias = string_field(&["name", "alias", "session_name", "host_name", "title"])
        .unwrap_or_else(|| fallback_alias.trim().to_owned());
    if alias.is_empty() {
        report.push_warning(format!("{relative} 缺少会话名称，已跳过"));
        return;
    }
    let Some(hostname) = string_field(&["host", "hostname", "address", "ip", "host_ip"]) else {
        report.push_warning(format!("{relative} 会话 {alias} 缺少主机地址，已跳过"));
        return;
    };
    let port = map
        .get("port")
        .and_then(json_u16)
        .filter(|port| (1..=65535).contains(port))
        .unwrap_or(22);
    let user = string_field(&["user_name", "username", "user"]);
    let explicit_group = string_field(&[
        "group",
        "group_name",
        "groupName",
        "folder",
        "path",
        "parent",
    ])
    .map(|group| normalize_group_path(&group))
    .filter(|group| !group.is_empty());
    let group_path = explicit_group
        .or_else(|| base_group.map(normalize_group_path))
        .filter(|group| !group.is_empty());

    let mut tunnels = Vec::new();
    for key in [
        "tunnels",
        "port_forwarding",
        "port_forwarding_list",
        "portForwarding",
        "ssh_tunnels",
        "sshTunnels",
        "forwarding",
        "forwards",
    ] {
        if let Some(raw) = map.get(key) {
            collect_finalshell_tunnels(raw, &mut tunnels, report, relative);
        }
    }
    let credential_status = detect_credential_status(map.iter().filter_map(|(key, value)| {
        let lower = key.to_ascii_lowercase();
        let is_secret = lower.contains("password") || lower.contains("passphrase");
        if !is_secret {
            return None;
        }
        let text = value.as_str().unwrap_or("");
        Some((key.as_str(), text))
    }));
    report.hosts.push(ImportedHost {
        alias,
        hostname,
        port,
        user,
        group_path,
        tunnels,
        credential_status,
        source_file: relative.to_owned(),
    });
}

fn zeroize_json_strings(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => {
            for item in items {
                zeroize_json_strings(item);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                zeroize_json_strings(child);
            }
        }
        _ => {}
    }
}

fn zeroize_json_secrets(value: &mut Value) {
    match value {
        Value::Array(items) => {
            for item in items {
                zeroize_json_secrets(item);
            }
        }
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let lower = key.to_ascii_lowercase();
                if lower.contains("password") || lower.contains("passphrase") {
                    zeroize_json_strings(child);
                } else {
                    zeroize_json_secrets(child);
                }
            }
        }
        _ => {}
    }
}

fn json_u16(value: &Value) -> Option<u16> {
    match value {
        Value::Number(number) => number.as_u64().and_then(|n| u16::try_from(n).ok()),
        Value::String(text) => text.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn json_string_field(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        match map.get(*key) {
            Some(Value::String(text)) if !text.trim().is_empty() => {
                return Some(text.trim().to_owned());
            }
            Some(Value::Number(number)) => return Some(number.to_string()),
            _ => {}
        }
    }
    None
}

fn collect_finalshell_tunnels(
    raw: &Value,
    out: &mut Vec<ImportedTunnel>,
    report: &mut ClientImportReport,
    relative: &str,
) {
    match raw {
        Value::String(text) => {
            for segment in text.split([';', '\n']) {
                if let Some(tunnel) = parse_tunnel_rule(segment, None)
                    && !out.contains(&tunnel)
                {
                    out.push(tunnel);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(text) => {
                        if let Some(tunnel) = parse_tunnel_rule(text, None)
                            && !out.contains(&tunnel)
                        {
                            out.push(tunnel);
                        }
                    }
                    Value::Object(map) => {
                        if let Some(tunnel) = parse_finalshell_tunnel_object(map) {
                            if !out.contains(&tunnel) {
                                out.push(tunnel);
                            }
                        } else {
                            report
                                .push_warning(format!("{relative} 包含无法识别的隧道条目，已忽略"));
                        }
                    }
                    _ => {}
                }
            }
        }
        Value::Object(map) => {
            if let Some(tunnel) = parse_finalshell_tunnel_object(map)
                && !out.contains(&tunnel)
            {
                out.push(tunnel);
            }
        }
        _ => {}
    }
}

fn parse_finalshell_tunnel_object(map: &serde_json::Map<String, Value>) -> Option<ImportedTunnel> {
    if let Some(raw) = json_string_field(map, &["rule", "spec", "command", "value"])
        && let Some(tunnel) = parse_tunnel_rule(&raw, None)
    {
        return Some(tunnel);
    }
    let kind_raw = json_string_field(map, &["type", "kind", "flag", "mode", "direction"])?;
    let flag = parse_tunnel_flag(&kind_raw)?;
    match flag {
        TunnelFlag::Dynamic => {
            let bind_addr = json_string_field(
                map,
                &["local_host", "bind_addr", "bind_host", "listen_host"],
            )
            .unwrap_or_else(|| "127.0.0.1".to_owned());
            let bind_port = ["local_port", "bind_port", "listen_port", "port"]
                .iter()
                .find_map(|key| map.get(*key).and_then(json_u16))
                .filter(|port| (1..=65535).contains(port))?;
            Some(ImportedTunnel {
                kind: TunnelKind::Dynamic {
                    bind_addr,
                    bind_port,
                },
            })
        }
        TunnelFlag::Local | TunnelFlag::Remote => {
            let bind_addr = json_string_field(
                map,
                &[
                    "local_host",
                    "bind_addr",
                    "bind_host",
                    "listen_host",
                    "local_address",
                ],
            )
            .unwrap_or_else(|| "127.0.0.1".to_owned());
            let bind_port = ["local_port", "bind_port", "listen_port"]
                .iter()
                .find_map(|key| map.get(*key).and_then(json_u16))
                .filter(|port| (1..=65535).contains(port))?;
            let target_host = json_string_field(
                map,
                &[
                    "remote_host",
                    "target_host",
                    "dest_host",
                    "remote_address",
                    "host",
                ],
            )?;
            let target_port = ["remote_port", "target_port", "dest_port", "port"]
                .iter()
                .find_map(|key| map.get(*key).and_then(json_u16))
                .filter(|port| (1..=65535).contains(port))?;
            let kind = if flag == TunnelFlag::Local {
                TunnelKind::Local {
                    bind_addr,
                    bind_port,
                    target_host,
                    target_port,
                }
            } else {
                TunnelKind::Remote {
                    bind_addr,
                    bind_port,
                    target_host,
                    target_port,
                }
            };
            Some(ImportedTunnel { kind })
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TunnelFlag {
    Local,
    Remote,
    Dynamic,
}

fn parse_tunnel_flag(raw: &str) -> Option<TunnelFlag> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "l" | "-l" | "local" | "1" => Some(TunnelFlag::Local),
        "r" | "-r" | "remote" | "2" => Some(TunnelFlag::Remote),
        "d" | "-d" | "dynamic" | "socks" | "socks5" | "3" => Some(TunnelFlag::Dynamic),
        _ => None,
    }
}

fn parse_tunnel_rule(raw: &str, hint: Option<TunnelFlag>) -> Option<ImportedTunnel> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (flag, rest) = if let Some(rest) = lower.strip_prefix("-l").map(|_| &trimmed[2..]) {
        (Some(TunnelFlag::Local), rest.trim())
    } else if let Some(rest) = lower.strip_prefix("-r").map(|_| &trimmed[2..]) {
        (Some(TunnelFlag::Remote), rest.trim())
    } else if let Some(rest) = lower.strip_prefix("-d").map(|_| &trimmed[2..]) {
        (Some(TunnelFlag::Dynamic), rest.trim())
    } else if let Some((first, rest)) = trimmed.split_once(char::is_whitespace) {
        match first.to_ascii_lowercase().as_str() {
            "localforward" | "local_forward" => (Some(TunnelFlag::Local), rest.trim()),
            "remoteforward" | "remote_forward" => (Some(TunnelFlag::Remote), rest.trim()),
            "dynamicforward" | "dynamic_forward" => (Some(TunnelFlag::Dynamic), rest.trim()),
            _ => (hint, trimmed),
        }
    } else {
        (hint, trimmed)
    };
    let flag = flag?;
    let parts: Vec<&str> = rest
        .split(':')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    match flag {
        TunnelFlag::Dynamic => {
            let (bind_addr, bind_port) = match parts.as_slice() {
                [port] => ("127.0.0.1".to_owned(), parse_port(port)?),
                [addr, port] => ((*addr).to_owned(), parse_port(port)?),
                _ => return None,
            };
            Some(ImportedTunnel {
                kind: TunnelKind::Dynamic {
                    bind_addr,
                    bind_port,
                },
            })
        }
        TunnelFlag::Local | TunnelFlag::Remote => {
            let (bind_addr, bind_port, target_host, target_port) = match parts.as_slice() {
                [port, host, target_port] => (
                    "127.0.0.1".to_owned(),
                    parse_port(port)?,
                    (*host).to_owned(),
                    parse_port(target_port)?,
                ),
                [addr, port, host, target_port] => (
                    (*addr).to_owned(),
                    parse_port(port)?,
                    (*host).to_owned(),
                    parse_port(target_port)?,
                ),
                _ => return None,
            };
            let kind = if flag == TunnelFlag::Local {
                TunnelKind::Local {
                    bind_addr,
                    bind_port,
                    target_host,
                    target_port,
                }
            } else {
                TunnelKind::Remote {
                    bind_addr,
                    bind_port,
                    target_host,
                    target_port,
                }
            };
            Some(ImportedTunnel { kind })
        }
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    let port = raw.trim().parse::<u16>().ok()?;
    (1..=65535).contains(&port).then_some(port)
}

fn normalize_group_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn looks_encrypted_secret(key: &str, value: &str) -> bool {
    let key_lower = key.to_ascii_lowercase();
    if key_lower.contains("encrypted") || key_lower.contains("cipher") {
        return true;
    }
    let value = value.trim();
    let value_lower = value.to_ascii_lowercase();
    if value_lower.starts_with("enc:")
        || value_lower.starts_with("enc(")
        || value_lower.starts_with("encrypted:")
        || value_lower.starts_with("encrypted(")
        || value_lower.starts_with("base64:")
        || value_lower.starts_with("aes:")
    {
        return true;
    }
    value.len() >= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'=' || byte == b'/' || byte == b'+')
}

fn detect_credential_status<'a>(
    entries: impl Iterator<Item = (&'a str, &'a str)>,
) -> ImportCredentialStatus {
    let mut status = ImportCredentialStatus::None;
    for (key, value) in entries {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            if status == ImportCredentialStatus::None {
                status = ImportCredentialStatus::NeedsUserInput;
            }
            continue;
        }
        if looks_encrypted_secret(key, trimmed) {
            return ImportCredentialStatus::UnsupportedEncryptedBlob;
        }
        if status == ImportCredentialStatus::None {
            status = ImportCredentialStatus::NeedsUserInput;
        }
    }
    status
}

/// Deterministically merges `report` into `data` according to `policy`.
///
/// - Preserves all existing **Vault** entries and secrets; `MergeUpdate` only updates non-secret
///   connection fields (`hostname`, `port`, `user`, `group_id`) and adds missing **Tunnels**.
/// - New records receive IDs through [`VaultData::sync`] allocation and mark edit metadata.
/// - Duplicate aliases are matched case-insensitively and resolved deterministically in report
///   order.
pub fn apply_client_import(
    data: &mut VaultData,
    report: &ClientImportReport,
    policy: ClientImportConflictPolicy,
    now_secs: f64,
) -> ClientImportApplySummary {
    let now = now_secs.max(0.0) as u64;
    let mut summary = ClientImportApplySummary::default();

    for imported in &report.hosts {
        let alias = imported.alias.trim();
        let hostname = imported.hostname.trim();
        if alias.is_empty() || hostname.is_empty() {
            summary.skipped_hosts += 1;
            continue;
        }
        let existing_idx = data
            .hosts
            .iter()
            .position(|host| host.alias.eq_ignore_ascii_case(alias));

        match (existing_idx, policy) {
            (Some(_), ClientImportConflictPolicy::SkipDuplicate) => {
                summary.skipped_hosts += 1;
                continue;
            }
            (Some(idx), ClientImportConflictPolicy::MergeUpdate) => {
                let group_id = imported
                    .group_path
                    .as_deref()
                    .and_then(|path| ensure_group_path(data, path, now, &mut summary));
                let host = &mut data.hosts[idx];
                host.hostname = hostname.to_owned();
                host.port = Some(imported.port);
                if let Some(user) = imported
                    .user
                    .as_deref()
                    .map(str::trim)
                    .filter(|user| !user.is_empty())
                {
                    host.user = Some(user.to_owned());
                }
                if group_id.is_some() {
                    host.group_id = group_id;
                }
                let host_id = host.id;
                data.sync.edited("host", host_id.0, now);
                summary.updated_hosts += 1;
                add_tunnels_for_host(data, host_id, &imported.tunnels, now, &mut summary);
                continue;
            }
            (Some(_), ClientImportConflictPolicy::RenameImported) => {
                let unique_alias = generate_unique_alias(data, alias);
                let group_id = imported
                    .group_path
                    .as_deref()
                    .and_then(|path| ensure_group_path(data, path, now, &mut summary));
                let host_id =
                    insert_imported_host(data, &unique_alias, imported, hostname, group_id, now);
                summary.added_hosts += 1;
                add_tunnels_for_host(data, host_id, &imported.tunnels, now, &mut summary);
                continue;
            }
            (None, _) => {
                let group_id = imported
                    .group_path
                    .as_deref()
                    .and_then(|path| ensure_group_path(data, path, now, &mut summary));
                let host_id = insert_imported_host(data, alias, imported, hostname, group_id, now);
                summary.added_hosts += 1;
                add_tunnels_for_host(data, host_id, &imported.tunnels, now, &mut summary);
            }
        }
    }

    summary
}

fn generate_unique_alias(data: &VaultData, alias: &str) -> String {
    let mut candidate = format!("{alias}-imported");
    let mut counter = 2u32;
    while data
        .hosts
        .iter()
        .any(|host| host.alias.eq_ignore_ascii_case(&candidate))
    {
        candidate = format!("{alias}-imported-{counter}");
        counter = counter.saturating_add(1);
    }
    candidate
}

fn insert_imported_host(
    data: &mut VaultData,
    alias: &str,
    imported: &ImportedHost,
    hostname: &str,
    group_id: Option<GroupId>,
    now: u64,
) -> HostId {
    let mut next_id = data
        .hosts
        .iter()
        .map(|host| host.id.0)
        .filter(|&id| id < VAULT_HOST_ID_LIMIT)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let mut allocated = data.sync.allocate(next_id);
    while allocated == 0
        || allocated >= VAULT_HOST_ID_LIMIT
        || data.hosts.iter().any(|host| host.id.0 == allocated)
    {
        next_id = next_id.saturating_add(1) % VAULT_HOST_ID_LIMIT;
        if next_id == 0 {
            next_id = 1;
        }
        allocated = data.sync.allocate(next_id);
    }
    let host_id = HostId(allocated);
    let auth_mode = imported
        .credential_status
        .needs_credentials()
        .then_some(HostAuthMode::PasswordPrompt);
    data.hosts.push(VaultHostEntry {
        id: host_id,
        alias: alias.to_owned(),
        label: None,
        hostname: hostname.to_owned(),
        port: Some(imported.port),
        user: imported
            .user
            .as_deref()
            .map(str::trim)
            .filter(|user| !user.is_empty())
            .map(str::to_owned),
        environment: infer_environment(imported.group_path.as_deref()),
        group_id,
        tags: Vec::new(),
        jump_chain: None,
        auth_mode,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        password: None,
        passphrase: None,
        totp_secret: None,
        forward_agent: None,
        export_to_ssh_config: true,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: None,
        auto_record_session: None,
    });
    data.sync.edited("host", host_id.0, now);
    host_id
}

fn infer_environment(group_path: Option<&str>) -> Environment {
    let Some(path) = group_path else {
        return Environment::Dev;
    };
    let lower = path.to_ascii_lowercase();
    if lower.contains("prod") || path.contains("生产") {
        Environment::Prod
    } else if lower.contains("staging") || lower.contains("stage") || path.contains("预发") {
        Environment::Staging
    } else {
        Environment::Dev
    }
}

fn ensure_group_path(
    data: &mut VaultData,
    path: &str,
    now: u64,
    summary: &mut ClientImportApplySummary,
) -> Option<GroupId> {
    let segments: Vec<&str> = path
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect();
    if segments.is_empty() {
        return None;
    }
    let mut parent: Option<GroupId> = None;
    for segment in segments {
        let existing = data
            .groups
            .iter()
            .find(|group| group.parent_id == parent && group.name.eq_ignore_ascii_case(segment))
            .map(|group| group.id);
        if let Some(id) = existing {
            parent = Some(id);
            continue;
        }
        let mut next_id = data
            .groups
            .iter()
            .map(|group| group.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut allocated = data.sync.allocate(next_id);
        while allocated == 0 || data.groups.iter().any(|group| group.id.0 == allocated) {
            next_id = next_id.saturating_add(1);
            allocated = data.sync.allocate(next_id);
        }
        let id = GroupId(allocated);
        data.groups.push(HostGroup {
            id,
            name: segment.to_owned(),
            parent_id: parent,
        });
        data.sync.edited("group", id.0, now);
        summary.added_groups += 1;
        parent = Some(id);
    }
    parent
}

fn add_tunnels_for_host(
    data: &mut VaultData,
    host_id: HostId,
    tunnels: &[ImportedTunnel],
    now: u64,
    summary: &mut ClientImportApplySummary,
) {
    for imported in tunnels {
        let name = imported.name();
        if data.tunnels.iter().any(|tunnel| {
            tunnel.host_id == host_id && tunnel.name == name && tunnel.kind == imported.kind
        }) {
            continue;
        }
        let mut next_id = data
            .tunnels
            .iter()
            .map(|tunnel| tunnel.id.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut allocated = data.sync.allocate(next_id);
        while allocated == 0 || data.tunnels.iter().any(|tunnel| tunnel.id.0 == allocated) {
            next_id = next_id.saturating_add(1);
            allocated = data.sync.allocate(next_id);
        }
        let id = TunnelId(allocated);
        data.tunnels.push(TunnelRecord {
            id,
            host_id,
            name,
            kind: imported.kind.clone(),
            auto_start: false,
        });
        data.sync.edited("tunnel", id.0, now);
        summary.added_tunnels += 1;
    }
}

/// Returns `true` when `alias` collides (case-insensitively) with an existing **Vault** **Host**.
pub fn alias_conflicts_with_vault(data: &VaultData, alias: &str) -> bool {
    data.hosts
        .iter()
        .any(|host| host.alias.eq_ignore_ascii_case(alias.trim()))
}

/// Convenience helper for tests/UI previews: unique aliases already present in `data`.
pub fn existing_alias_set(data: &VaultData) -> HashSet<String> {
    data.hosts
        .iter()
        .map(|host| host.alias.to_ascii_lowercase())
        .collect()
}
