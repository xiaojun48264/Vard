//! Read-only `~/.ssh/config` importer (`ssh2-config`), **Vault** merge view, and opt-in
//! atomic managed export to `~/.ssh/config.d/vard.conf` (`ADR-0002`, Red Line #7).
//!
//! Safety invariant: user `~/.ssh/config` is opened strictly read-only and is NEVER modified
//! or overwritten by any function in this module.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use app_kernel::{
    Environment, GroupId, HostAuthMode, HostId, HostProxyMode, HostProxySummary, HostSource,
    HostSummary,
};
use ssh2_config::{ForwardAgent, ParseRule, SshConfig};

use crate::atomic_io::atomic_write_private;
use crate::model::VaultHostEntry;
use crate::vault::VaultError;

pub const MANAGED_VARD_CONF_HEADER: &str =
    "# Managed by Vard — DO NOT EDIT MANUALLY. Source of truth is the encrypted Vard Vault.";
pub const MANAGED_VARD_CONF_REL_PATH: &str = "config.d/vard.conf";
pub const SUGGESTED_INCLUDE_DIRECTIVE: &str = "Include config.d/vard.conf";

/// Non-fatal parse/read diagnostic isolated to an individual entry or included file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshConfigDiagnostic {
    pub source_path: PathBuf,
    pub line: Option<usize>,
    pub message: String,
}

impl std::fmt::Display for SshConfigDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(f, "{}:{line}: {}", self.source_path.display(), self.message),
            None => write!(f, "{}: {}", self.source_path.display(), self.message),
        }
    }
}

/// Host parsed strictly read-only from `~/.ssh/config` (and its `Include` tree).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedSshHost {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: Option<String>,
    pub identity_file: Option<String>,
    pub certificate_file: Option<String>,
    pub jump_chain: Vec<String>,
    pub forward_agent: Option<bool>,
    pub proxy_command: Option<String>,
}

/// Outcome of read-only `~/.ssh/config` import.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshConfigImportResult {
    pub hosts: Vec<ImportedSshHost>,
    pub diagnostics: Vec<SshConfigDiagnostic>,
    pub include_configured: bool,
}

/// Effective merged **Host** combining **Vault** overrides with read-only `~/.ssh/config` entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedHost {
    pub host_id: HostId,
    pub alias: String,
    pub label: String,
    pub hostname: String,
    pub port: u16,
    pub user: Option<String>,
    pub environment: Environment,
    pub group_id: Option<GroupId>,
    pub jump_chain: Vec<String>,
    pub auth_mode: HostAuthMode,
    pub has_saved_password: bool,
    pub has_saved_totp: bool,
    pub identity_file: Option<String>,
    pub certificate_file: Option<String>,
    pub fido2_application: Option<String>,
    pub fido2_require_pin: bool,
    pub forward_agent: Option<bool>,
    pub export_to_ssh_config: bool,
    pub strict_danger_guard: bool,
    pub auto_expect: bool,
    pub auto_tmux_session: Option<String>,
    pub tmux_control_mode: bool,
    pub proxy: HostProxySummary,
    pub tags: Vec<String>,
    pub source: HostSource,
}

impl MergedHost {
    pub fn to_summary(&self) -> HostSummary {
        HostSummary {
            host_id: self.host_id,
            alias: self.alias.clone(),
            label: self.label.clone(),
            hostname: self.hostname.clone(),
            port: self.port,
            user: self.user.clone(),
            environment: self.environment,
            group_id: self.group_id,
            jump_chain: self.jump_chain.clone(),
            auth_mode: self.auth_mode,
            has_saved_password: self.has_saved_password,
            has_saved_totp: self.has_saved_totp,
            identity_file: self.identity_file.clone(),
            certificate_file: self.certificate_file.clone(),
            certificate: None,
            fido2_application: self.fido2_application.clone(),
            fido2_require_pin: self.fido2_require_pin,
            forward_agent: self.forward_agent.unwrap_or(false),
            export_to_ssh_config: self.export_to_ssh_config,
            strict_danger_guard: self.strict_danger_guard,
            auto_expect: self.auto_expect,
            auto_tmux_session: self.auto_tmux_session.clone(),
            tmux_control_mode: self.tmux_control_mode,
            proxy: self.proxy.clone(),
            tags: self.tags.clone(),
            source: self.source.clone(),
        }
    }
}

/// Report returned after atomically exporting `~/.ssh/config.d/vard.conf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedExportReport {
    pub output_path: PathBuf,
    pub exported_count: usize,
    pub include_configured: bool,
    pub suggested_include_directive: String,
}

/// Imports `<home_dir>/.ssh/config` (and `Include` files) strictly read-only.
///
/// - Preserves comments and `Match` blocks without touching any file on disk.
/// - Isolates malformed stanzas or unreadable included files into `diagnostics` so valid hosts
///   and Vault records always continue loading.
/// - Skips Vard's own managed `config.d/vard.conf` so exported entries are never re-imported as
///   external read-only hosts.
pub fn import_ssh_config_readonly(home_dir: &Path) -> SshConfigImportResult {
    let ssh_dir = home_dir.join(".ssh");
    let root_config = ssh_dir.join("config");
    if !root_config.exists() {
        return SshConfigImportResult::default();
    }

    let managed_path = ssh_dir.join("config.d").join("vard.conf");
    let managed_canonical = fs::canonicalize(&managed_path).ok();

    let mut visited = HashSet::new();
    let mut diagnostics = Vec::new();
    let mut valid_stanzas = String::new();
    let mut include_configured = false;

    collect_config_file(
        &root_config,
        home_dir,
        &ssh_dir,
        &managed_path,
        managed_canonical.as_deref(),
        &mut visited,
        &mut valid_stanzas,
        &mut diagnostics,
        &mut include_configured,
    );

    if valid_stanzas.trim().is_empty() {
        return SshConfigImportResult {
            hosts: Vec::new(),
            diagnostics,
            include_configured,
        };
    }

    let mut cursor = Cursor::new(valid_stanzas.as_bytes());
    let parsed = match SshConfig::default()
        .home_dir(home_dir)
        .parse(&mut cursor, ParseRule::ALLOW_UNKNOWN_FIELDS)
    {
        Ok(cfg) => cfg,
        Err(err) => {
            diagnostics.push(SshConfigDiagnostic {
                source_path: root_config,
                line: None,
                message: format!("failed to parse combined SSH config: {err}"),
            });
            return SshConfigImportResult {
                hosts: Vec::new(),
                diagnostics,
                include_configured,
            };
        }
    };

    // Collect concrete (non-wildcard, non-negated) Host aliases in declaration order.
    let mut seen_aliases = HashSet::new();
    let mut ordered_aliases = Vec::new();
    for rule in parsed.get_hosts() {
        if rule.criteria.is_some() {
            // Match blocks affect query() resolution but are not standalone host entries.
            continue;
        }
        for clause in &rule.pattern {
            if clause.negated || is_wildcard_pattern(&clause.pattern) || clause.pattern.is_empty() {
                continue;
            }
            if seen_aliases.insert(clause.pattern.clone()) {
                ordered_aliases.push(clause.pattern.clone());
            }
        }
    }

    let mut hosts = Vec::with_capacity(ordered_aliases.len());
    for alias in ordered_aliases {
        let params = parsed.query(&alias);
        let hostname = params.host_name.unwrap_or_else(|| alias.clone());
        let port = params.port.unwrap_or(22);
        let identity_file = params
            .identity_file
            .and_then(|files| files.into_iter().next())
            .map(|p| p.to_string_lossy().into_owned());
        let certificate_file = params
            .certificate_file
            .and_then(|files| files.into_iter().next())
            .map(|p| p.to_string_lossy().into_owned());
        let jump_chain = params.proxy_jump.unwrap_or_default();
        let forward_agent = params
            .forward_agent
            .map(|fa| !matches!(fa, ForwardAgent::No));
        let proxy_command = params
            .proxy_command
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));

        hosts.push(ImportedSshHost {
            alias,
            hostname,
            port,
            user: params.user,
            identity_file,
            certificate_file,
            jump_chain,
            forward_agent,
            proxy_command,
        });
    }

    SshConfigImportResult {
        hosts,
        diagnostics,
        include_configured,
    }
}

/// Merges **Vault** hosts (primary source of truth) with read-only imported `~/.ssh/config` hosts.
///
/// On alias conflict, **Vault** fields override imported values while unset optional Vault fields
/// (empty `hostname`, `port: None`, `user: None`, `jump_chain: None`, `identity_file: None`,
/// `forward_agent: None`) inherit from the imported OpenSSH host.
pub fn merge_vault_and_ssh_hosts(
    vault_hosts: &[VaultHostEntry],
    imported_hosts: &[ImportedSshHost],
) -> Vec<MergedHost> {
    let imported_by_alias: HashMap<&str, &ImportedSshHost> = imported_hosts
        .iter()
        .map(|h| (h.alias.as_str(), h))
        .collect();

    let mut merged = Vec::with_capacity(vault_hosts.len() + imported_hosts.len());
    let mut overridden_aliases = HashSet::with_capacity(vault_hosts.len());

    for vh in vault_hosts {
        overridden_aliases.insert(vh.alias.as_str());
        if let Some(imported) = imported_by_alias.get(vh.alias.as_str()) {
            let hostname = if vh.hostname.is_empty() {
                imported.hostname.clone()
            } else {
                vh.hostname.clone()
            };
            let effective_identity = vh
                .identity_file
                .clone()
                .or_else(|| imported.identity_file.clone());
            let effective_certificate = vh
                .certificate_file
                .clone()
                .or_else(|| imported.certificate_file.clone());
            let has_saved_password = vh.password.as_ref().is_some_and(|p| !p.is_empty());
            let has_saved_totp = vh.totp_secret.as_ref().is_some_and(|s| !s.is_empty());
            let auth_mode = vh.auth_mode.unwrap_or_else(|| {
                if has_saved_password {
                    HostAuthMode::Password
                } else if effective_identity.as_deref().is_some_and(|s| !s.is_empty()) {
                    HostAuthMode::PrivateKey
                } else {
                    HostAuthMode::Agent
                }
            });
            merged.push(MergedHost {
                host_id: vh.id,
                alias: vh.alias.clone(),
                label: vh.label.clone().unwrap_or_else(|| vh.alias.clone()),
                hostname,
                port: vh.port.unwrap_or(imported.port),
                user: vh.user.clone().or_else(|| imported.user.clone()),
                environment: vh.environment,
                group_id: vh.group_id,
                jump_chain: vh
                    .jump_chain
                    .clone()
                    .unwrap_or_else(|| imported.jump_chain.clone()),
                auth_mode,
                has_saved_password,
                has_saved_totp,
                identity_file: effective_identity,
                certificate_file: effective_certificate,
                fido2_application: vh.fido2_application.clone(),
                fido2_require_pin: vh.fido2_require_pin,
                forward_agent: vh.forward_agent.or(imported.forward_agent),
                export_to_ssh_config: vh.export_to_ssh_config,
                strict_danger_guard: vh.strict_danger_guard,
                auto_expect: vh.auto_expect,
                auto_tmux_session: vh.auto_tmux_session.clone(),
                tmux_control_mode: vh.tmux_control_mode,
                proxy: vh
                    .proxy
                    .as_ref()
                    .map(crate::model::VaultProxyConfig::to_summary)
                    .unwrap_or_else(|| {
                        proxy_summary_from_command(imported.proxy_command.as_deref())
                    }),
                tags: vh.tags.clone(),
                source: HostSource::VaultOverridingSshConfig,
            });
        } else {
            let has_saved_password = vh.password.as_ref().is_some_and(|p| !p.is_empty());
            let has_saved_totp = vh.totp_secret.as_ref().is_some_and(|s| !s.is_empty());
            let auth_mode = vh.auth_mode.unwrap_or_else(|| {
                if has_saved_password {
                    HostAuthMode::Password
                } else if vh.identity_file.as_deref().is_some_and(|s| !s.is_empty()) {
                    HostAuthMode::PrivateKey
                } else {
                    HostAuthMode::Agent
                }
            });
            merged.push(MergedHost {
                host_id: vh.id,
                alias: vh.alias.clone(),
                label: vh.label.clone().unwrap_or_else(|| vh.alias.clone()),
                hostname: if vh.hostname.is_empty() {
                    vh.alias.clone()
                } else {
                    vh.hostname.clone()
                },
                port: vh.port.unwrap_or(22),
                user: vh.user.clone(),
                environment: vh.environment,
                group_id: vh.group_id,
                jump_chain: vh.jump_chain.clone().unwrap_or_default(),
                auth_mode,
                has_saved_password,
                has_saved_totp,
                identity_file: vh.identity_file.clone(),
                certificate_file: vh.certificate_file.clone(),
                fido2_application: vh.fido2_application.clone(),
                fido2_require_pin: vh.fido2_require_pin,
                forward_agent: vh.forward_agent,
                export_to_ssh_config: vh.export_to_ssh_config,
                strict_danger_guard: vh.strict_danger_guard,
                auto_expect: vh.auto_expect,
                auto_tmux_session: vh.auto_tmux_session.clone(),
                tmux_control_mode: vh.tmux_control_mode,
                proxy: vh
                    .proxy
                    .as_ref()
                    .map(crate::model::VaultProxyConfig::to_summary)
                    .unwrap_or_default(),
                tags: vh.tags.clone(),
                source: HostSource::Vault,
            });
        }
    }

    for imp in imported_hosts {
        if overridden_aliases.contains(imp.alias.as_str()) {
            continue;
        }
        let auth_mode = if imp.identity_file.as_deref().is_some_and(|s| !s.is_empty()) {
            HostAuthMode::PrivateKey
        } else {
            HostAuthMode::Agent
        };
        merged.push(MergedHost {
            host_id: synthetic_readonly_host_id(&imp.alias),
            alias: imp.alias.clone(),
            label: imp.alias.clone(),
            hostname: imp.hostname.clone(),
            port: imp.port,
            user: imp.user.clone(),
            environment: Environment::Dev,
            group_id: None,
            jump_chain: imp.jump_chain.clone(),
            auth_mode,
            has_saved_password: false,
            has_saved_totp: false,
            identity_file: imp.identity_file.clone(),
            certificate_file: imp.certificate_file.clone(),
            fido2_application: None,
            fido2_require_pin: false,
            forward_agent: imp.forward_agent,
            export_to_ssh_config: true,
            strict_danger_guard: false,
            auto_expect: false,
            auto_tmux_session: None,
            tmux_control_mode: false,
            proxy: proxy_summary_from_command(imp.proxy_command.as_deref()),
            tags: Vec::new(),
            source: HostSource::SshConfigReadOnly,
        });
    }

    merged
}

fn proxy_summary_from_command(cmd: Option<&str>) -> HostProxySummary {
    match cmd.map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => HostProxySummary {
            mode: HostProxyMode::ProxyCommand,
            host: None,
            port: None,
            username: None,
            has_saved_password: false,
            command: Some(c.to_owned()),
        },
        None => HostProxySummary::default(),
    }
}

/// Renders ONLY OpenSSH-compatible non-sensitive fields for managed `config.d/vard.conf` export.
///
/// Secrets (`password`, `passphrase`, `totp_secret`) and Vard-internal metadata (`environment`,
/// `tags`, `groups`, `snippets`) are strictly excluded.
pub fn render_managed_ssh_config(hosts: &[VaultHostEntry]) -> (String, usize) {
    let mut out = String::new();
    out.push_str(MANAGED_VARD_CONF_HEADER);
    out.push('\n');

    let mut exported = 0usize;
    for host in hosts {
        if !host.export_to_ssh_config {
            continue;
        }
        let Some(alias) = sanitize_ssh_token(&host.alias) else {
            continue;
        };
        let Some(hostname) = sanitize_ssh_token(&host.hostname) else {
            continue;
        };
        if alias.is_empty() || hostname.is_empty() {
            continue;
        }

        out.push('\n');
        out.push_str(&format!("Host {alias}\n"));
        out.push_str(&format!("    HostName {hostname}\n"));

        if let Some(port) = host.port {
            out.push_str(&format!("    Port {port}\n"));
        }
        if let Some(user) = host.user.as_deref().and_then(sanitize_ssh_token)
            && !user.is_empty()
        {
            out.push_str(&format!("    User {user}\n"));
        }
        if let Some(identity) = host.identity_file.as_deref().and_then(sanitize_ssh_value)
            && !identity.is_empty()
        {
            out.push_str(&format!("    IdentityFile {}\n", quote_ssh_arg(&identity)));
        }
        if let Some(cert_file) = host
            .certificate_file
            .as_deref()
            .and_then(sanitize_ssh_value)
            && !cert_file.is_empty()
        {
            out.push_str(&format!(
                "    CertificateFile {}\n",
                quote_ssh_arg(&cert_file)
            ));
        }
        if let Some(jumps) = &host.jump_chain {
            let clean_hops: Vec<String> = jumps
                .iter()
                .filter_map(|h| sanitize_ssh_token(h))
                .filter(|h| !h.is_empty())
                .collect();
            if !clean_hops.is_empty() {
                out.push_str(&format!("    ProxyJump {}\n", clean_hops.join(",")));
            }
        }
        if let Some(fa) = host.forward_agent {
            out.push_str(&format!(
                "    ForwardAgent {}\n",
                if fa { "yes" } else { "no" }
            ));
        }

        exported += 1;
    }

    (out, exported)
}

/// Atomically writes `<ssh_dir>/config.d/vard.conf` (`write temp + rename`, `0600`) without
/// ever modifying `<ssh_dir>/config`.
pub fn export_managed_ssh_config_atomic(
    ssh_dir: &Path,
    hosts: &[VaultHostEntry],
) -> Result<ManagedExportReport, VaultError> {
    let (rendered, exported_count) = render_managed_ssh_config(hosts);
    let output_path = ssh_dir.join("config.d").join("vard.conf");
    atomic_write_private(&output_path, rendered.as_bytes())?;

    let include_configured = check_ssh_config_includes_vard(&ssh_dir.join("config"));
    Ok(ManagedExportReport {
        output_path,
        exported_count,
        include_configured,
        suggested_include_directive: SUGGESTED_INCLUDE_DIRECTIVE.to_owned(),
    })
}

/// Checks read-only whether `<config_path>` already includes `config.d/vard.conf` (or a wildcard
/// such as `config.d/*.conf`). Never modifies `<config_path>`.
pub fn check_ssh_config_includes_vard(config_path: &Path) -> bool {
    let Ok(content) = fs::read_to_string(config_path) else {
        return false;
    };
    content.lines().any(include_line_matches_vard)
}

#[allow(clippy::too_many_arguments)]
fn collect_config_file(
    file_path: &Path,
    home_dir: &Path,
    ssh_dir: &Path,
    managed_path: &Path,
    managed_canonical: Option<&Path>,
    visited: &mut HashSet<PathBuf>,
    valid_stanzas: &mut String,
    diagnostics: &mut Vec<SshConfigDiagnostic>,
    include_configured: &mut bool,
) {
    let canonical = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    if is_managed_vard_path(&canonical, file_path, managed_path, managed_canonical) {
        return;
    }
    if !visited.insert(canonical) {
        return;
    }

    let content = match fs::read_to_string(file_path) {
        Ok(text) => text,
        Err(err) => {
            diagnostics.push(SshConfigDiagnostic {
                source_path: file_path.to_path_buf(),
                line: None,
                message: format!("unable to read SSH config file: {err}"),
            });
            return;
        }
    };

    if content.starts_with(MANAGED_VARD_CONF_HEADER) {
        return;
    }

    let stanzas = split_into_stanzas(&content);
    for stanza in stanzas {
        // Process Include directives recursively while keeping non-Include directives in the stanza.
        let mut stanza_without_includes = String::new();
        for (offset, raw_line) in stanza.text.lines().enumerate() {
            let line_no = stanza.start_line + offset;
            if let Some(patterns) = parse_include_directive(raw_line) {
                if include_line_matches_vard(raw_line) {
                    *include_configured = true;
                }
                for pattern in patterns {
                    let expanded = expand_include_pattern(&pattern, home_dir, ssh_dir);
                    let matches = match glob::glob(&expanded) {
                        Ok(paths) => paths,
                        Err(err) => {
                            diagnostics.push(SshConfigDiagnostic {
                                source_path: file_path.to_path_buf(),
                                line: Some(line_no),
                                message: format!("invalid Include glob `{pattern}`: {err}"),
                            });
                            continue;
                        }
                    };
                    let mut matched_paths: Vec<PathBuf> = matches.filter_map(Result::ok).collect();
                    matched_paths.sort();
                    for inc_path in matched_paths {
                        if inc_path.is_file() {
                            collect_config_file(
                                &inc_path,
                                home_dir,
                                ssh_dir,
                                managed_path,
                                managed_canonical,
                                visited,
                                valid_stanzas,
                                diagnostics,
                                include_configured,
                            );
                        }
                    }
                }
            } else {
                stanza_without_includes.push_str(raw_line);
                stanza_without_includes.push('\n');
            }
        }

        if stanza_without_includes.trim().is_empty() {
            continue;
        }

        let mut test_cursor = Cursor::new(stanza_without_includes.as_bytes());
        match SshConfig::default()
            .home_dir(home_dir)
            .parse(&mut test_cursor, ParseRule::ALLOW_UNKNOWN_FIELDS)
        {
            Ok(_) => {
                valid_stanzas.push_str(&stanza_without_includes);
                valid_stanzas.push('\n');
            }
            Err(err) => {
                diagnostics.push(SshConfigDiagnostic {
                    source_path: file_path.to_path_buf(),
                    line: Some(stanza.start_line),
                    message: format!("isolated malformed SSH config entry: {err}"),
                });
            }
        }
    }
}

struct Stanza {
    start_line: usize,
    text: String,
}

fn split_into_stanzas(content: &str) -> Vec<Stanza> {
    let mut stanzas = Vec::new();
    let mut current_start = 1usize;
    let mut current_text = String::new();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim_start();
        let is_boundary =
            starts_with_keyword(trimmed, "host") || starts_with_keyword(trimmed, "match");

        if is_boundary && !current_text.trim().is_empty() {
            stanzas.push(Stanza {
                start_line: current_start,
                text: std::mem::take(&mut current_text),
            });
            current_start = line_no;
        } else if current_text.is_empty() {
            current_start = line_no;
        }
        current_text.push_str(line);
        current_text.push('\n');
    }

    if !current_text.trim().is_empty() {
        stanzas.push(Stanza {
            start_line: current_start,
            text: current_text,
        });
    }

    stanzas
}

fn starts_with_keyword(trimmed: &str, keyword: &str) -> bool {
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    let Some(first) = trimmed
        .split(|c: char| c.is_whitespace() || c == '=')
        .next()
    else {
        return false;
    };
    first.eq_ignore_ascii_case(keyword)
}

fn parse_include_directive(raw_line: &str) -> Option<Vec<String>> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut parts = trimmed.splitn(2, |c: char| c.is_whitespace() || c == '=');
    let key = parts.next()?;
    if !key.eq_ignore_ascii_case("include") {
        return None;
    }
    let rest = parts.next()?.trim_start_matches(['=', ' ', '\t']);
    let patterns = split_ssh_args(rest);
    if patterns.is_empty() {
        None
    } else {
        Some(patterns)
    }
}

fn split_ssh_args(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => break,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn expand_include_pattern(pattern: &str, home_dir: &Path, ssh_dir: &Path) -> String {
    let path = if let Some(rest) = pattern.strip_prefix("~/") {
        home_dir.join(rest)
    } else if Path::new(pattern).is_absolute() {
        PathBuf::from(pattern)
    } else {
        ssh_dir.join(pattern)
    };
    path.to_string_lossy().into_owned()
}

fn include_line_matches_vard(raw_line: &str) -> bool {
    let Some(patterns) = parse_include_directive(raw_line) else {
        return false;
    };
    patterns.iter().any(|p| {
        let normalized = p.replace('\\', "/");
        normalized.ends_with("config.d/vard.conf")
            || normalized.ends_with("config.d/*.conf")
            || normalized.ends_with("config.d/*")
    })
}

fn is_managed_vard_path(
    canonical: &Path,
    raw_path: &Path,
    managed_path: &Path,
    managed_canonical: Option<&Path>,
) -> bool {
    if let Some(mc) = managed_canonical
        && canonical == mc
    {
        return true;
    }
    raw_path == managed_path
}

fn is_wildcard_pattern(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?')
}

fn sanitize_ssh_token(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '#')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sanitize_ssh_value(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn quote_ssh_arg(value: &str) -> String {
    if value.contains(char::is_whitespace) || value.contains(['"', '#']) {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        value.to_owned()
    }
}

fn synthetic_readonly_host_id(alias: &str) -> HostId {
    // Stable FNV-1a 64-bit hash with bit 63 set and bit 62 cleared (`0b10...`) so synthetic
    // read-only `~/.ssh/config` IDs never collide with Vault IDs (`< 1<<62`), inline ProxyJump
    // hops (`bit 62`), plugin-provider hosts (`bits 63 & 62`), or `LOCAL_SHELL_HOST_ID` (`u64::MAX`).
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in alias.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    HostId((hash & ((1u64 << 62) - 1)) | (1u64 << 63))
}
