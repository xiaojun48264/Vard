//! Credential-isolated, bounded `host-provider` plugin sandbox (`ADR-0006`).
//!
//! Security & isolation guarantees:
//! - Intended to run exclusively on a background worker thread (NEVER on the Rune UI thread).
//! - Each provider executes `discoverHosts(ctx)` inside its own isolated `SyncPluginVm` bounded
//!   by `max_steps`, `slice_ms`, `max_heap_bytes`, and `max_source_bytes`.
//! - Input `ctx` contains ONLY non-sensitive metadata (`providerId`, `nowEpochSecs`, optional safe
//!   read-only `config`) and NEVER exposes **Vault** passwords, passphrases, private keys, TOTP
//!   seeds, or `VaultData`.
//! - Strict output validation enforces host count caps, port bounds (`1..=65535`), non-empty safe
//!   `alias`/`hostname`, string length caps, and per-provider error isolation.

use std::collections::{BTreeMap, HashSet};

use app_kernel::{
    Environment, HostProviderRefreshResult, PluginCapability, PluginHostEntry, PluginSettings,
};
use rune_psychoscript::Data;

use crate::PluginError;
use crate::manifest::DiscoveredPlugin;
use crate::vm::{SyncPluginVm, VmLimits};

/// Maximum number of **Host** entries one `host-provider` plugin may return per refresh.
pub const MAX_HOSTS_PER_PROVIDER: usize = 500;
/// Maximum byte length allowed for individual string fields produced by a `host-provider` plugin.
pub const MAX_PROVIDER_STRING_BYTES: usize = 256;
/// Maximum number of tags allowed per discovered **Host** entry.
pub const MAX_PROVIDER_TAGS: usize = 16;
/// Maximum number of `ProxyJump` hops allowed per discovered **Host** entry.
pub const MAX_PROVIDER_JUMP_HOPS: usize = 8;

/// Immutable snapshot of a trusted, enabled `host-provider` plugin shipped to the background
/// worker thread for off-UI-thread evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProviderInput {
    pub provider_id: String,
    pub provider_name: String,
    pub sha256: String,
    pub source: String,
    pub priority: i32,
}

/// Non-sensitive context passed into `discoverHosts(ctx)`.
///
/// Explicitly omits all **Vault** secrets, passwords, passphrases, private keys, and TOTP seeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProviderContext {
    pub provider_id: String,
    pub now_epoch_secs: u64,
    pub config: BTreeMap<String, String>,
}

impl HostProviderContext {
    pub fn new(provider_id: impl Into<String>, now_epoch_secs: u64) -> Self {
        Self {
            provider_id: provider_id.into(),
            now_epoch_secs,
            config: BTreeMap::new(),
        }
    }

    pub fn to_data(&self) -> Data {
        let mut root = BTreeMap::new();
        root.insert(
            "providerId".to_owned(),
            Data::String(self.provider_id.clone()),
        );
        root.insert(
            "nowEpochSecs".to_owned(),
            Data::Integer(self.now_epoch_secs.min(i64::MAX as u64) as i64),
        );
        let cfg_map: BTreeMap<String, Data> = self
            .config
            .iter()
            .map(|(k, v)| (k.clone(), Data::String(v.clone())))
            .collect();
        root.insert("config".to_owned(), Data::Map(cfg_map));
        Data::Map(root)
    }
}

/// Extracts only explicitly trusted, enabled external plugins declaring
/// [`PluginCapability::HostProvider`], ordered deterministically by `(priority, provider_id)`.
///
/// Untrusted (`PendingTrust`), modified (`ModifiedNeedsReapproval`), disabled, or invalid plugins
/// are strictly excluded and never evaluated.
pub fn extract_trusted_host_providers(
    discovered: &[DiscoveredPlugin],
    settings: &PluginSettings,
) -> Vec<HostProviderInput> {
    let mut providers = Vec::new();
    for plugin in discovered {
        if !plugin.is_trusted_external_and_enabled(settings) {
            continue;
        }
        let (Some(manifest), Some(sha256), Some(source)) =
            (&plugin.manifest, &plugin.sha256, &plugin.source)
        else {
            continue;
        };
        if !manifest
            .capabilities
            .contains(&PluginCapability::HostProvider)
        {
            continue;
        }
        let provider_name = if manifest.name.trim().is_empty() {
            manifest.id.clone()
        } else {
            manifest.name.trim().to_owned()
        };
        providers.push(HostProviderInput {
            provider_id: manifest.id.clone(),
            provider_name,
            sha256: sha256.clone(),
            source: source.clone(),
            priority: manifest.priority,
        });
    }
    providers.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.provider_id.cmp(&b.provider_id))
    });
    providers
}

/// Evaluates a single trusted `host-provider` plugin inside a fresh isolated [`SyncPluginVm`]
/// sandbox and validates its output against all safety caps.
pub fn evaluate_host_provider(
    input: &HostProviderInput,
    ctx: &HostProviderContext,
    limits: VmLimits,
) -> HostProviderRefreshResult {
    let module_name = format!("host-provider/{}", input.provider_id);
    let outcome = (|| -> Result<Vec<PluginHostEntry>, PluginError> {
        let mut vm = SyncPluginVm::load(&module_name, &input.source, limits, &["discoverHosts"])?;
        let arg = ctx.to_data();
        let raw = vm.call_export_data("discoverHosts", &arg)?;
        decode_host_provider_output(&input.provider_id, &raw)
    })();

    match outcome {
        Ok(hosts) => HostProviderRefreshResult {
            provider_id: input.provider_id.clone(),
            provider_name: input.provider_name.clone(),
            hosts,
            error: None,
            refreshed_epoch_secs: ctx.now_epoch_secs,
        },
        Err(err) => HostProviderRefreshResult {
            provider_id: input.provider_id.clone(),
            provider_name: input.provider_name.clone(),
            hosts: Vec::new(),
            error: Some(err.to_string()),
            refreshed_epoch_secs: ctx.now_epoch_secs,
        },
    }
}

/// Evaluates a batch of trusted `host-provider` plugins independently with strict per-provider
/// fault and execution-budget isolation.
pub fn evaluate_host_providers(
    inputs: &[HostProviderInput],
    now_epoch_secs: u64,
    limits: VmLimits,
) -> Vec<HostProviderRefreshResult> {
    evaluate_host_providers_with_configs(inputs, now_epoch_secs, limits, |_| BTreeMap::new())
}

/// Evaluates a batch of trusted `host-provider` plugins with per-provider non-secret config loaded
/// by the background caller (for example a credential-free local inventory file).
pub fn evaluate_host_providers_with_configs<F>(
    inputs: &[HostProviderInput],
    now_epoch_secs: u64,
    limits: VmLimits,
    config_for: F,
) -> Vec<HostProviderRefreshResult>
where
    F: Fn(&HostProviderInput) -> BTreeMap<String, String>,
{
    inputs
        .iter()
        .map(|input| {
            let mut ctx = HostProviderContext::new(input.provider_id.clone(), now_epoch_secs);
            ctx.config = config_for(input);
            evaluate_host_provider(input, &ctx, limits)
        })
        .collect()
}

fn decode_host_provider_output(
    provider_id: &str,
    raw: &Data,
) -> Result<Vec<PluginHostEntry>, PluginError> {
    let items: &[Data] = match raw {
        Data::List(list) => list.as_slice(),
        Data::Map(map) => match map.get("hosts") {
            Some(Data::List(list)) => list.as_slice(),
            Some(other) => {
                return Err(PluginError::RuntimeError(format!(
                    "host-provider `{provider_id}` field `hosts` must be an array, got {other:?}"
                )));
            }
            None => {
                return Err(PluginError::RuntimeError(format!(
                    "host-provider `{provider_id}` returned object missing required `hosts` array"
                )));
            }
        },
        other => {
            return Err(PluginError::RuntimeError(format!(
                "host-provider `{provider_id}` discoverHosts must return an array or {{ hosts: [...] }}, got {other:?}"
            )));
        }
    };

    if items.len() > MAX_HOSTS_PER_PROVIDER {
        return Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` returned {} hosts, exceeding maximum cap of {MAX_HOSTS_PER_PROVIDER}",
            items.len()
        )));
    }

    let mut out = Vec::with_capacity(items.len());
    let mut seen_aliases = HashSet::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let entry = decode_single_host_entry(provider_id, idx, item)?;
        if seen_aliases.insert(entry.alias.clone()) {
            out.push(entry);
        }
    }
    Ok(out)
}

fn decode_single_host_entry(
    provider_id: &str,
    idx: usize,
    raw: &Data,
) -> Result<PluginHostEntry, PluginError> {
    let Data::Map(map) = raw else {
        return Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} must be an object"
        )));
    };

    let alias = parse_required_token(map.get("alias"), provider_id, idx, "alias")?;
    let hostname = parse_required_token(map.get("hostname"), provider_id, idx, "hostname")?;
    let port = parse_optional_port(map.get("port"), provider_id, idx)?;

    let label = match parse_optional_display_string(map.get("label"), provider_id, idx, "label")? {
        Some(text) if !text.is_empty() => text,
        _ => alias.clone(),
    };

    let user = parse_optional_token(map.get("user"), provider_id, idx, "user")?;
    let environment = parse_optional_environment(map.get("environment"), provider_id, idx)?;

    let group_raw = map.get("group_name").or_else(|| map.get("groupName"));
    let group_name = parse_optional_display_string(group_raw, provider_id, idx, "group_name")?;

    let tags = parse_optional_tags(map.get("tags"), provider_id, idx)?;

    let jump_raw = map.get("jump_chain").or_else(|| map.get("jumpChain"));
    let jump_chain = parse_optional_jump_chain(jump_raw, provider_id, idx)?;

    Ok(PluginHostEntry {
        alias,
        label,
        hostname,
        port,
        user,
        environment,
        group_name,
        tags,
        jump_chain,
    })
}

fn parse_required_token(
    val: Option<&Data>,
    provider_id: &str,
    idx: usize,
    field: &str,
) -> Result<String, PluginError> {
    let Some(Data::String(raw)) = val else {
        return Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} missing required string `{field}`"
        )));
    };
    validate_safe_token(raw, provider_id, idx, field)
}

fn parse_optional_token(
    val: Option<&Data>,
    provider_id: &str,
    idx: usize,
    field: &str,
) -> Result<Option<String>, PluginError> {
    match val {
        None | Some(Data::Nil) => Ok(None),
        Some(Data::String(raw)) => {
            if raw.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(validate_safe_token(raw, provider_id, idx, field)?))
            }
        }
        Some(_) => Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} field `{field}` must be a string"
        ))),
    }
}

fn validate_safe_token(
    raw: &str,
    provider_id: &str,
    idx: usize,
    field: &str,
) -> Result<String, PluginError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} field `{field}` must not be empty"
        )));
    }
    if trimmed.len() > MAX_PROVIDER_STRING_BYTES {
        return Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} field `{field}` exceeds {MAX_PROVIDER_STRING_BYTES} bytes"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '#')
    {
        return Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} field `{field}` contains invalid whitespace or control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn parse_optional_display_string(
    val: Option<&Data>,
    provider_id: &str,
    idx: usize,
    field: &str,
) -> Result<Option<String>, PluginError> {
    match val {
        None | Some(Data::Nil) => Ok(None),
        Some(Data::String(raw)) => {
            let sanitized = sanitize_display_string(raw);
            if sanitized.is_empty() {
                Ok(None)
            } else {
                Ok(Some(sanitized))
            }
        }
        Some(_) => Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} field `{field}` must be a string"
        ))),
    }
}

fn sanitize_display_string(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= MAX_PROVIDER_STRING_BYTES {
        return trimmed.to_owned();
    }
    let mut end = MAX_PROVIDER_STRING_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].trim_end().to_owned()
}

fn parse_optional_port(
    val: Option<&Data>,
    provider_id: &str,
    idx: usize,
) -> Result<u16, PluginError> {
    match val {
        None | Some(Data::Nil) => Ok(22),
        Some(Data::Integer(n)) if (1..=65535).contains(n) => Ok(*n as u16),
        Some(Data::Number(f))
            if f.is_finite() && f.fract() == 0.0 && *f >= 1.0 && *f <= 65535.0 =>
        {
            Ok(*f as u16)
        }
        Some(_) => Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} field `port` must be an integer in 1..=65535"
        ))),
    }
}

fn parse_optional_environment(
    val: Option<&Data>,
    provider_id: &str,
    idx: usize,
) -> Result<Environment, PluginError> {
    match val {
        None | Some(Data::Nil) => Ok(Environment::Dev),
        Some(Data::String(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
            "" | "dev" | "development" => Ok(Environment::Dev),
            "staging" | "stage" => Ok(Environment::Staging),
            "prod" | "production" => Ok(Environment::Prod),
            other => Err(PluginError::RuntimeError(format!(
                "host-provider `{provider_id}` entry #{idx} invalid `environment` value `{other}`"
            ))),
        },
        Some(_) => Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} field `environment` must be a string"
        ))),
    }
}

fn parse_optional_tags(
    val: Option<&Data>,
    provider_id: &str,
    idx: usize,
) -> Result<Vec<String>, PluginError> {
    match val {
        None | Some(Data::Nil) => Ok(Vec::new()),
        Some(Data::List(items)) => {
            if items.len() > MAX_PROVIDER_TAGS {
                return Err(PluginError::RuntimeError(format!(
                    "host-provider `{provider_id}` entry #{idx} has {} tags, exceeding maximum cap of {MAX_PROVIDER_TAGS}",
                    items.len()
                )));
            }
            let mut tags = Vec::with_capacity(items.len());
            let mut seen = HashSet::with_capacity(items.len());
            for item in items {
                let Data::String(raw) = item else {
                    return Err(PluginError::RuntimeError(format!(
                        "host-provider `{provider_id}` entry #{idx} field `tags` must contain only strings"
                    )));
                };
                let cleaned = sanitize_display_string(raw);
                if !cleaned.is_empty() && seen.insert(cleaned.to_ascii_lowercase()) {
                    tags.push(cleaned);
                }
            }
            Ok(tags)
        }
        Some(_) => Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} field `tags` must be an array of strings"
        ))),
    }
}

fn parse_optional_jump_chain(
    val: Option<&Data>,
    provider_id: &str,
    idx: usize,
) -> Result<Vec<String>, PluginError> {
    match val {
        None | Some(Data::Nil) => Ok(Vec::new()),
        Some(Data::List(items)) => {
            if items.len() > MAX_PROVIDER_JUMP_HOPS {
                return Err(PluginError::RuntimeError(format!(
                    "host-provider `{provider_id}` entry #{idx} has {} jump_chain hops, exceeding maximum cap of {MAX_PROVIDER_JUMP_HOPS}",
                    items.len()
                )));
            }
            let mut hops = Vec::with_capacity(items.len());
            for item in items {
                let Data::String(raw) = item else {
                    return Err(PluginError::RuntimeError(format!(
                        "host-provider `{provider_id}` entry #{idx} field `jump_chain` must contain only strings"
                    )));
                };
                hops.push(validate_safe_token(raw, provider_id, idx, "jump_chain")?);
            }
            Ok(hops)
        }
        Some(_) => Err(PluginError::RuntimeError(format!(
            "host-provider `{provider_id}` entry #{idx} field `jump_chain` must be an array of strings"
        ))),
    }
}
