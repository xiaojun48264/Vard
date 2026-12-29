//! Pure `Derive`-phase `Cmd/Ctrl+K` fuzzy search and `#prod` / `@jump` pill filtering.

use std::collections::HashMap;

use app_kernel::{
    Environment, GroupId, HostSummary, PluginCommandContribution, WorkspacePresetSummary,
};

use crate::{
    FilterPill, QuickConnectCommandMatch, QuickConnectEntry, QuickConnectMatch,
    QuickConnectPresetMatch,
};

#[derive(Debug, Default)]
struct ParsedQuery {
    environments: Vec<Environment>,
    tag_filters: Vec<String>,
    require_jump_chain: bool,
    jump_hop_filters: Vec<String>,
    terms: Vec<String>,
}

fn parse_query(raw: &str, active_pills: &[FilterPill]) -> ParsedQuery {
    let mut parsed = ParsedQuery::default();

    for pill in active_pills {
        match pill {
            FilterPill::Prod => push_unique(&mut parsed.environments, Environment::Prod),
            FilterPill::Staging => push_unique(&mut parsed.environments, Environment::Staging),
            FilterPill::Dev => push_unique(&mut parsed.environments, Environment::Dev),
            FilterPill::JumpChain => parsed.require_jump_chain = true,
        }
    }

    for token in raw.split_whitespace() {
        if let Some(hash) = token.strip_prefix('#') {
            let lower = hash.to_ascii_lowercase();
            match lower.as_str() {
                "" => {}
                "prod" | "production" => push_unique(&mut parsed.environments, Environment::Prod),
                "staging" | "stage" => push_unique(&mut parsed.environments, Environment::Staging),
                "dev" | "development" => push_unique(&mut parsed.environments, Environment::Dev),
                other => parsed.tag_filters.push(other.to_owned()),
            }
        } else if let Some(at) = token.strip_prefix('@') {
            let lower = at.to_ascii_lowercase();
            if lower.is_empty() || lower == "jump" || lower == "jump:" {
                parsed.require_jump_chain = true;
            } else if let Some(hop) = lower.strip_prefix("jump:") {
                parsed.require_jump_chain = true;
                if !hop.is_empty() {
                    parsed.jump_hop_filters.push(hop.to_owned());
                }
            } else {
                parsed.require_jump_chain = true;
                parsed.jump_hop_filters.push(lower);
            }
        } else {
            parsed.terms.push(token.to_ascii_lowercase());
        }
    }

    parsed
}

fn push_unique<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// Computes deterministic fuzzy matches filtered by typed and toggled `#env`/`#tag`/`@jump` pills.
pub fn compute_quick_connect_matches(
    hosts: &[HostSummary],
    group_paths: &HashMap<GroupId, String>,
    query: &str,
    active_pills: &[FilterPill],
) -> Vec<QuickConnectMatch> {
    let parsed = parse_query(query, active_pills);
    let mut matches = Vec::new();

    for host in hosts {
        if !parsed.environments.is_empty() && !parsed.environments.contains(&host.environment) {
            continue;
        }
        if parsed.require_jump_chain && host.jump_chain.is_empty() {
            continue;
        }
        if !parsed.jump_hop_filters.iter().all(|hop_filter| {
            host.jump_chain
                .iter()
                .any(|hop| fuzzy_score(hop_filter, hop).is_some())
        }) {
            continue;
        }
        if !parsed.tag_filters.iter().all(|tag_filter| {
            host.tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(tag_filter))
        }) {
            continue;
        }

        let group_path = host.group_id.and_then(|gid| group_paths.get(&gid).cloned());

        let mut total_score: i32 = 0;
        let mut all_terms_matched = true;
        for term in &parsed.terms {
            if let Some(term_score) = score_host_term(term, host, group_path.as_deref()) {
                total_score = total_score.saturating_add(term_score);
            } else {
                all_terms_matched = false;
                break;
            }
        }
        if !all_terms_matched {
            continue;
        }

        matches.push(QuickConnectMatch {
            host: host.clone(),
            group_path,
            score: total_score,
        });
    }

    matches.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| {
                a.host
                    .label
                    .to_ascii_lowercase()
                    .cmp(&b.host.label.to_ascii_lowercase())
            })
            .then_with(|| a.host.alias.cmp(&b.host.alias))
            .then_with(|| a.host.host_id.cmp(&b.host.host_id))
    });

    matches
}

/// Computes deterministic fuzzy matches across both **Hosts** and trusted external plugin
/// `Cmd/Ctrl+K` commands, returning host matches, command matches, and the unified ordered entry
/// list for keyboard navigation and rendering.
pub fn compute_quick_connect_entries(
    hosts: &[HostSummary],
    group_paths: &HashMap<GroupId, String>,
    plugin_commands: &[PluginCommandContribution],
    query: &str,
    active_pills: &[FilterPill],
) -> (
    Vec<QuickConnectMatch>,
    Vec<QuickConnectCommandMatch>,
    Vec<QuickConnectEntry>,
) {
    let host_matches = compute_quick_connect_matches(hosts, group_paths, query, active_pills);
    let parsed = parse_query(query, active_pills);

    let host_only_filters = !parsed.environments.is_empty()
        || parsed.require_jump_chain
        || !parsed.tag_filters.is_empty();

    let mut command_matches = Vec::new();
    if !host_only_filters {
        for cmd in plugin_commands {
            let mut total_score: i32 = 0;
            let mut all_terms_matched = true;
            for term in &parsed.terms {
                if let Some(term_score) = score_plugin_command_term(term, cmd) {
                    total_score = total_score.saturating_add(term_score);
                } else {
                    all_terms_matched = false;
                    break;
                }
            }
            if !all_terms_matched {
                continue;
            }
            command_matches.push(QuickConnectCommandMatch {
                command: cmd.clone(),
                score: total_score,
            });
        }
    }

    command_matches.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| {
                a.command
                    .title
                    .to_ascii_lowercase()
                    .cmp(&b.command.title.to_ascii_lowercase())
            })
            .then_with(|| a.command.plugin_id.cmp(&b.command.plugin_id))
            .then_with(|| a.command.command_id.cmp(&b.command.command_id))
    });

    let mut entries = Vec::with_capacity(host_matches.len() + command_matches.len());
    if parsed.terms.is_empty() {
        for m in &host_matches {
            entries.push(QuickConnectEntry::Host(m.clone()));
        }
        for c in &command_matches {
            entries.push(QuickConnectEntry::PluginCommand(c.clone()));
        }
    } else {
        for m in &host_matches {
            entries.push(QuickConnectEntry::Host(m.clone()));
        }
        for c in &command_matches {
            entries.push(QuickConnectEntry::PluginCommand(c.clone()));
        }
        entries.sort_by(|a, b| {
            let (a_score, a_kind_rank, a_label) = match a {
                QuickConnectEntry::Host(m) => (m.score, 0u8, m.host.label.to_ascii_lowercase()),
                QuickConnectEntry::PluginCommand(c) => {
                    (c.score, 1u8, c.command.title.to_ascii_lowercase())
                }
                QuickConnectEntry::WorkspacePreset(p) => {
                    (p.score, 2u8, p.preset.name.to_ascii_lowercase())
                }
            };
            let (b_score, b_kind_rank, b_label) = match b {
                QuickConnectEntry::Host(m) => (m.score, 0u8, m.host.label.to_ascii_lowercase()),
                QuickConnectEntry::PluginCommand(c) => {
                    (c.score, 1u8, c.command.title.to_ascii_lowercase())
                }
                QuickConnectEntry::WorkspacePreset(p) => {
                    (p.score, 2u8, p.preset.name.to_ascii_lowercase())
                }
            };
            b_score
                .cmp(&a_score)
                .then_with(|| a_kind_rank.cmp(&b_kind_rank))
                .then_with(|| a_label.cmp(&b_label))
        });
    }

    (host_matches, command_matches, entries)
}

/// Computes fuzzy matches across Vault-persisted workspace layout presets for `Cmd/Ctrl+K`.
pub fn compute_quick_connect_preset_matches(
    presets: &[WorkspacePresetSummary],
    query: &str,
    active_pills: &[FilterPill],
) -> Vec<QuickConnectPresetMatch> {
    let parsed = parse_query(query, active_pills);
    let host_only_filters = !parsed.environments.is_empty()
        || parsed.require_jump_chain
        || !parsed.tag_filters.is_empty();
    if host_only_filters {
        return Vec::new();
    }
    let mut out = Vec::new();
    for preset in presets {
        let mut total_score = 0i32;
        let mut all_matched = true;
        for term in &parsed.terms {
            let best = fuzzy_score(term, &preset.name)
                .map(|s| s + 60)
                .or_else(|| fuzzy_score(term, "预设").map(|s| s + 30))
                .or_else(|| fuzzy_score(term, "preset").map(|s| s + 30))
                .or_else(|| fuzzy_score(term, "布局").map(|s| s + 30));
            if let Some(s) = best {
                total_score = total_score.saturating_add(s);
            } else {
                all_matched = false;
                break;
            }
        }
        if all_matched {
            out.push(QuickConnectPresetMatch {
                preset: preset.clone(),
                score: total_score,
            });
        }
    }
    out.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| {
                a.preset
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.preset.name.to_ascii_lowercase())
            })
            .then_with(|| a.preset.id.cmp(&b.preset.id))
    });
    out
}

fn score_plugin_command_term(term: &str, cmd: &PluginCommandContribution) -> Option<i32> {
    let mut best: Option<i32> = None;
    let mut consider = |field: &str, weight: i32| {
        if let Some(s) = fuzzy_score(term, field) {
            let weighted = s.saturating_add(weight);
            best = Some(best.map_or(weighted, |cur| cur.max(weighted)));
        }
    };

    consider(&cmd.title, 65);
    consider(&cmd.command_id, 50);
    for kw in &cmd.keywords {
        consider(kw, 45);
    }
    if !cmd.subtitle.is_empty() {
        consider(&cmd.subtitle, 30);
    }
    consider(&cmd.plugin_id, 20);

    best
}

fn score_host_term(term: &str, host: &HostSummary, group_path: Option<&str>) -> Option<i32> {
    let mut best: Option<i32> = None;
    let mut consider = |field: &str, weight: i32| {
        if let Some(s) = fuzzy_score(term, field) {
            let weighted = s.saturating_add(weight);
            best = Some(best.map_or(weighted, |cur| cur.max(weighted)));
        }
    };

    consider(&host.alias, 60);
    consider(&host.label, 55);
    consider(&host.hostname, 35);
    if let Some(user) = &host.user {
        consider(user, 20);
        let endpoint = format!("{user}@{}", host.hostname);
        consider(&endpoint, 30);
    }
    if let Some(gp) = group_path {
        consider(gp, 25);
    }
    for tag in &host.tags {
        consider(tag, 25);
    }
    for hop in &host.jump_chain {
        consider(hop, 20);
    }
    if let app_kernel::HostSource::PluginProvider {
        provider_id,
        provider_name,
        group_name,
    } = &host.source
    {
        consider(provider_name, 20);
        consider(provider_id, 15);
        if let Some(group) = group_name.as_deref() {
            consider(group, 18);
        }
    }

    best
}

/// Deterministic case-insensitive fuzzy scorer favoring exact > prefix > substring > word-boundary
/// subsequence matches.
pub fn fuzzy_score(needle_lower: &str, haystack: &str) -> Option<i32> {
    if needle_lower.is_empty() {
        return Some(0);
    }
    let hay_lower = haystack.to_ascii_lowercase();
    if hay_lower == needle_lower {
        return Some(500);
    }
    if hay_lower.starts_with(needle_lower) {
        return Some(360 - (hay_lower.len() as i32).min(100));
    }
    if let Some(pos) = hay_lower.find(needle_lower) {
        let boundary_bonus = if pos == 0 || is_word_sep(hay_lower.as_bytes()[pos - 1]) {
            60
        } else {
            0
        };
        return Some(240 + boundary_bonus - (pos as i32).min(80));
    }

    // Subsequence matching with consecutive & word-boundary bonuses.
    let mut score: i32 = 80;
    let hay_chars: Vec<char> = hay_lower.chars().collect();
    let mut h_idx = 0usize;
    let mut prev_match: Option<usize> = None;

    for nch in needle_lower.chars() {
        let mut found = None;
        while h_idx < hay_chars.len() {
            if hay_chars[h_idx] == nch {
                found = Some(h_idx);
                h_idx += 1;
                break;
            }
            h_idx += 1;
        }
        let idx = found?;
        if idx == 0 || is_word_sep_char(hay_chars[idx - 1]) {
            score += 24;
        }
        if let Some(prev) = prev_match {
            if idx == prev + 1 {
                score += 18;
            } else {
                score -= ((idx - prev - 1) as i32).min(12);
            }
        } else {
            score -= (idx as i32).min(20);
        }
        prev_match = Some(idx);
    }

    Some(score.max(1))
}

fn is_word_sep(b: u8) -> bool {
    matches!(b, b' ' | b'-' | b'_' | b'.' | b'/' | b'@' | b':')
}

fn is_word_sep_char(c: char) -> bool {
    matches!(c, ' ' | '-' | '_' | '.' | '/' | '@' | ':')
}
