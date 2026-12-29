//! Pure `Derive`-phase hierarchical **Host** tree builder for `Sidebar::virtual_rows`.

use std::collections::{BTreeMap, HashMap, HashSet};

use app_kernel::{GroupId, HostGroupSummary, HostId, HostSource, HostSummary};

use crate::{ExplorerTreeRow, TreeSectionKind};

/// Computes `"Root / Child"` display paths for every group with cycle protection.
pub fn build_group_paths(groups: &[HostGroupSummary]) -> HashMap<GroupId, String> {
    let by_id: HashMap<GroupId, &HostGroupSummary> = groups.iter().map(|g| (g.id, g)).collect();
    let mut paths = HashMap::with_capacity(groups.len());

    for group in groups {
        let mut chain = Vec::new();
        let mut cursor = Some(group.id);
        let mut visited = HashSet::new();
        while let Some(id) = cursor {
            if !visited.insert(id) {
                break;
            }
            let Some(g) = by_id.get(&id) else {
                break;
            };
            chain.push(g.name.as_str());
            cursor = g.parent_id;
        }
        chain.reverse();
        paths.insert(group.id, chain.join(" / "));
    }

    paths
}

/// Flattens multi-level **Host** groups, ungrouped **Vault** hosts, and read-only `~/.ssh/config`
/// hosts into a deterministic virtual-row vector.
pub fn build_tree_rows(
    groups: &[HostGroupSummary],
    hosts: &[HostSummary],
    collapsed_groups: &HashSet<GroupId>,
    collapsed_sections: &HashSet<TreeSectionKind>,
    selected_host_id: Option<HostId>,
    sidebar_filter: &str,
) -> Vec<ExplorerTreeRow> {
    let filter_terms: Vec<String> = sidebar_filter
        .split_whitespace()
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let filtering = !filter_terms.is_empty();
    let group_paths = if filtering {
        build_group_paths(groups)
    } else {
        HashMap::new()
    };

    let group_ids: HashSet<GroupId> = groups.iter().map(|g| g.id).collect();
    let mut child_groups: HashMap<Option<GroupId>, Vec<&HostGroupSummary>> = HashMap::new();
    for g in groups {
        let parent = g
            .parent_id
            .filter(|pid| group_ids.contains(pid) && *pid != g.id);
        child_groups.entry(parent).or_default().push(g);
    }
    for list in child_groups.values_mut() {
        list.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    let mut hosts_by_group: HashMap<GroupId, Vec<&HostSummary>> = HashMap::new();
    let mut ungrouped_vault: Vec<&HostSummary> = Vec::new();
    let mut ungrouped_ssh_ro: Vec<&HostSummary> = Vec::new();
    let mut plugin_provider_hosts: BTreeMap<(String, String), (String, Vec<&HostSummary>)> =
        BTreeMap::new();

    for h in hosts {
        if filtering && !host_matches_sidebar_filter(h, &group_paths, &filter_terms) {
            continue;
        }
        if let Some(gid) = h.group_id
            && group_ids.contains(&gid)
            && !h.source.is_plugin_provider()
        {
            hosts_by_group.entry(gid).or_default().push(h);
        } else {
            match &h.source {
                HostSource::SshConfigReadOnly => ungrouped_ssh_ro.push(h),
                HostSource::Vault | HostSource::VaultOverridingSshConfig => {
                    ungrouped_vault.push(h);
                }
                HostSource::PluginProvider {
                    provider_id,
                    provider_name,
                    ..
                } => {
                    let sort_key = (provider_name.to_ascii_lowercase(), provider_id.clone());
                    plugin_provider_hosts
                        .entry(sort_key)
                        .or_insert_with(|| (provider_name.clone(), Vec::new()))
                        .1
                        .push(h);
                }
            }
        }
    }

    for list in hosts_by_group.values_mut() {
        sort_hosts(list);
    }
    sort_hosts(&mut ungrouped_vault);
    sort_hosts(&mut ungrouped_ssh_ro);
    for (_, list) in plugin_provider_hosts.values_mut() {
        list.sort_by(|a, b| {
            let group_of = |h: &HostSummary| match &h.source {
                HostSource::PluginProvider { group_name, .. } => {
                    group_name.as_deref().unwrap_or("").to_ascii_lowercase()
                }
                _ => String::new(),
            };
            group_of(a)
                .cmp(&group_of(b))
                .then_with(|| {
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase())
                })
                .then_with(|| a.alias.cmp(&b.alias))
                .then_with(|| a.host_id.cmp(&b.host_id))
        });
    }

    let mut rows = Vec::new();
    let mut visited_groups = HashSet::new();
    let empty_collapsed = HashSet::new();
    let effective_collapsed_groups = if filtering {
        &empty_collapsed
    } else {
        collapsed_groups
    };

    // Ungrouped Vault Hosts render flat at root level directly above user groups (no default group header).
    for h in ungrouped_vault {
        rows.push(ExplorerTreeRow::Host {
            selected: selected_host_id == Some(h.host_id),
            host: h.clone(),
            depth: 0,
        });
    }

    if let Some(roots) = child_groups.get(&None) {
        for root in roots {
            if filtering
                && count_subtree_hosts(root.id, &child_groups, &hosts_by_group, &mut HashSet::new())
                    == 0
            {
                continue;
            }
            append_group_subtree(
                root,
                0,
                &child_groups,
                &hosts_by_group,
                effective_collapsed_groups,
                selected_host_id,
                &mut visited_groups,
                &mut rows,
            );
        }
    }

    if !ungrouped_ssh_ro.is_empty() {
        let collapsed =
            !filtering && collapsed_sections.contains(&TreeSectionKind::SshConfigReadOnly);
        rows.push(ExplorerTreeRow::Section {
            kind: TreeSectionKind::SshConfigReadOnly,
            title: "~/.ssh/config (只读)".to_owned(),
            collapsed,
            host_count: ungrouped_ssh_ro.len(),
        });
        if !collapsed {
            for h in ungrouped_ssh_ro {
                rows.push(ExplorerTreeRow::Host {
                    selected: selected_host_id == Some(h.host_id),
                    host: h.clone(),
                    depth: 0,
                });
            }
        }
    }

    for ((_, provider_id), (provider_name, provider_hosts)) in plugin_provider_hosts {
        if provider_hosts.is_empty() {
            continue;
        }
        let kind = TreeSectionKind::PluginProvider {
            provider_id,
            provider_name: provider_name.clone(),
        };
        let collapsed = !filtering && collapsed_sections.contains(&kind);
        rows.push(ExplorerTreeRow::Section {
            kind,
            title: format!("{provider_name} (只读)"),
            collapsed,
            host_count: provider_hosts.len(),
        });
        if !collapsed {
            for h in provider_hosts {
                rows.push(ExplorerTreeRow::Host {
                    selected: selected_host_id == Some(h.host_id),
                    host: h.clone(),
                    depth: 0,
                });
            }
        }
    }

    rows
}

fn host_matches_sidebar_filter(
    host: &HostSummary,
    group_paths: &HashMap<GroupId, String>,
    terms: &[String],
) -> bool {
    let env_tag = match host.environment {
        app_kernel::Environment::Dev => "dev",
        app_kernel::Environment::Staging => "staging",
        app_kernel::Environment::Prod => "prod",
    };
    let group_str = host
        .group_id
        .and_then(|gid| group_paths.get(&gid))
        .map(String::as_str)
        .unwrap_or("");
    let provider_str = match &host.source {
        HostSource::PluginProvider {
            provider_id,
            provider_name,
            group_name,
        } => format!(
            "{provider_id} {provider_name} {}",
            group_name.as_deref().unwrap_or("")
        ),
        _ => String::new(),
    };
    let haystack = format!(
        "{} {} {} {} {} {} {} {} {} {}",
        host.alias,
        host.label,
        host.hostname,
        host.port,
        host.user.as_deref().unwrap_or(""),
        host.tags.join(" "),
        host.jump_chain.join(" "),
        env_tag,
        group_str,
        provider_str,
    )
    .to_ascii_lowercase();
    terms.iter().all(|term| {
        let cleaned = term.trim_start_matches(['#', '@']);
        if term.starts_with("@jump") {
            !host.jump_chain.is_empty()
        } else {
            haystack.contains(cleaned)
        }
    })
}

fn sort_hosts(list: &mut [&HostSummary]) {
    list.sort_by(|a, b| {
        a.label
            .to_ascii_lowercase()
            .cmp(&b.label.to_ascii_lowercase())
            .then_with(|| a.alias.cmp(&b.alias))
            .then_with(|| a.host_id.cmp(&b.host_id))
    });
}

fn count_subtree_hosts(
    group_id: GroupId,
    child_groups: &HashMap<Option<GroupId>, Vec<&HostGroupSummary>>,
    hosts_by_group: &HashMap<GroupId, Vec<&HostSummary>>,
    visited: &mut HashSet<GroupId>,
) -> usize {
    if !visited.insert(group_id) {
        return 0;
    }
    let mut count = hosts_by_group.get(&group_id).map_or(0, Vec::len);
    if let Some(children) = child_groups.get(&Some(group_id)) {
        for child in children {
            count += count_subtree_hosts(child.id, child_groups, hosts_by_group, visited);
        }
    }
    count
}

#[allow(clippy::too_many_arguments)]
fn append_group_subtree(
    group: &HostGroupSummary,
    depth: u8,
    child_groups: &HashMap<Option<GroupId>, Vec<&HostGroupSummary>>,
    hosts_by_group: &HashMap<GroupId, Vec<&HostSummary>>,
    collapsed_groups: &HashSet<GroupId>,
    selected_host_id: Option<HostId>,
    visited_groups: &mut HashSet<GroupId>,
    out: &mut Vec<ExplorerTreeRow>,
) {
    if !visited_groups.insert(group.id) {
        return;
    }

    let collapsed = collapsed_groups.contains(&group.id);
    let host_count =
        count_subtree_hosts(group.id, child_groups, hosts_by_group, &mut HashSet::new());

    out.push(ExplorerTreeRow::Group {
        group_id: group.id,
        name: group.name.clone(),
        depth,
        collapsed,
        host_count,
    });

    if collapsed {
        return;
    }

    let next_depth = depth.saturating_add(1);
    if let Some(children) = child_groups.get(&Some(group.id)) {
        for child in children {
            append_group_subtree(
                child,
                next_depth,
                child_groups,
                hosts_by_group,
                collapsed_groups,
                selected_host_id,
                visited_groups,
                out,
            );
        }
    }

    if let Some(hosts) = hosts_by_group.get(&group.id) {
        for h in hosts {
            out.push(ExplorerTreeRow::Host {
                selected: selected_host_id == Some(h.host_id),
                host: (*h).clone(),
                depth: next_depth,
            });
        }
    }
}
