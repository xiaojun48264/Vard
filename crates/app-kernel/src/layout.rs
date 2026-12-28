//! Serializable workspace **Tab** and **Pane** split-tree layout model and projections.
//!
//! Enforces canonical domain terminology (`GLOSSARY.md`):
//! - **Tab**: top-level container in the tab strip holding a binary split tree of **Panes**.
//! - **Pane**: single terminal viewport leaf inside a **Tab**.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{HostId, PaneId, TabId, TunnelId};

/// Current on-disk JSON schema version for workspace layouts.
pub const WORKSPACE_LAYOUT_VERSION: u32 = 1;
/// Lower bound for split divider ratios so no pane collapses to zero width/height.
pub const MIN_SPLIT_RATIO: f32 = 0.10;
/// Upper bound for split divider ratios so no pane collapses to zero width/height.
pub const MAX_SPLIT_RATIO: f32 = 0.90;

/// Stable identifier for an internal split node in a **Tab**'s split tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SplitId(pub u64);

/// Stable identifier for a detached workspace window holding torn-off **Tabs**.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DetachedWindowId(pub u64);

/// Stable identifier for a Vault-persisted named workspace layout preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct WorkspacePresetId(pub u64);

/// Leaf specification inside a [`WorkspacePresetNode`] capturing which **Host** (or local shell
/// when `host_id` is `None`) occupies the **Pane**, plus optional initial working directory and
/// `tmux` session override.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePresetLeaf {
    #[serde(default)]
    pub host_id: Option<HostId>,
    #[serde(default)]
    pub initial_dir: Option<String>,
    #[serde(default)]
    pub tmux_session: Option<String>,
}

/// Serializable binary split topology for a workspace layout preset preserving exact [`SplitAxis`]
/// and divider `ratio`s.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WorkspacePresetNode {
    Leaf(WorkspacePresetLeaf),
    Split {
        axis: SplitAxis,
        ratio: f32,
        first: Box<WorkspacePresetNode>,
        second: Box<WorkspacePresetNode>,
    },
}

impl PartialEq for WorkspacePresetNode {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Leaf(a), Self::Leaf(b)) => a == b,
            (
                Self::Split {
                    axis: a1,
                    ratio: r1,
                    first: f1,
                    second: s1,
                },
                Self::Split {
                    axis: a2,
                    ratio: r2,
                    first: f2,
                    second: s2,
                },
            ) => {
                a1 == a2
                    && clamp_split_ratio(*r1).to_bits() == clamp_split_ratio(*r2).to_bits()
                    && f1 == f2
                    && s1 == s2
            }
            _ => false,
        }
    }
}

impl Eq for WorkspacePresetNode {}

impl WorkspacePresetNode {
    /// Captures a [`SplitNode`] tree into a [`WorkspacePresetNode`] by mapping each leaf
    /// [`PaneId`] to its [`WorkspacePresetLeaf`] metadata.
    pub fn from_split_node(
        node: &SplitNode,
        map_leaf: &mut impl FnMut(PaneId) -> WorkspacePresetLeaf,
    ) -> Self {
        match node {
            SplitNode::Leaf(pane_id) => Self::Leaf(map_leaf(*pane_id)),
            SplitNode::Split {
                axis,
                ratio,
                first,
                second,
                ..
            } => Self::Split {
                axis: *axis,
                ratio: clamp_split_ratio(*ratio),
                first: Box::new(Self::from_split_node(first, map_leaf)),
                second: Box::new(Self::from_split_node(second, map_leaf)),
            },
        }
    }

    /// Counts the total number of **Pane** leaves in this preset tree.
    pub fn pane_count(&self) -> usize {
        match self {
            Self::Leaf(_) => 1,
            Self::Split { first, second, .. } => first.pane_count() + second.pane_count(),
        }
    }

    /// Collects distinct non-`None` [`HostId`]s referenced by leaves in deterministic DFS order.
    pub fn host_ids(&self) -> Vec<HostId> {
        let mut out = Vec::new();
        self.collect_host_ids(&mut out);
        out
    }

    fn collect_host_ids(&self, out: &mut Vec<HostId>) {
        match self {
            Self::Leaf(leaf) => {
                if let Some(id) = leaf.host_id
                    && !out.contains(&id)
                {
                    out.push(id);
                }
            }
            Self::Split { first, second, .. } => {
                first.collect_host_ids(out);
                second.collect_host_ids(out);
            }
        }
    }

    /// Remaps [`HostId`] references using `map` (used when merging Vault backups).
    pub fn remap_host_ids(&mut self, map: &HashMap<HostId, HostId>) {
        match self {
            Self::Leaf(leaf) => {
                if let Some(id) = leaf.host_id
                    && let Some(&mapped) = map.get(&id)
                {
                    leaf.host_id = Some(mapped);
                }
            }
            Self::Split { first, second, .. } => {
                first.remap_host_ids(map);
                second.remap_host_ids(map);
            }
        }
    }
}

/// Persisted named workspace layout preset stored inside `VaultData`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePresetRecord {
    pub id: WorkspacePresetId,
    pub name: String,
    pub root: WorkspacePresetNode,
    #[serde(default)]
    pub focused_leaf_index: usize,
    #[serde(default)]
    pub tunnel_ids: Vec<TunnelId>,
}

/// Read-only summary projection of a workspace preset for sidebar and `Cmd/Ctrl+K` display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspacePresetSummary {
    pub id: WorkspacePresetId,
    pub name: String,
    pub pane_count: usize,
    pub host_ids: Vec<HostId>,
    pub tunnel_ids: Vec<TunnelId>,
}

impl WorkspacePresetRecord {
    pub fn summary(&self) -> WorkspacePresetSummary {
        WorkspacePresetSummary {
            id: self.id,
            name: self.name.clone(),
            pane_count: self.root.pane_count(),
            host_ids: self.root.host_ids(),
            tunnel_ids: self.tunnel_ids.clone(),
        }
    }
}

/// Outcome returned when instantiating a [`WorkspacePresetNode`] as a new **Tab**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatePresetTabOutcome {
    pub tab_id: TabId,
    pub focused_pane_id: PaneId,
    /// Newly allocated `(PaneId, WorkspacePresetLeaf)` entries in DFS leaf order.
    pub leaves: Vec<(PaneId, WorkspacePresetLeaf)>,
    pub visibility: WorkspaceVisibilityDiff,
}

/// Orientation of a two-way split inside a **Tab**.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SplitAxis {
    /// Side-by-side panes (left | right) separated by a vertical divider.
    Horizontal,
    /// Stacked panes (top / bottom) separated by a horizontal divider.
    Vertical,
}

/// Recursive binary split tree inside a **Tab**.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum SplitNode {
    Leaf(PaneId),
    Split {
        id: SplitId,
        axis: SplitAxis,
        ratio: f32,
        first: Box<SplitNode>,
        second: Box<SplitNode>,
    },
}

impl SplitNode {
    /// Collects all **Pane** IDs in deterministic left-to-right / top-to-bottom DFS order.
    pub fn pane_ids(&self) -> Vec<PaneId> {
        let mut out = Vec::new();
        self.collect_panes(&mut out);
        out
    }

    fn collect_panes(&self, out: &mut Vec<PaneId>) {
        match self {
            Self::Leaf(id) => out.push(*id),
            Self::Split { first, second, .. } => {
                first.collect_panes(out);
                second.collect_panes(out);
            }
        }
    }

    pub fn contains_pane(&self, target: PaneId) -> bool {
        match self {
            Self::Leaf(id) => *id == target,
            Self::Split { first, second, .. } => {
                first.contains_pane(target) || second.contains_pane(target)
            }
        }
    }

    pub fn first_pane(&self) -> PaneId {
        match self {
            Self::Leaf(id) => *id,
            Self::Split { first, .. } => first.first_pane(),
        }
    }

    fn split_leaf(
        &mut self,
        target: PaneId,
        split_id: SplitId,
        axis: SplitAxis,
        new_pane_id: PaneId,
    ) -> bool {
        match self {
            Self::Leaf(id) if *id == target => {
                *self = Self::Split {
                    id: split_id,
                    axis,
                    ratio: 0.5,
                    first: Box::new(Self::Leaf(target)),
                    second: Box::new(Self::Leaf(new_pane_id)),
                };
                true
            }
            Self::Leaf(_) => false,
            Self::Split { first, second, .. } => {
                first.split_leaf(target, split_id, axis, new_pane_id)
                    || second.split_leaf(target, split_id, axis, new_pane_id)
            }
        }
    }

    fn set_ratio(&mut self, target: SplitId, next_ratio: f32) -> Option<Vec<PaneId>> {
        match self {
            Self::Leaf(_) => None,
            Self::Split {
                id,
                ratio,
                first,
                second,
                ..
            } => {
                if *id == target {
                    if (*ratio - next_ratio).abs() < 1e-4 {
                        return None;
                    }
                    *ratio = next_ratio;
                    let mut affected = Vec::new();
                    first.collect_panes(&mut affected);
                    second.collect_panes(&mut affected);
                    Some(affected)
                } else {
                    first
                        .set_ratio(target, next_ratio)
                        .or_else(|| second.set_ratio(target, next_ratio))
                }
            }
        }
    }

    fn sanitize(
        &mut self,
        max_pane: &mut u64,
        max_split: &mut u64,
        seen_panes: &mut HashSet<PaneId>,
        seen_splits: &mut HashSet<SplitId>,
    ) -> Result<(), LayoutDecodeError> {
        match self {
            Self::Leaf(pane_id) => {
                if !seen_panes.insert(*pane_id) {
                    return Err(LayoutDecodeError::InvalidStructure(format!(
                        "duplicate pane id {}",
                        pane_id.0
                    )));
                }
                *max_pane = (*max_pane).max(pane_id.0);
                Ok(())
            }
            Self::Split {
                id,
                ratio,
                first,
                second,
                ..
            } => {
                if !seen_splits.insert(*id) {
                    return Err(LayoutDecodeError::InvalidStructure(format!(
                        "duplicate split id {}",
                        id.0
                    )));
                }
                *max_split = (*max_split).max(id.0);
                *ratio = clamp_split_ratio(*ratio);
                first.sanitize(max_pane, max_split, seen_panes, seen_splits)?;
                second.sanitize(max_pane, max_split, seen_panes, seen_splits)
            }
        }
    }
}

enum RemovePaneStep {
    NotFound,
    RemovedRootLeaf,
    Collapsed {
        replacement: SplitNode,
        fallback_focus: PaneId,
    },
    Updated {
        fallback_focus: PaneId,
    },
}

fn remove_pane_from_node(node: &mut SplitNode, target: PaneId) -> RemovePaneStep {
    match node {
        SplitNode::Leaf(id) => {
            if *id == target {
                RemovePaneStep::RemovedRootLeaf
            } else {
                RemovePaneStep::NotFound
            }
        }
        SplitNode::Split { first, second, .. } => {
            match remove_pane_from_node(first, target) {
                RemovePaneStep::RemovedRootLeaf => {
                    let fallback = second.first_pane();
                    let replacement = std::mem::replace(second.as_mut(), SplitNode::Leaf(fallback));
                    return RemovePaneStep::Collapsed {
                        replacement,
                        fallback_focus: fallback,
                    };
                }
                RemovePaneStep::Collapsed {
                    replacement,
                    fallback_focus,
                } => {
                    *first.as_mut() = replacement;
                    return RemovePaneStep::Updated { fallback_focus };
                }
                RemovePaneStep::Updated { fallback_focus } => {
                    return RemovePaneStep::Updated { fallback_focus };
                }
                RemovePaneStep::NotFound => {}
            }

            match remove_pane_from_node(second, target) {
                RemovePaneStep::RemovedRootLeaf => {
                    let fallback = first.first_pane();
                    let replacement = std::mem::replace(first.as_mut(), SplitNode::Leaf(fallback));
                    RemovePaneStep::Collapsed {
                        replacement,
                        fallback_focus: fallback,
                    }
                }
                RemovePaneStep::Collapsed {
                    replacement,
                    fallback_focus,
                } => {
                    *second.as_mut() = replacement;
                    RemovePaneStep::Updated { fallback_focus }
                }
                RemovePaneStep::Updated { fallback_focus } => {
                    RemovePaneStep::Updated { fallback_focus }
                }
                RemovePaneStep::NotFound => RemovePaneStep::NotFound,
            }
        }
    }
}

/// Clamps any split ratio into `[MIN_SPLIT_RATIO, MAX_SPLIT_RATIO]` (falling back to `0.5` for NaN).
pub fn clamp_split_ratio(ratio: f32) -> f32 {
    if ratio.is_finite() {
        ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO)
    } else {
        0.5
    }
}

/// One top-level **Tab** in a workspace holding a split tree of **Panes**.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TabLayout {
    pub id: TabId,
    pub title: String,
    pub root: SplitNode,
    pub focused_pane_id: PaneId,
}

impl TabLayout {
    pub fn single_pane(id: TabId, pane_id: PaneId, title: impl Into<String>) -> Self {
        Self {
            id,
            title: title.into(),
            root: SplitNode::Leaf(pane_id),
            focused_pane_id: pane_id,
        }
    }

    pub fn pane_ids(&self) -> Vec<PaneId> {
        self.root.pane_ids()
    }
}

/// Read-only summary projection of a **Tab** exposed across Tier-2 feature boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabSummary {
    pub tab_id: TabId,
    pub title: String,
    pub pane_count: usize,
    pub focused_pane_id: PaneId,
    pub active: bool,
}

/// Detached workspace window created when a user tears off a **Tab** from the main `TabStrip`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DetachedWindowLayout {
    pub id: DetachedWindowId,
    pub tabs: Vec<TabLayout>,
    pub active_tab_id: TabId,
    pub drop_position: Option<[f32; 2]>,
}

impl DetachedWindowLayout {
    pub fn active_tab(&self) -> Option<&TabLayout> {
        self.tabs
            .iter()
            .find(|t| t.id == self.active_tab_id)
            .or_else(|| self.tabs.first())
    }

    pub fn focused_pane_id(&self) -> Option<PaneId> {
        self.active_tab().map(|t| t.focused_pane_id)
    }
}

/// Visibility delta produced by workspace mutations (switching, closing, or tearing off a **Tab**).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkspaceVisibilityDiff {
    pub hidden: Vec<PaneId>,
    pub shown: Vec<PaneId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateTabOutcome {
    pub tab_id: TabId,
    pub pane_id: PaneId,
    pub visibility: WorkspaceVisibilityDiff,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseTabOutcome {
    pub closed_tab_id: TabId,
    pub closed_pane_ids: Vec<PaneId>,
    pub new_active_tab_id: TabId,
    pub new_focused_pane_id: PaneId,
    pub visibility: WorkspaceVisibilityDiff,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitPaneOutcome {
    pub tab_id: TabId,
    pub split_id: SplitId,
    pub new_pane_id: PaneId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosePaneOutcome {
    pub closed_pane_id: PaneId,
    pub closed_tab_id: Option<TabId>,
    pub new_focused_pane_id: Option<PaneId>,
    pub visibility: WorkspaceVisibilityDiff,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TearOffTabOutcome {
    pub window_id: DetachedWindowId,
    pub tab_id: TabId,
    pub detached_pane_ids: Vec<PaneId>,
    pub new_active_tab_id: TabId,
    pub new_focused_pane_id: PaneId,
    pub visibility: WorkspaceVisibilityDiff,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReattachTabOutcome {
    pub window_id: DetachedWindowId,
    pub tab_id: TabId,
    pub focused_pane_id: PaneId,
    pub visibility: WorkspaceVisibilityDiff,
}

/// Error returned when decoding or validating a serialized [`WorkspaceLayout`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LayoutDecodeError {
    Json(String),
    UnsupportedVersion(u32),
    InvalidStructure(String),
}

impl fmt::Display for LayoutDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(msg) => write!(f, "invalid layout json: {msg}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported layout version: {v}"),
            Self::InvalidStructure(msg) => write!(f, "invalid layout structure: {msg}"),
        }
    }
}

impl std::error::Error for LayoutDecodeError {}

/// Complete serializable workspace layout: main **Tab** strip, nested split trees, focus pointers,
/// and detached torn-off windows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceLayout {
    pub version: u32,
    pub tabs: Vec<TabLayout>,
    pub active_tab_id: TabId,
    pub focused_pane_id: Option<PaneId>,
    #[serde(default)]
    pub detached_windows: Vec<DetachedWindowLayout>,
    pub next_tab_id: u64,
    pub next_pane_id: u64,
    pub next_split_id: u64,
    pub next_window_id: u64,
}

impl WorkspaceLayout {
    /// Creates an empty workspace layout with zero open **Tabs** (used before the user connects
    /// to a real remote SSH **Host**).
    pub fn empty() -> Self {
        Self {
            version: WORKSPACE_LAYOUT_VERSION,
            tabs: Vec::new(),
            active_tab_id: TabId(0),
            focused_pane_id: None,
            detached_windows: Vec::new(),
            next_tab_id: 1,
            next_pane_id: 1,
            next_split_id: 1,
            next_window_id: 1,
        }
    }

    pub fn single_pane(tab_id: TabId, pane_id: PaneId, title: impl Into<String>) -> Self {
        Self {
            version: WORKSPACE_LAYOUT_VERSION,
            tabs: vec![TabLayout::single_pane(tab_id, pane_id, title)],
            active_tab_id: tab_id,
            focused_pane_id: Some(pane_id),
            detached_windows: Vec::new(),
            next_tab_id: tab_id.0.saturating_add(1),
            next_pane_id: pane_id.0.saturating_add(1),
            next_split_id: 1,
            next_window_id: 1,
        }
    }

    pub fn active_tab(&self) -> Option<&TabLayout> {
        self.tabs.iter().find(|t| t.id == self.active_tab_id)
    }

    pub fn tab(&self, tab_id: TabId) -> Option<&TabLayout> {
        self.tabs.iter().find(|t| t.id == tab_id).or_else(|| {
            self.detached_windows
                .iter()
                .flat_map(|w| w.tabs.iter())
                .find(|t| t.id == tab_id)
        })
    }

    /// Returns a detached window layout by its identifier.
    pub fn detached_window(&self, id: DetachedWindowId) -> Option<&DetachedWindowLayout> {
        self.detached_windows.iter().find(|w| w.id == id)
    }

    /// Returns the detached window ID owning `pane_id`, if the pane lives in a secondary window.
    pub fn detached_window_for_pane(&self, pane_id: PaneId) -> Option<DetachedWindowId> {
        self.detached_windows
            .iter()
            .find(|w| w.tabs.iter().any(|t| t.root.contains_pane(pane_id)))
            .map(|w| w.id)
    }

    /// Returns the focused **Pane** ID of the main window's active **Tab**, independent of
    /// whether the global focus currently targets a detached secondary window.
    pub fn main_focused_pane_id(&self) -> Option<PaneId> {
        self.active_tab().map(|t| t.focused_pane_id)
    }

    pub fn set_tab_title(&mut self, tab_id: TabId, title: impl Into<String>) -> bool {
        let title = title.into();
        let mut changed = false;
        for tab in &mut self.tabs {
            if tab.id == tab_id && tab.title != title {
                tab.title = title.clone();
                changed = true;
            }
        }
        for win in &mut self.detached_windows {
            for tab in &mut win.tabs {
                if tab.id == tab_id && tab.title != title {
                    tab.title = title.clone();
                    changed = true;
                }
            }
        }
        changed
    }

    pub fn tab_summaries(&self) -> Vec<TabSummary> {
        self.tabs
            .iter()
            .map(|t| TabSummary {
                tab_id: t.id,
                title: t.title.clone(),
                pane_count: t.pane_ids().len(),
                focused_pane_id: t.focused_pane_id,
                active: t.id == self.active_tab_id,
            })
            .collect()
    }

    /// Returns all **Pane** IDs in the currently visible active **Tab**.
    pub fn visible_pane_ids(&self) -> Vec<PaneId> {
        self.active_tab()
            .map(TabLayout::pane_ids)
            .unwrap_or_default()
    }

    /// Returns all **Pane** IDs across all main **Tabs** and detached windows.
    pub fn all_pane_ids(&self) -> Vec<PaneId> {
        let mut out = Vec::new();
        for tab in &self.tabs {
            out.extend(tab.pane_ids());
        }
        for win in &self.detached_windows {
            for tab in &win.tabs {
                out.extend(tab.pane_ids());
            }
        }
        out
    }

    /// Returns the **Tab** ID owning `pane_id` across the main workspace and detached windows.
    pub fn tab_for_pane(&self, pane_id: PaneId) -> Option<TabId> {
        self.tabs
            .iter()
            .find(|t| t.root.contains_pane(pane_id))
            .map(|t| t.id)
            .or_else(|| {
                self.detached_windows
                    .iter()
                    .flat_map(|w| w.tabs.iter())
                    .find(|t| t.root.contains_pane(pane_id))
                    .map(|t| t.id)
            })
    }

    fn alloc_tab_id(&mut self) -> TabId {
        let id = TabId(self.next_tab_id.max(1));
        self.next_tab_id = id.0.saturating_add(1);
        id
    }

    fn alloc_pane_id(&mut self) -> PaneId {
        let id = PaneId(self.next_pane_id.max(1));
        self.next_pane_id = id.0.saturating_add(1);
        id
    }

    fn alloc_split_id(&mut self) -> SplitId {
        let id = SplitId(self.next_split_id.max(1));
        self.next_split_id = id.0.saturating_add(1);
        id
    }

    fn alloc_window_id(&mut self) -> DetachedWindowId {
        let id = DetachedWindowId(self.next_window_id.max(1));
        self.next_window_id = id.0.saturating_add(1);
        id
    }

    /// Creates a new **Tab** with one initial **Pane**, activates it, and returns the visibility diff.
    pub fn create_tab(&mut self, title: Option<String>) -> CreateTabOutcome {
        let hidden = self.visible_pane_ids();
        let tab_id = self.alloc_tab_id();
        let pane_id = self.alloc_pane_id();
        let resolved_title = title.unwrap_or_else(|| format!("Tab {}", tab_id.0));
        self.tabs
            .push(TabLayout::single_pane(tab_id, pane_id, resolved_title));
        self.active_tab_id = tab_id;
        self.focused_pane_id = Some(pane_id);
        CreateTabOutcome {
            tab_id,
            pane_id,
            visibility: WorkspaceVisibilityDiff {
                hidden,
                shown: vec![pane_id],
            },
        }
    }

    /// Switches active **Tab**, returning `Some(WorkspaceVisibilityDiff)` if the active **Tab** changed.
    pub fn switch_tab(&mut self, tab_id: TabId) -> Option<WorkspaceVisibilityDiff> {
        if self.active_tab_id == tab_id {
            return None;
        }
        let target = self.tabs.iter().find(|t| t.id == tab_id)?;
        let shown = target.pane_ids();
        let next_focus = if target.root.contains_pane(target.focused_pane_id) {
            target.focused_pane_id
        } else {
            target.root.first_pane()
        };
        let hidden = self.visible_pane_ids();
        self.active_tab_id = tab_id;
        self.focused_pane_id = Some(next_focus);
        Some(WorkspaceVisibilityDiff { hidden, shown })
    }

    /// Closes `tab_id` if at least one other **Tab** remains in the main workspace.
    pub fn close_tab(&mut self, tab_id: TabId) -> Option<CloseTabOutcome> {
        if self.tabs.len() <= 1 {
            return None;
        }
        let idx = self.tabs.iter().position(|t| t.id == tab_id)?;
        let was_active = self.active_tab_id == tab_id;
        let removed = self.tabs.remove(idx);
        let closed_pane_ids = removed.pane_ids();

        let mut visibility = WorkspaceVisibilityDiff::default();
        if was_active {
            let next_idx = idx.min(self.tabs.len() - 1);
            let next_tab = &self.tabs[next_idx];
            self.active_tab_id = next_tab.id;
            let next_focus = if next_tab.root.contains_pane(next_tab.focused_pane_id) {
                next_tab.focused_pane_id
            } else {
                next_tab.root.first_pane()
            };
            self.focused_pane_id = Some(next_focus);
            visibility.shown = next_tab.pane_ids();
        }

        let new_focused_pane_id = self
            .focused_pane_id
            .unwrap_or_else(|| self.tabs[0].root.first_pane());

        Some(CloseTabOutcome {
            closed_tab_id: tab_id,
            closed_pane_ids,
            new_active_tab_id: self.active_tab_id,
            new_focused_pane_id,
            visibility,
        })
    }

    /// Closes the sole remaining **Tab**, transitioning the workspace cleanly to an empty state
    /// (`tabs.is_empty()`, `focused_pane_id == None`).
    pub fn close_last_tab_to_empty(&mut self, tab_id: TabId) -> Option<Vec<PaneId>> {
        if self.tabs.len() != 1 || self.tabs[0].id != tab_id {
            return None;
        }
        let removed = self.tabs.remove(0);
        self.active_tab_id = TabId(0);
        self.focused_pane_id = None;
        Some(removed.pane_ids())
    }

    /// Creates a new active **Tab** reproducing the exact split-tree topology (`SplitAxis` and
    /// clamped `ratio`s) from `preset_root`, allocating fresh `SplitId`s and `PaneId`s.
    pub fn create_tab_from_preset(
        &mut self,
        title: impl Into<String>,
        preset_root: &WorkspacePresetNode,
        focused_leaf_index: usize,
    ) -> CreatePresetTabOutcome {
        let hidden = self
            .active_tab()
            .map(TabLayout::pane_ids)
            .unwrap_or_default();
        let tab_id = self.alloc_tab_id();
        let mut leaves = Vec::new();
        let root = self.instantiate_preset_node(preset_root, &mut leaves);
        let focused_pane_id = leaves
            .get(focused_leaf_index)
            .or_else(|| leaves.first())
            .map(|(pane_id, _)| *pane_id)
            .unwrap_or_else(|| root.first_pane());
        let shown: Vec<PaneId> = leaves.iter().map(|(id, _)| *id).collect();
        self.tabs.push(TabLayout {
            id: tab_id,
            title: title.into(),
            root,
            focused_pane_id,
        });
        self.active_tab_id = tab_id;
        self.focused_pane_id = Some(focused_pane_id);
        CreatePresetTabOutcome {
            tab_id,
            focused_pane_id,
            leaves,
            visibility: WorkspaceVisibilityDiff { hidden, shown },
        }
    }

    fn instantiate_preset_node(
        &mut self,
        node: &WorkspacePresetNode,
        leaves: &mut Vec<(PaneId, WorkspacePresetLeaf)>,
    ) -> SplitNode {
        match node {
            WorkspacePresetNode::Leaf(leaf) => {
                let pane_id = self.alloc_pane_id();
                leaves.push((pane_id, leaf.clone()));
                SplitNode::Leaf(pane_id)
            }
            WorkspacePresetNode::Split {
                axis,
                ratio,
                first,
                second,
            } => {
                let split_id = self.alloc_split_id();
                let first_node = self.instantiate_preset_node(first, leaves);
                let second_node = self.instantiate_preset_node(second, leaves);
                SplitNode::Split {
                    id: split_id,
                    axis: *axis,
                    ratio: clamp_split_ratio(*ratio),
                    first: Box::new(first_node),
                    second: Box::new(second_node),
                }
            }
        }
    }

    /// Splits `target_pane_id` along `axis`, creating and focusing a new sibling **Pane**.
    pub fn split_pane(
        &mut self,
        target_pane_id: PaneId,
        axis: SplitAxis,
    ) -> Option<SplitPaneOutcome> {
        if let Some(tab_idx) = self
            .tabs
            .iter()
            .position(|t| t.root.contains_pane(target_pane_id))
        {
            let split_id = self.alloc_split_id();
            let new_pane_id = self.alloc_pane_id();
            let tab = &mut self.tabs[tab_idx];
            if !tab
                .root
                .split_leaf(target_pane_id, split_id, axis, new_pane_id)
            {
                return None;
            }
            tab.focused_pane_id = new_pane_id;
            let tab_id = tab.id;
            if self.active_tab_id == tab_id {
                self.focused_pane_id = Some(new_pane_id);
            }
            return Some(SplitPaneOutcome {
                tab_id,
                split_id,
                new_pane_id,
            });
        }

        let (win_idx, tab_idx) = self
            .detached_windows
            .iter()
            .enumerate()
            .find_map(|(wi, w)| {
                w.tabs
                    .iter()
                    .position(|t| t.root.contains_pane(target_pane_id))
                    .map(|ti| (wi, ti))
            })?;
        let split_id = self.alloc_split_id();
        let new_pane_id = self.alloc_pane_id();
        let tab = &mut self.detached_windows[win_idx].tabs[tab_idx];
        if !tab
            .root
            .split_leaf(target_pane_id, split_id, axis, new_pane_id)
        {
            return None;
        }
        tab.focused_pane_id = new_pane_id;
        let tab_id = tab.id;
        self.detached_windows[win_idx].active_tab_id = tab_id;
        self.focused_pane_id = Some(new_pane_id);
        Some(SplitPaneOutcome {
            tab_id,
            split_id,
            new_pane_id,
        })
    }

    /// Closes `pane_id`, collapsing its parent split into its sibling and falling back focus.
    /// If `pane_id` is the sole **Pane** in its **Tab** and other **Tabs** exist, closes the **Tab**.
    /// Refuses closing the last remaining **Pane** in the last remaining **Tab** of the main
    /// workspace; closing the last **Pane** of a detached window closes that detached window cleanly.
    pub fn close_pane(&mut self, pane_id: PaneId) -> Option<ClosePaneOutcome> {
        if let Some(tab_idx) = self.tabs.iter().position(|t| t.root.contains_pane(pane_id)) {
            let tab_id = self.tabs[tab_idx].id;

            return match remove_pane_from_node(&mut self.tabs[tab_idx].root, pane_id) {
                RemovePaneStep::NotFound => None,
                RemovePaneStep::RemovedRootLeaf => {
                    let closed = self.close_tab(tab_id)?;
                    Some(ClosePaneOutcome {
                        closed_pane_id: pane_id,
                        closed_tab_id: Some(tab_id),
                        new_focused_pane_id: Some(closed.new_focused_pane_id),
                        visibility: closed.visibility,
                    })
                }
                RemovePaneStep::Collapsed {
                    replacement,
                    fallback_focus,
                } => {
                    let tab = &mut self.tabs[tab_idx];
                    tab.root = replacement;
                    if tab.focused_pane_id == pane_id
                        || !tab.root.contains_pane(tab.focused_pane_id)
                    {
                        tab.focused_pane_id = fallback_focus;
                    }
                    let next_focus = if self.active_tab_id == tab_id {
                        self.focused_pane_id = Some(tab.focused_pane_id);
                        Some(tab.focused_pane_id)
                    } else {
                        self.focused_pane_id
                    };
                    Some(ClosePaneOutcome {
                        closed_pane_id: pane_id,
                        closed_tab_id: None,
                        new_focused_pane_id: next_focus,
                        visibility: WorkspaceVisibilityDiff::default(),
                    })
                }
                RemovePaneStep::Updated { fallback_focus } => {
                    let tab = &mut self.tabs[tab_idx];
                    if tab.focused_pane_id == pane_id
                        || !tab.root.contains_pane(tab.focused_pane_id)
                    {
                        tab.focused_pane_id = fallback_focus;
                    }
                    let next_focus = if self.active_tab_id == tab_id {
                        self.focused_pane_id = Some(tab.focused_pane_id);
                        Some(tab.focused_pane_id)
                    } else {
                        self.focused_pane_id
                    };
                    Some(ClosePaneOutcome {
                        closed_pane_id: pane_id,
                        closed_tab_id: None,
                        new_focused_pane_id: next_focus,
                        visibility: WorkspaceVisibilityDiff::default(),
                    })
                }
            };
        }

        let (win_idx, tab_idx) = self
            .detached_windows
            .iter()
            .enumerate()
            .find_map(|(wi, w)| {
                w.tabs
                    .iter()
                    .position(|t| t.root.contains_pane(pane_id))
                    .map(|ti| (wi, ti))
            })?;
        let tab_id = self.detached_windows[win_idx].tabs[tab_idx].id;

        match remove_pane_from_node(
            &mut self.detached_windows[win_idx].tabs[tab_idx].root,
            pane_id,
        ) {
            RemovePaneStep::NotFound => None,
            RemovePaneStep::RemovedRootLeaf => {
                self.detached_windows[win_idx].tabs.remove(tab_idx);
                let next_focus = if self.detached_windows[win_idx].tabs.is_empty() {
                    self.detached_windows.remove(win_idx);
                    self.main_focused_pane_id()
                } else {
                    let next_tab_idx = tab_idx.min(self.detached_windows[win_idx].tabs.len() - 1);
                    let (next_tab_id, next_tab_focus) = {
                        let next_tab = &self.detached_windows[win_idx].tabs[next_tab_idx];
                        (next_tab.id, next_tab.focused_pane_id)
                    };
                    self.detached_windows[win_idx].active_tab_id = next_tab_id;
                    Some(next_tab_focus)
                };
                if self.focused_pane_id == Some(pane_id) {
                    self.focused_pane_id = next_focus;
                }
                Some(ClosePaneOutcome {
                    closed_pane_id: pane_id,
                    closed_tab_id: Some(tab_id),
                    new_focused_pane_id: self.focused_pane_id,
                    visibility: WorkspaceVisibilityDiff::default(),
                })
            }
            RemovePaneStep::Collapsed {
                replacement,
                fallback_focus,
            } => {
                let tab = &mut self.detached_windows[win_idx].tabs[tab_idx];
                tab.root = replacement;
                if tab.focused_pane_id == pane_id || !tab.root.contains_pane(tab.focused_pane_id) {
                    tab.focused_pane_id = fallback_focus;
                }
                if self.focused_pane_id == Some(pane_id) {
                    self.focused_pane_id = Some(tab.focused_pane_id);
                }
                Some(ClosePaneOutcome {
                    closed_pane_id: pane_id,
                    closed_tab_id: None,
                    new_focused_pane_id: self.focused_pane_id,
                    visibility: WorkspaceVisibilityDiff::default(),
                })
            }
            RemovePaneStep::Updated { fallback_focus } => {
                let tab = &mut self.detached_windows[win_idx].tabs[tab_idx];
                if tab.focused_pane_id == pane_id || !tab.root.contains_pane(tab.focused_pane_id) {
                    tab.focused_pane_id = fallback_focus;
                }
                if self.focused_pane_id == Some(pane_id) {
                    self.focused_pane_id = Some(tab.focused_pane_id);
                }
                Some(ClosePaneOutcome {
                    closed_pane_id: pane_id,
                    closed_tab_id: None,
                    new_focused_pane_id: self.focused_pane_id,
                    visibility: WorkspaceVisibilityDiff::default(),
                })
            }
        }
    }

    /// Updates a split node's ratio, clamping to `[MIN_SPLIT_RATIO, MAX_SPLIT_RATIO]`.
    /// Returns the affected subtree **Pane** IDs only when the ratio actually changed.
    pub fn set_split_ratio(&mut self, split_id: SplitId, ratio: f32) -> Option<Vec<PaneId>> {
        let clamped = clamp_split_ratio(ratio);
        for tab in &mut self.tabs {
            if let Some(affected) = tab.root.set_ratio(split_id, clamped) {
                return Some(affected);
            }
        }
        for win in &mut self.detached_windows {
            for tab in &mut win.tabs {
                if let Some(affected) = tab.root.set_ratio(split_id, clamped) {
                    return Some(affected);
                }
            }
        }
        None
    }

    /// Focuses `pane_id`, switching to its owning **Tab** if needed and returning any visibility diff.
    /// Focusing a **Pane** in a detached secondary window updates that window's focus and the
    /// global keyboard focus without mutating the main window's active **Tab** or focus.
    pub fn focus_pane(&mut self, pane_id: PaneId) -> Option<WorkspaceVisibilityDiff> {
        if let Some(tab_idx) = self.tabs.iter().position(|t| t.root.contains_pane(pane_id)) {
            let target_tab_id = self.tabs[tab_idx].id;
            self.tabs[tab_idx].focused_pane_id = pane_id;

            if self.active_tab_id != target_tab_id {
                let hidden = self.visible_pane_ids();
                let shown = self.tabs[tab_idx].pane_ids();
                self.active_tab_id = target_tab_id;
                self.focused_pane_id = Some(pane_id);
                return Some(WorkspaceVisibilityDiff { hidden, shown });
            } else {
                self.focused_pane_id = Some(pane_id);
                return Some(WorkspaceVisibilityDiff::default());
            }
        }

        let (win_idx, tab_idx) = self
            .detached_windows
            .iter()
            .enumerate()
            .find_map(|(wi, w)| {
                w.tabs
                    .iter()
                    .position(|t| t.root.contains_pane(pane_id))
                    .map(|ti| (wi, ti))
            })?;
        let win = &mut self.detached_windows[win_idx];
        win.active_tab_id = win.tabs[tab_idx].id;
        win.tabs[tab_idx].focused_pane_id = pane_id;
        self.focused_pane_id = Some(pane_id);
        Some(WorkspaceVisibilityDiff::default())
    }

    /// Cycles focus across **Panes** in the currently focused window's active **Tab** (including
    /// detached secondary windows) in deterministic DFS order.
    pub fn focus_next_pane_in_active_tab(&mut self, reverse: bool) -> Option<PaneId> {
        if let Some(focused_id) = self.focused_pane_id {
            for win in &mut self.detached_windows {
                if let Some(tab) = win
                    .tabs
                    .iter_mut()
                    .find(|t| t.root.contains_pane(focused_id))
                {
                    let panes = tab.pane_ids();
                    if panes.len() <= 1 {
                        return None;
                    }
                    let current_idx = panes.iter().position(|&id| id == focused_id).unwrap_or(0);
                    let next_idx = if reverse {
                        (current_idx + panes.len() - 1) % panes.len()
                    } else {
                        (current_idx + 1) % panes.len()
                    };
                    let next_pane = panes[next_idx];
                    tab.focused_pane_id = next_pane;
                    win.active_tab_id = tab.id;
                    self.focused_pane_id = Some(next_pane);
                    return Some(next_pane);
                }
            }
        }

        let tab = self.tabs.iter_mut().find(|t| t.id == self.active_tab_id)?;
        let panes = tab.pane_ids();
        if panes.len() <= 1 {
            return None;
        }
        let current_idx = panes
            .iter()
            .position(|&id| Some(id) == self.focused_pane_id)
            .unwrap_or(0);
        let next_idx = if reverse {
            (current_idx + panes.len() - 1) % panes.len()
        } else {
            (current_idx + 1) % panes.len()
        };
        let next_pane = panes[next_idx];
        tab.focused_pane_id = next_pane;
        self.focused_pane_id = Some(next_pane);
        Some(next_pane)
    }

    /// Reorders a **Tab** within the main tab strip.
    pub fn reorder_tab(&mut self, from_index: usize, to_index: usize) -> bool {
        if from_index >= self.tabs.len() || to_index >= self.tabs.len() || from_index == to_index {
            return false;
        }
        let tab = self.tabs.remove(from_index);
        self.tabs.insert(to_index, tab);
        true
    }

    /// Tears off `tab_id` from the main workspace into a new [`DetachedWindowLayout`] when at least
    /// one other **Tab** remains. Detached **Panes** are returned in `visibility.hidden`.
    pub fn tear_off_tab(
        &mut self,
        tab_id: TabId,
        drop_position: Option<[f32; 2]>,
    ) -> Option<TearOffTabOutcome> {
        if self.tabs.len() <= 1 {
            return None;
        }
        let idx = self.tabs.iter().position(|t| t.id == tab_id)?;
        let was_active = self.active_tab_id == tab_id;
        let tab = self.tabs.remove(idx);
        let detached_pane_ids = tab.pane_ids();
        let window_id = self.alloc_window_id();

        self.detached_windows.push(DetachedWindowLayout {
            id: window_id,
            active_tab_id: tab.id,
            tabs: vec![tab],
            drop_position,
        });

        let mut visibility = WorkspaceVisibilityDiff::default();
        if was_active {
            visibility.hidden = detached_pane_ids.clone();
            let next_idx = idx.min(self.tabs.len() - 1);
            let next_tab = &self.tabs[next_idx];
            self.active_tab_id = next_tab.id;
            let next_focus = if next_tab.root.contains_pane(next_tab.focused_pane_id) {
                next_tab.focused_pane_id
            } else {
                next_tab.root.first_pane()
            };
            self.focused_pane_id = Some(next_focus);
            visibility.shown = next_tab.pane_ids();
        }

        let new_focused_pane_id = self
            .focused_pane_id
            .unwrap_or_else(|| self.tabs[0].root.first_pane());

        Some(TearOffTabOutcome {
            window_id,
            tab_id,
            detached_pane_ids,
            new_active_tab_id: self.active_tab_id,
            new_focused_pane_id,
            visibility,
        })
    }

    /// Reattaches a previously torn-off **Tab** from `window_id` back into the main workspace and
    /// activates it.
    pub fn reattach_tab(
        &mut self,
        window_id: DetachedWindowId,
        tab_id: TabId,
    ) -> Option<ReattachTabOutcome> {
        let win_idx = self
            .detached_windows
            .iter()
            .position(|w| w.id == window_id)?;
        let tab_idx = self.detached_windows[win_idx]
            .tabs
            .iter()
            .position(|t| t.id == tab_id)?;
        let tab = self.detached_windows[win_idx].tabs.remove(tab_idx);
        if self.detached_windows[win_idx].tabs.is_empty() {
            self.detached_windows.remove(win_idx);
        } else if self.detached_windows[win_idx].active_tab_id == tab_id {
            let next = self.detached_windows[win_idx].tabs[0].id;
            self.detached_windows[win_idx].active_tab_id = next;
        }

        let hidden = self.visible_pane_ids();
        let shown = tab.pane_ids();
        let focused_pane_id = if tab.root.contains_pane(tab.focused_pane_id) {
            tab.focused_pane_id
        } else {
            tab.root.first_pane()
        };
        self.active_tab_id = tab.id;
        self.focused_pane_id = Some(focused_pane_id);
        self.tabs.push(tab);

        Some(ReattachTabOutcome {
            window_id,
            tab_id,
            focused_pane_id,
            visibility: WorkspaceVisibilityDiff { hidden, shown },
        })
    }

    /// Updates a **Tab**'s display title across the main workspace and detached windows.
    pub fn rename_tab(&mut self, tab_id: TabId, title: String) -> bool {
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            if tab.title == title {
                return false;
            }
            tab.title = title;
            return true;
        }
        for win in &mut self.detached_windows {
            if let Some(tab) = win.tabs.iter_mut().find(|t| t.id == tab_id) {
                if tab.title == title {
                    return false;
                }
                tab.title = title;
                return true;
            }
        }
        false
    }

    /// Serializes this layout to canonical UTF-8 JSON bytes for off-UI-thread atomic persistence.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec_pretty(self)
    }

    /// Deserializes and validates a persisted layout JSON payload, healing non-fatal invariants
    /// (clamped ratios, fallback focus/active tab, monotonic ID counters) while rejecting empty
    /// or structurally corrupted layouts.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, LayoutDecodeError> {
        let mut layout: Self =
            serde_json::from_slice(bytes).map_err(|e| LayoutDecodeError::Json(e.to_string()))?;
        if layout.version != WORKSPACE_LAYOUT_VERSION {
            return Err(LayoutDecodeError::UnsupportedVersion(layout.version));
        }
        if layout.tabs.is_empty() {
            return Err(LayoutDecodeError::InvalidStructure(
                "workspace layout must contain at least one tab".to_owned(),
            ));
        }

        let mut seen_tabs = HashSet::new();
        let mut seen_panes = HashSet::new();
        let mut seen_splits = HashSet::new();
        let mut seen_windows = HashSet::new();
        let mut max_tab = 0u64;
        let mut max_pane = 0u64;
        let mut max_split = 0u64;
        let mut max_window = 0u64;

        for tab in &mut layout.tabs {
            if !seen_tabs.insert(tab.id) {
                return Err(LayoutDecodeError::InvalidStructure(format!(
                    "duplicate tab id {}",
                    tab.id.0
                )));
            }
            max_tab = max_tab.max(tab.id.0);
            tab.root.sanitize(
                &mut max_pane,
                &mut max_split,
                &mut seen_panes,
                &mut seen_splits,
            )?;
            if !tab.root.contains_pane(tab.focused_pane_id) {
                tab.focused_pane_id = tab.root.first_pane();
            }
        }

        layout.detached_windows.retain(|w| !w.tabs.is_empty());
        for win in &mut layout.detached_windows {
            if !seen_windows.insert(win.id) {
                return Err(LayoutDecodeError::InvalidStructure(format!(
                    "duplicate detached window id {}",
                    win.id.0
                )));
            }
            max_window = max_window.max(win.id.0);
            for tab in &mut win.tabs {
                if !seen_tabs.insert(tab.id) {
                    return Err(LayoutDecodeError::InvalidStructure(format!(
                        "duplicate detached tab id {}",
                        tab.id.0
                    )));
                }
                max_tab = max_tab.max(tab.id.0);
                tab.root.sanitize(
                    &mut max_pane,
                    &mut max_split,
                    &mut seen_panes,
                    &mut seen_splits,
                )?;
                if !tab.root.contains_pane(tab.focused_pane_id) {
                    tab.focused_pane_id = tab.root.first_pane();
                }
            }
            if !win.tabs.iter().any(|t| t.id == win.active_tab_id) {
                win.active_tab_id = win.tabs[0].id;
            }
        }

        if !layout.tabs.iter().any(|t| t.id == layout.active_tab_id) {
            layout.active_tab_id = layout.tabs[0].id;
        }
        let active_tab = layout
            .tabs
            .iter()
            .find(|t| t.id == layout.active_tab_id)
            .expect("active tab verified above");
        if layout
            .focused_pane_id
            .is_none_or(|p| !active_tab.root.contains_pane(p))
        {
            layout.focused_pane_id = Some(active_tab.focused_pane_id);
        }

        layout.next_tab_id = layout.next_tab_id.max(max_tab.saturating_add(1));
        layout.next_pane_id = layout.next_pane_id.max(max_pane.saturating_add(1));
        layout.next_split_id = layout.next_split_id.max(max_split.saturating_add(1));
        layout.next_window_id = layout.next_window_id.max(max_window.saturating_add(1));

        Ok(layout)
    }
}
