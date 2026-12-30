//! Narrow `SnippetsHost` seam, canonical **Snippet** domain types, and unified outgoing command
//! batch dispatch contract (`ADR-0002`, `ADR-0003`, `ADR-0004`).

use serde::{Deserialize, Serialize};

use crate::{AppCommand, AppEvent, GroupId, PaneId, PaneSummary, VaultHost};

/// Canonical identifier for a **Snippet** stored in the encrypted **Vault** (`GLOSSARY.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SnippetId(pub u64);

/// Read-only **Snippet** summary projection shared across Tier-2 feature boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnippetSummary {
    pub id: SnippetId,
    pub name: String,
    pub body: String,
    pub tags: Vec<String>,
    pub group_id: Option<GroupId>,
}

/// Input payload for creating or updating a **Snippet** inside the encrypted **Vault**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnippetDraft {
    pub id: Option<SnippetId>,
    pub name: String,
    pub body: String,
    pub tags: Vec<String>,
    pub group_id: Option<GroupId>,
}

/// Origin of an outgoing command batch routed centrally through Phase 3 (`React`), preserving full
/// context for downstream **Danger Guard** interception (`ADR-0004`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommandBatchSource {
    /// Single-**Pane** **Snippet** dispatch.
    SnippetSingle,
    /// Multi-**Pane** **Snippet** broadcast dispatch (group interception unit for **Danger Guard**).
    SnippetBroadcast,
    /// Clipboard paste into a terminal **Pane**.
    TerminalPaste,
    /// Enter submission from a terminal **Pane**.
    TerminalEnter,
    /// Controlled `auto-expect` automated response (always inspected by **Danger Guard**).
    AutoExpect,
    /// Fill-only AI-proposed command insertion (always inspected by **Danger Guard**; never
    /// appends Enter).
    AiFill,
    /// One-click SFTP `tail -f <escaped_path>` follow dispatched into a terminal **Pane**.
    SftpTailFollow,
    /// One-click SFTP `cd <escaped_path>` directory switch dispatched into a terminal **Pane**.
    SftpCd,
    /// Multi-**Host** Fleet Batch Run command dispatched over pooled exec **Channels**.
    FleetBatch,
}

/// Narrow non-generic host interface for `feature-snippets` (`ADR-0003`, Red Line #2).
///
/// Method names are scoped to avoid ambiguity on Tier-4 hosts implementing multiple `*Host` traits.
pub trait SnippetsHost: VaultHost {
    /// Read-only summaries of all currently open workspace **Panes** for broadcast target selection.
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary>;
    /// Currently focused workspace **Pane**, if any.
    fn snippet_focused_pane(&self) -> Option<PaneId>;
    /// Queues an `AppCommand` (such as `AppCommand::SendCommandBatch`) for central `React` routing.
    fn queue_snippet_command(&mut self, cmd: AppCommand);
    /// Emits an observable `AppEvent`.
    fn emit_snippet_event(&mut self, event: AppEvent);
}
