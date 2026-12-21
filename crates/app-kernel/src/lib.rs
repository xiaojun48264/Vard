//! Core domain IDs, read-only summary projections, narrow dynamic `*Host` seams (ADR-0003),
//! `AppCommand`/`AppEvent` queues, and the compile-time `Bind` shortcut whitelist.

use bytes::Bytes;
use vt_core::{PtySignal, RenderSnapshot, TerminalKey, TerminalModifiers, VtEffectEvent};

pub mod vault;
pub use vault::{
    HostSource, HostSummary, PersistTarget, RedactedString, VaultHost, VaultLockState,
    VaultStatusProjection, VaultUnlockMode,
};

// ---- Canonical Domain IDs (GLOSSARY.md) ----

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TabId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PaneId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChallengeId(pub u64);

/// Operational tier assigned to a Host governing visual isolation tokens and safety policies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Environment {
    #[default]
    Dev,
    Staging,
    Prod,
}

// ---- Read-only Summary Projections ----

/// Read-only summary of a single Pane exposed across Tier-2 feature boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaneSummary {
    pub pane_id: PaneId,
    pub tab_id: TabId,
    pub host_id: HostId,
    pub host_label: String,
    pub environment: Environment,
    pub title: String,
    pub cwd: Option<String>,
    pub connected: bool,
}

/// Read-only workspace focus summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkspaceSummary {
    pub active_tab_id: TabId,
    pub focused_pane_id: Option<PaneId>,
}

/// Outcome of a non-blocking `try_send` toward a Pane's PTY outbound channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtySendResult {
    Sent,
    Full,
    Disconnected,
}

// ---- Cross-Feature Commands & Events ----

/// Commands emitted by Tier-2 features and routed centrally by `apps/desktop` during `React`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppCommand {
    FocusPane(PaneId),
    ResizePane {
        pane_id: PaneId,
        cols: u16,
        rows: u16,
        pixel_w: u16,
        pixel_h: u16,
    },
    ScrollPane {
        pane_id: PaneId,
        offset_from_bottom: usize,
    },
    SetPaneVisibility {
        pane_id: PaneId,
        visible: bool,
    },
    SendPtyBytes {
        pane_id: PaneId,
        bytes: Bytes,
    },
    SendPtySignal {
        pane_id: PaneId,
        signal: PtySignal,
    },
    UpdatePaneTitle {
        pane_id: PaneId,
        title: String,
    },
    UpdatePaneCwd {
        pane_id: PaneId,
        cwd: String,
    },
    RingBell {
        pane_id: PaneId,
    },
    UnlockVaultWithPassword {
        password: RedactedString,
    },
    InitializeVaultArgon2 {
        password: RedactedString,
    },
    LockVault,
    SwitchVaultToArgon2 {
        password: RedactedString,
    },
    SwitchVaultToKeyring,
    ReloadSshConfig,
    ExportManagedSshConfig,
}

/// Observable events produced during a tick cycle for telemetry, UI feedback, and deterministic tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppEvent {
    PaneSnapshotUpdated {
        pane_id: PaneId,
    },
    PaneTitleChanged {
        pane_id: PaneId,
        title: String,
    },
    PaneCwdChanged {
        pane_id: PaneId,
        cwd: String,
    },
    PaneBell {
        pane_id: PaneId,
    },
    PtyBackpressure {
        pane_id: PaneId,
    },
    VaultUnlocked {
        mode: VaultUnlockMode,
    },
    VaultLocked {
        auto_locked: bool,
    },
    VaultUnlockFailed {
        reason: String,
    },
    VaultKeyringUnavailable {
        reason: String,
    },
    VaultPersisted,
    VardSshConfigPersisted {
        include_configured: bool,
    },
    PersistFailed {
        target: PersistTarget,
        reason: String,
    },
}

// ---- Narrow Dynamic Host Seams (ADR-0003) ----

/// Narrow non-generic host interface for `feature-terminal-surface`.
///
/// Features invoke host capabilities exclusively via `&mut dyn TerminalHost` and route all
/// side-effecting PTY/VT mutations through `AppCommand` so Tier-4 `React` enforces central
/// policies (such as `Danger Guard`).
pub trait TerminalHost {
    /// Swaps/reads the latest `RenderSnapshot` ONLY when the Pane's `dirty` flag is set.
    fn take_dirty_snapshot(&mut self, pane_id: PaneId) -> Option<RenderSnapshot>;
    /// Drains all currently queued semantic VT events without blocking.
    fn drain_vt_events(&mut self, pane_id: PaneId) -> Vec<VtEffectEvent>;
    /// Queues an `AppCommand` for deterministic routing in `React`.
    fn push_command(&mut self, cmd: AppCommand);
    /// Emits an observable `AppEvent`.
    fn emit_event(&mut self, event: AppEvent);
}

/// Narrow non-generic host interface for workspace-level focus and metadata updates.
pub trait WorkspaceHost {
    fn workspace_summary(&self) -> WorkspaceSummary;
    fn focused_pane(&self) -> Option<PaneId>;
    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary>;
    fn set_focused_pane(&mut self, pane_id: PaneId);
    fn update_pane_title(&mut self, pane_id: PaneId, title: String);
    fn update_pane_cwd(&mut self, pane_id: PaneId, cwd: String);
    fn mark_layout_dirty(&mut self);
}

// ---- Compile-time Shortcut Whitelist (Red Line #5) ----

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeySpec {
    Char(char),
    PageUp,
    PageDown,
    End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyChord {
    pub key: KeySpec,
    pub mods: TerminalModifiers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BindAction {
    ScrollPageUp,
    ScrollPageDown,
    ScrollToBottom,
    QuickConnect,
}

/// Compile-time shortcut binding entry.
///
/// While a terminal Pane has focus, ONLY bindings with `takes_from_pane = true` are intercepted;
/// every other keystroke (including `Ctrl+C` and `Ctrl+R`) passes losslessly to the remote PTY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bind {
    pub chord: KeyChord,
    pub action: BindAction,
    pub takes_from_pane: bool,
}

pub const DEFAULT_BINDS: &[Bind] = &[
    Bind {
        chord: KeyChord {
            key: KeySpec::PageUp,
            mods: TerminalModifiers::SHIFT,
        },
        action: BindAction::ScrollPageUp,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::PageDown,
            mods: TerminalModifiers::SHIFT,
        },
        action: BindAction::ScrollPageDown,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::End,
            mods: TerminalModifiers::SHIFT,
        },
        action: BindAction::ScrollToBottom,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('k'),
            mods: TerminalModifiers::CTRL,
        },
        action: BindAction::QuickConnect,
        takes_from_pane: false,
    },
];

/// Resolves a key press against `DEFAULT_BINDS`, enforcing Red Line #5 lossless terminal input.
pub fn resolve_bind(
    key: &TerminalKey,
    mods: TerminalModifiers,
    terminal_focused: bool,
) -> Option<BindAction> {
    let spec = match key {
        TerminalKey::PageUp => KeySpec::PageUp,
        TerminalKey::PageDown => KeySpec::PageDown,
        TerminalKey::End => KeySpec::End,
        TerminalKey::Text(s) => {
            let mut chars = s.chars();
            let ch = chars.next()?;
            if chars.next().is_some() {
                return None;
            }
            KeySpec::Char(ch.to_ascii_lowercase())
        }
        _ => return None,
    };

    for bind in DEFAULT_BINDS {
        if bind.chord.key == spec && bind.chord.mods == mods {
            if terminal_focused && !bind.takes_from_pane {
                return None;
            }
            return Some(bind.action);
        }
    }
    None
}
