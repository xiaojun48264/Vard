//! Core domain IDs, read-only summary projections, narrow dynamic `*Host` seams (ADR-0003),
//! `AppCommand`/`AppEvent` queues, and the compile-time `Bind` shortcut whitelist.

pub mod ai;
pub mod audit;
mod binds;
pub mod file_type;
pub mod fs_guard;
pub mod layout;

pub use file_type::{FILE_TYPE_PROBE_MAX_BYTES, detect_file_type_from_bytes};

pub use ai::{
    AiChatMessage, AiChatRole, AiContextChip, AiContextChipKind, AiProviderProjection,
    AiProviderSettings, AiRedactionReport, AiSelectionMode, DEFAULT_AI_TIMEOUT_SECS,
    MAX_AI_CHIP_CONTENT_CHARS, MAX_AI_COMMAND_CHARS, MAX_AI_CONTEXT_CHARS, MAX_AI_CONTEXT_CHIPS,
    MAX_AI_CONVERSATION_MESSAGES, MAX_AI_MESSAGE_CHARS, MAX_AI_PROPOSED_COMMANDS,
    MAX_AI_RESPONSE_CHARS, MAX_AI_TIMEOUT_SECS, MIN_AI_TIMEOUT_SECS, RedactedText,
    ai_chat_completions_url, extract_proposed_commands, redact_sensitive_text, sanitize_ai_command,
    validate_ai_base_url, validate_ai_provider_settings,
};

pub use binds::{
    Bind, BindAction, BindLayer, DEFAULT_BINDS, KeyChord, KeyRouteOutcome, KeySpec,
    KeybindOverrides, effective_binds, resolve_bind, resolve_bind_with, route_key_layered,
    validate_keybind_override,
};
pub use layout::{
    ClosePaneOutcome, CloseTabOutcome, CreatePresetTabOutcome, CreateTabOutcome, DetachedWindowId,
    DetachedWindowLayout, LayoutDecodeError, MAX_SPLIT_RATIO, MIN_SPLIT_RATIO, ReattachTabOutcome,
    SplitAxis, SplitId, SplitNode, SplitPaneOutcome, TabLayout, TabSummary, TearOffTabOutcome,
    WORKSPACE_LAYOUT_VERSION, WorkspaceLayout, WorkspacePresetId, WorkspacePresetLeaf,
    WorkspacePresetNode, WorkspacePresetRecord, WorkspacePresetSummary, WorkspaceVisibilityDiff,
    clamp_split_ratio,
};

use std::path::PathBuf;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use vt_core::{GridPos, PtySignal, RenderSnapshot, Rgb, VtEffectEvent};

pub mod sftp;
pub use sftp::{
    SFTP_QUICK_PREVIEW_MAX_BYTES, SFTP_SYNC_DIFF_MAX_BYTES, SftpConnectionStatus, SftpEditConflict,
    SftpEditId, SftpEditStatus, SftpEntry, SftpEntryKind, SftpEvent, SftpFilePreview, SftpHost,
    SftpSyncAction, SftpSyncDirection, SftpSyncEntry, SftpSyncPlan, SftpSyncProgress,
    SftpSyncReport, SftpTargetContext, SftpTransferDirection, SftpTransferId, SftpTransferItem,
    SftpTransferStatus, build_cd_command, build_tail_follow_command, extract_cwd_from_prompt_line,
    extract_cwd_from_terminal_title, join_remote_path, normalize_remote_path, parent_remote_path,
    resolve_symlink_target_path, sanitize_filename_with_fallback, sanitize_local_filename,
    shell_single_quote,
};

pub mod totp;
pub use totp::{
    TOTP_PERIOD_SECS, totp_preview_at, totp_preview_now, totp_remaining_secs_now,
    validate_totp_base32,
};

pub mod vault;
pub use vault::{
    BackupImportMode, DEFAULT_COMMAND_ALERT_THRESHOLD_SECS, HostAuthMode, HostDraft,
    HostExplorerHost, HostGroupSummary, HostProxyMode, HostProxySummary, HostSource, HostSummary,
    KnownHostEntrySummary, Osc52ClipboardPolicy, Osc52ReadMode, PersistTarget, RedactedString,
    SavedAdjacentSession, SavedAdjacentTransport, SshCertSummary, SshCertValidity, SshKeySummary,
    VaultHost, VaultLockState, VaultStatusProjection, VaultSyncTargetSettings, VaultUnlockMode,
};

pub mod metrics;
pub use metrics::{
    DiskUsageSample, MetricsHost, MetricsSample, MetricsStatus, MetricsTarget, ProcessSample,
};

pub mod tunnel;
pub use tunnel::{
    TunnelCardProjection, TunnelDraft, TunnelEvent, TunnelHost, TunnelId, TunnelKind, TunnelSpec,
    TunnelStatus, TunnelTrafficSnapshot,
};

pub mod snippets;
pub use snippets::{CommandBatchSource, SnippetDraft, SnippetId, SnippetSummary, SnippetsHost};

pub mod fleet;
pub use fleet::{
    DEFAULT_FLEET_MAX_CONCURRENCY, DEFAULT_FLEET_OUTPUT_LIMIT, DEFAULT_FLEET_TIMEOUT, FleetCommand,
    FleetDangerPreflight, FleetHostResult, FleetHostSelector, FleetRunStatus,
    MAX_FLEET_MAX_CONCURRENCY, expand_snippet_variables, extract_snippet_variables,
    fleet_results_csv, fleet_results_json, fleet_results_markdown, redact_report_text,
    select_fleet_hosts,
};

pub mod plugins;
pub use plugins::{
    BuiltInRuleSummary, CustomDangerRule, CustomLogHighlightRule, DEFAULT_PLUGIN_ENTRY,
    DEFAULT_PLUGIN_PRIORITY, DangerSeverity, DiscoveredPluginSummary, HighlightColorPreset,
    HostProviderRefreshResult, HostProviderStatusSummary, MAX_PLUGIN_ACTION_TEXT_LEN,
    MAX_PLUGIN_ACTION_URL_LEN, MAX_PLUGIN_COMMAND_ID_LEN, MAX_PLUGIN_COMMANDS_PER_PLUGIN,
    MAX_PLUGIN_HOVER_ACTION_LABEL_LEN, MAX_PLUGIN_HOVER_ACTIONS, MAX_PLUGIN_HOVER_BADGE_LEN,
    MAX_PLUGIN_HOVER_DETAIL_LEN, MAX_PLUGIN_HOVER_DETAILS, MAX_PLUGIN_KEYWORD_LEN,
    MAX_PLUGIN_KEYWORDS, MAX_PLUGIN_SUBTITLE_LEN, MAX_PLUGIN_TITLE_LEN,
    PLUGIN_PROVIDER_HOST_ID_PREFIX, PluginCapability, PluginCommandContribution, PluginHostEntry,
    PluginHoverAction, PluginHoverCardProjection, PluginKind, PluginManifest,
    PluginManifestValidationError, PluginRuntimeStatusProjection, PluginSafeAction,
    PluginSafeActionError, PluginSettings, PluginTrustRecord, PluginTrustState,
    RESERVED_BUILTIN_PLUGIN_IDS, SUPPORTED_PLUGIN_API_VERSION, is_plugin_provider_host_id,
    is_reserved_builtin_plugin_id, is_safe_plugin_entry, is_valid_plugin_https_url,
    is_valid_plugin_id, sanitize_plugin_draft_text, synthetic_plugin_provider_host_id,
    validate_plugin_manifest,
};

pub mod terminal_appearance;
pub use terminal_appearance::{
    DEFAULT_TERMINAL_FONT_SIZE, DEFAULT_TERMINAL_LINE_HEIGHT_PCT, MAX_TERMINAL_FONT_SIZE,
    MAX_TERMINAL_LINE_HEIGHT_PCT, MIN_TERMINAL_FONT_SIZE, MIN_TERMINAL_LINE_HEIGHT_PCT,
    TerminalAppearanceSettings, TerminalColorPalette, TerminalColorScheme, TerminalCursorStyle,
    TerminalZoomOp, is_light_rgb,
};

pub mod updater;
pub use updater::{
    ACTIVE_RELEASE_SCHEMA_VERSION, ActiveReleaseState, DEFAULT_BETA_UPDATE_MANIFEST_URL,
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS, DEFAULT_UPDATE_MANIFEST_URL, TARGET_LINUX_X86_64,
    TARGET_MACOS_ARM64, TARGET_WINDOWS_X86_64, UPDATE_MANIFEST_SCHEMA_VERSION, UpdateChannel,
    UpdateEligibility, UpdateEvent, UpdateKind, UpdateManifest, UpdateManifestError, UpdatePhase,
    UpdateSettings, UpdateStatusProjection, UpdateTargetEntry, compare_versions, current_target_id,
    is_loopback_http_url, is_newer_version, is_valid_https_url, is_valid_update_url, parse_semver,
    redact_url_credentials, target_id_for,
};

// ---- Canonical Domain IDs (GLOSSARY.md) ----

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HostId(pub u64);

/// Reserved sentinel [`HostId`] assigned to native local shell **Panes** (never backed by remote
/// SSH, SFTP, **Tunnels**, or SSH metrics).
pub const LOCAL_SHELL_HOST_ID: HostId = HostId(u64::MAX);
/// Reserved sentinel [`HostId`] for `docker exec` / `kubectl exec` **Panes**.
pub const CONTAINER_EXEC_HOST_ID: HostId = HostId(u64::MAX - 1);
/// Reserved sentinel [`HostId`] for local serial console **Panes**.
pub const SERIAL_CONSOLE_HOST_ID: HostId = HostId(u64::MAX - 2);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GroupId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TabId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PaneId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChallengeId(pub u64);

/// Operational tier assigned to a Host governing visual isolation tokens and safety policies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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

impl PaneSummary {
    /// Returns `true` when this **Pane** hosts a local OS shell instead of a remote SSH session.
    pub const fn is_local_shell(&self) -> bool {
        self.host_id.0 == LOCAL_SHELL_HOST_ID.0
    }

    /// Returns `true` for local/non-SSH adjacent transports (local shell, container exec, serial).
    pub const fn is_local_transport(&self) -> bool {
        self.is_local_shell()
            || self.host_id.0 == CONTAINER_EXEC_HOST_ID.0
            || self.host_id.0 == SERIAL_CONSOLE_HOST_ID.0
    }
}

/// Read-only workspace focus summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkspaceSummary {
    pub active_tab_id: TabId,
    pub focused_pane_id: Option<PaneId>,
}

/// Column-bounded log highlight overlay span delivered from `log-highlighter` (`Derive`) to
/// `feature-terminal-surface` for GPU overlay rendering (`ADR-0003` zero horizontal deps).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowHighlightSpan {
    /// Inclusive 0-indexed viewport column start.
    pub start_col: u16,
    /// Exclusive 0-indexed viewport column end (`end_col > start_col`).
    pub end_col: u16,
    /// Optional foreground RGB highlight color.
    pub fg: Option<Rgb>,
    /// Optional background RGB highlight tint.
    pub bg: Option<Rgb>,
    /// Whether to apply bold emphasis to the highlighted span.
    pub bold: bool,
    /// Semantic rule category (e.g. `"error"`, `"warn"`, `"info"`, `"ipv4"`, `"http_status"`, `"exception"`).
    pub kind: String,
}

/// Outcome of a non-blocking `try_send` toward a Pane's PTY outbound channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtySendResult {
    Sent,
    Full,
    Disconnected,
}

// ---- Cross-Feature Commands & Events ----

/// Where a newly opened **Host** terminal **Pane** should be placed in the workspace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum OpenHostTarget {
    /// Split the currently focused **Pane** in the active **Tab**.
    CurrentTabSplit,
    /// Open in a brand-new **Tab** in the tab strip.
    #[default]
    NewTab,
}

/// Purpose for asynchronously extracting selected terminal text from a VT Worker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SelectionExtractPurpose {
    /// Copy extracted text to the OS clipboard.
    #[default]
    Clipboard,
    /// Open the Pane's find bar and search for the extracted text (without modifying clipboard).
    SearchInFind,
    /// Open the Snippets editor pre-filled with the extracted text (without modifying clipboard).
    SaveAsSnippet,
    /// Inline `解释` request from the terminal selection popover.
    AiExplain,
    /// Inline `修复` request from the terminal selection popover.
    AiFix,
    /// Attach the extracted terminal selection to the right-drawer AI assistant context chips.
    AiAttachToAssistant,
}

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
    SearchPaneScrollback {
        pane_id: PaneId,
        query: String,
        case_sensitive: bool,
        regex: bool,
    },
    NavigatePaneSearch {
        pane_id: PaneId,
        delta: i32,
    },
    ClearPaneSearch {
        pane_id: PaneId,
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
    CopySelection {
        pane_id: PaneId,
        start: GridPos,
        end: GridPos,
    },
    /// Extracts selected text from a VT Worker for a specific destination without clobbering the
    /// clipboard unless `purpose == SelectionExtractPurpose::Clipboard`.
    ExtractSelection {
        pane_id: PaneId,
        start: GridPos,
        end: GridPos,
        purpose: SelectionExtractPurpose,
    },
    /// Clears a Pane's scrollback and active viewport buffer via `VtControl::ClearBuffer`.
    ClearPaneBuffer {
        pane_id: PaneId,
    },
    /// Navigates the viewport relative to OSC 133 prompt markers (`delta < 0` previous, `delta > 0` next).
    JumpPanePrompt {
        pane_id: PaneId,
        delta: isize,
    },
    /// Requests copying the last completed OSC 133 command output from `pane_id`'s VT Worker.
    CopyLastCommandOutput {
        pane_id: PaneId,
    },
    /// Toggles folded display mode for the last completed OSC 133 command output block.
    ToggleLastCommandFold {
        pane_id: PaneId,
    },
    /// Handles an OSC 52 clipboard write request emitted by `pane_id`'s VT Worker.
    HandleOsc52ClipboardWrite {
        pane_id: PaneId,
        text: String,
        truncated: bool,
    },
    /// Handles an OSC 52 clipboard read query emitted by `pane_id`'s VT Worker.
    HandleOsc52ClipboardRead {
        pane_id: PaneId,
        request_id: Option<u64>,
    },
    /// Explicitly approves one pending OSC 52 clipboard read after the user presses the consent button.
    ApproveOsc52ClipboardRead {
        request_id: u64,
    },
    /// Updates and persists the per-**Environment** OSC 52 clipboard policy in `VaultSettings`.
    SetOsc52ClipboardPolicy(Osc52ClipboardPolicy),
    /// Updates and persists whether background long-running commands dispatch OS notifications.
    SetDesktopNotifyOnCommandFinish {
        enabled: bool,
    },
    /// Dismisses the subtle terminal ergonomics notice banner (OSC 52 / command output copy).
    DismissTerminalErgonomicsNotice,
    /// Reports that a command finished in `pane_id` (from OSC 133 `D`) for background Tab alerts.
    NotifyPaneCommandFinished {
        pane_id: PaneId,
        exit_code: Option<i32>,
        duration_ms: u64,
        command_line: Option<String>,
    },
    /// Updates and persists the background-Tab long-running command alert threshold (seconds).
    SetCommandAlertThreshold {
        threshold_secs: u64,
    },
    CopyText {
        pane_id: PaneId,
        text: String,
    },
    RequestClipboardPaste {
        pane_id: PaneId,
    },
    OpenExternalUrl {
        url: String,
    },
    RequestQuickConnect,
    FocusHostPane {
        host_id: HostId,
    },
    OpenHostPane {
        host_id: HostId,
        target: OpenHostTarget,
    },
    CreateTab {
        title: Option<String>,
    },
    SwitchTab(TabId),
    CloseTab(TabId),
    ReorderTab {
        from_index: usize,
        to_index: usize,
    },
    TearOffTab {
        tab_id: TabId,
        /// Window coordinates in tenths of a point (`(x * 10, y * 10)`) to keep `AppCommand: Eq`.
        drop_position_tenths: Option<[i32; 2]>,
    },
    ReattachTab {
        window_id: DetachedWindowId,
        tab_id: TabId,
    },
    SplitPane {
        pane_id: PaneId,
        axis: SplitAxis,
    },
    ClosePane(PaneId),
    SetSplitRatio {
        split_id: SplitId,
        /// Split ratio in basis points (`0..=10000` representing `0.0..=1.0`).
        ratio_bps: u16,
    },
    FocusNextPane {
        reverse: bool,
    },
    UnlockVaultWithPassword {
        password: RedactedString,
    },
    UnlockVaultWithKeyring,
    InitializeVaultArgon2 {
        password: RedactedString,
    },
    LockVault,
    SwitchVaultToArgon2 {
        password: RedactedString,
    },
    SwitchVaultToKeyring,
    SetVaultAutoLockTimeout {
        timeout_secs: Option<u64>,
    },
    ReloadSshConfig,
    ExportManagedSshConfig,
    SetManagedSshConfigExport {
        enabled: bool,
    },
    SetSyncRightDrawerAcrossTabs {
        enabled: bool,
    },
    ExportEncryptedBackup {
        path: String,
        password: RedactedString,
    },
    ImportEncryptedBackup {
        path: String,
        password: RedactedString,
        mode: BackupImportMode,
    },
    SftpTogglePanel,
    SftpSetFollowCwd(bool),
    SftpNavigate {
        host_id: HostId,
        path: String,
    },
    SftpRefresh {
        host_id: HostId,
        path: String,
    },
    SftpCreateDir {
        host_id: HostId,
        parent_path: String,
        name: String,
    },
    SftpRename {
        host_id: HostId,
        old_path: String,
        new_path: String,
    },
    SftpRequestDelete {
        host_id: HostId,
        path: String,
        is_dir: bool,
    },
    SftpDelete {
        host_id: HostId,
        path: String,
        is_dir: bool,
        recursive: bool,
    },
    SftpChmod {
        host_id: HostId,
        path: String,
        mode: u32,
        recursive: bool,
    },
    SftpUploadFiles {
        host_id: HostId,
        local_paths: Vec<PathBuf>,
        remote_dir: String,
    },
    SftpDownloadFile {
        host_id: HostId,
        remote_path: String,
        local_path: PathBuf,
    },
    SftpDownloadDir {
        host_id: HostId,
        remote_path: String,
        local_dir: PathBuf,
    },
    /// Streams a single remote file directly from `source_host_id:source_path` to
    /// `dest_host_id:dest_path` using strictly bounded in-memory chunk buffers (`<= 64 × 16 KiB`,
    /// Red Line #3) and zero unencrypted local disk copies.
    SftpTransferHostToHost {
        source_host_id: HostId,
        source_path: String,
        dest_host_id: HostId,
        dest_path: String,
    },
    /// Lists a local directory strictly off the Rune UI thread for dual-pane Local <-> Remote SFTP.
    SftpListLocalDir {
        path: PathBuf,
    },
    /// Saves the active **Tab**'s exact split-pane topology, assigned **Hosts**, working
    /// directories / `tmux` sessions, and linked **Tunnels** as a named preset in the **Vault**.
    SaveCurrentTabAsWorkspacePreset {
        name: String,
        tunnel_ids: Vec<TunnelId>,
    },
    /// Launches a saved workspace layout preset: creates a new **Tab** with its exact split
    /// geometry, connects assigned **Hosts**, and starts linked **Tunnels**.
    LaunchWorkspacePreset {
        preset_id: WorkspacePresetId,
    },
    /// Requests secondary confirmation before deleting a saved workspace layout preset.
    RequestDeleteWorkspacePreset {
        preset_id: WorkspacePresetId,
    },
    /// Deletes a saved workspace layout preset from the **Vault**.
    DeleteWorkspacePreset {
        preset_id: WorkspacePresetId,
    },
    SftpResumeTransfer {
        transfer_id: SftpTransferId,
    },
    SftpCancelTransfer {
        transfer_id: SftpTransferId,
    },
    /// Clears finished, failed, cancelled, and paused SFTP transfers scoped to `host_id`.
    SftpClearTransfers {
        host_id: HostId,
    },
    /// Copies a remote SFTP path to the OS clipboard.
    SftpCopyPath {
        path: String,
    },
    /// Sends a POSIX-safe `cd <escaped_path>` command to the terminal **Pane** for `host_id`.
    SftpCdInTerminal {
        host_id: HostId,
        remote_path: String,
    },
    /// Triggers an async read-only Linux `/proc` shell CWD probe over the pooled SSH connection
    /// so Terminal -> SFTP sync works seamlessly on servers without OSC 7.
    SftpProbeTerminalCwd {
        host_id: HostId,
        pane_id: PaneId,
    },
    SftpOpenRemoteEdit {
        host_id: HostId,
        remote_path: String,
        tab_id: Option<TabId>,
        pane_id: Option<PaneId>,
    },
    SftpConfirmEditUpload {
        edit_id: SftpEditId,
    },
    SftpForceEditUpload {
        edit_id: SftpEditId,
    },
    SftpReloadEditFromRemote {
        edit_id: SftpEditId,
    },
    SftpCloseEditSession {
        edit_id: SftpEditId,
    },
    /// Computes an incremental directory sync plan (`LocalToRemote` or `RemoteToLocal`) off the UI
    /// thread (zero mutations).
    SftpComputeSyncPlan {
        host_id: HostId,
        direction: SftpSyncDirection,
        local_root: PathBuf,
        remote_root: String,
    },
    /// Executes (or dry-runs) an incremental directory sync off the UI thread.
    SftpExecuteSyncPlan {
        host_id: HostId,
        direction: SftpSyncDirection,
        local_root: PathBuf,
        remote_root: String,
        include_delete: bool,
        /// Exact delete paths listed in the approved preview (required for `prod --delete`).
        confirmed_delete_paths: Option<Vec<String>>,
        dry_run: bool,
    },
    /// Explicit second-step UI confirmation authorizing `prod --delete` for the exact active
    /// preview plan. The desktop SFTP runtime independently validates this against its stored
    /// preview plan, exact delete paths, and the trusted **Host** **Environment**.
    SftpConfirmSyncDelete {
        host_id: HostId,
        local_root: PathBuf,
        remote_root: String,
        delete_paths: Vec<String>,
    },
    /// Revokes any pending `prod --delete` authorization when the preview is closed/cancelled or
    /// deletion is toggled back off.
    SftpRevokeSyncDelete {
        host_id: HostId,
    },
    /// Cancels an in-flight incremental sync execution for `host_id`.
    SftpCancelSync {
        host_id: HostId,
    },
    /// Loads a bounded read-only preview of a small remote text/JSON/log/config file off-UI.
    SftpQuickPreview {
        host_id: HostId,
        remote_path: String,
    },
    /// Loads local vs remote text content for a pre-flight sync `DiffView` off the UI thread.
    SftpSyncDiff {
        host_id: HostId,
        local_root: PathBuf,
        remote_root: String,
        relative_path: String,
    },
    /// Streams a remote directory as `tar.gz` over an exec **Channel** on the shared **Transport
    /// Session** with automatic recursive SFTP fallback when `tar` is unavailable.
    SftpDownloadDirArchive {
        host_id: HostId,
        remote_path: String,
        local_archive_path: PathBuf,
    },
    /// Cancels an in-flight streaming archive download for `(host_id, remote_path)`.
    SftpCancelArchiveDownload {
        host_id: HostId,
        remote_path: String,
    },
    /// Opens/focuses a terminal **Pane** on the same **Host** and dispatches
    /// `tail -f <shell-escaped-path>` through **Danger Guard** / read-only lock paths.
    SftpTailFollow {
        host_id: HostId,
        remote_path: String,
    },
    SetMetricsEnabled(bool),
    TunnelTogglePanel,
    TunnelStart {
        tunnel_id: TunnelId,
    },
    TunnelStop {
        tunnel_id: TunnelId,
    },
    TunnelSave {
        draft: TunnelDraft,
    },
    TunnelDelete {
        tunnel_id: TunnelId,
    },
    /// Saves a reusable Container Exec or local Serial session entry into the encrypted **Vault**.
    SaveAdjacentSession {
        session: SavedAdjacentSession,
    },
    /// Deletes a previously saved Container Exec or local Serial session entry from the **Vault**.
    DeleteAdjacentSession {
        id: String,
    },
    /// Unified outgoing command batch routed centrally through Phase 3 (`React`) so downstream
    /// **Danger Guard** (`ADR-0004`) gates single-Pane commands, pastes, and multi-Pane broadcasts
    /// through one non-bypassable contract.
    SendCommandBatch {
        targets: Vec<PaneId>,
        payload: Bytes,
        source: CommandBatchSource,
    },
    /// Enables or disables per-**Host** strict screen-scraping mode for **Danger Guard** on
    /// Alternate Screen (`ADR-0004`).
    SetHostStrictDangerGuard {
        host_id: HostId,
        enabled: bool,
    },
    /// Explicitly enables or disables `auto-expect` prompt automation for a **Host**
    /// (defaults to `false`; normal logged-in shells stay inactive unless bound).
    SetHostAutoExpect {
        host_id: HostId,
        enabled: bool,
    },
    /// Marks or clears a **Pane**'s interactive bastion/authentication stage for controlled
    /// `auto-expect` activation.
    SetPaneBastionInteraction {
        pane_id: PaneId,
        active: bool,
    },
    /// Delivers a gated `VtEffectEvent::OutputLine` from Phase 1 (`Ingest`) into Phase 3 (`React`)
    /// for controlled `auto-expect` evaluation.
    ProcessPaneOutputLine {
        pane_id: PaneId,
        line: String,
    },
    /// Dismisses the active `auto-expect` visual trigger banner/toast in the UI.
    DismissAutoExpectNotice,
    ToggleSnippetsPanel,
    ToggleFleetPanel,
    SetFleetFilter(String),
    ToggleFleetHost(HostId),
    StartFleetBatch {
        command: String,
        host_ids: Vec<HostId>,
    },
    ConfirmFleetBatch,
    CancelFleetBatch,
    CancelFleetRun,
    CancelFleetHost {
        host_id: HostId,
    },
    SetFleetDiffPair {
        left: HostId,
        right: HostId,
    },
    /// Closes whichever sub-panel is currently open in the unified right tool drawer.
    CloseRightDrawer,
    /// Manually wakes any active reconnect backoff sleep (or initiates immediate reconnect) for
    /// `host_id` without blocking the Rune GPU UI thread.
    ReconnectHost {
        host_id: HostId,
    },
    /// Enables or disables a built-in Tier-1 plugin (`danger-guard`, `log-highlighter`,
    /// `auto-expect`) and persists the flag in `VaultSettings`.
    SetPluginEnabled {
        plugin: PluginKind,
        enabled: bool,
    },
    /// Validates and persists a user-defined regex rule for **Danger Guard**.
    AddCustomDangerRule {
        pattern: String,
        severity: DangerSeverity,
        reason: String,
    },
    /// Removes a user-defined **Danger Guard** rule by ID.
    RemoveCustomDangerRule {
        rule_id: String,
    },
    /// Validates and persists a user-defined keyword rule for `log-highlighter`.
    AddCustomLogHighlightRule {
        keyword: String,
        color: HighlightColorPreset,
        case_sensitive: bool,
    },
    /// Removes a user-defined `log-highlighter` rule by ID.
    RemoveCustomLogHighlightRule {
        rule_id: String,
    },
    /// Signals the background plugin loader thread to re-read local plugin scripts non-blockingly.
    TriggerPluginReload,
    /// Approves explicit SHA-256 TOFU trust and declared capabilities for an external plugin in
    /// the encrypted **Vault**, refreshes the plugin registry, and syncs host providers.
    ApprovePluginTrust {
        plugin_id: String,
        sha256: String,
        capabilities: Vec<PluginCapability>,
    },
    /// Revokes persisted SHA-256 TOFU trust for an external plugin, immediately unloading its VM.
    RevokePluginTrust {
        plugin_id: String,
    },
    /// Enables or disables an already-trusted external plugin and persists the flag in the **Vault**.
    SetExternalPluginEnabled {
        plugin_id: String,
        enabled: bool,
    },
    /// Validates and installs a local plugin directory or `.zip` archive into `~/.vard/plugins/<id>/`
    /// strictly off the UI thread without auto-trusting it.
    InstallLocalPlugin {
        source_path: PathBuf,
    },
    /// Removes an external plugin directory strictly inside `~/.vard/plugins/<id>/` off the UI
    /// thread, revokes its trust record, and triggers a background rescan.
    UninstallExternalPlugin {
        plugin_id: String,
    },
    /// Executes a validated safe action emitted by a trusted external plugin (`Cmd/Ctrl+K` command
    /// contribution or terminal `HoverCard` button) without ever auto-executing remote PTY commands
    /// (`ADR-0004`, `ADR-0006`, Red Line #6).
    ExecutePluginSafeAction {
        pane_id: Option<PaneId>,
        plugin_id: String,
        action: PluginSafeAction,
    },
    /// Triggers a non-blocking background refresh of all enabled trusted `host-provider` plugins.
    RefreshHostProviders,
    /// Promotes a read-only `host-provider` **Host** into a customizable **Vault** entry without
    /// modifying `~/.ssh/config`.
    PromoteProviderHostToVault {
        host_id: HostId,
    },
    /// Applies and persists updated terminal typography, cursor, and color preset settings.
    SetTerminalAppearance(TerminalAppearanceSettings),
    /// Adjusts or resets live terminal font zoom (`Ctrl/Cmd + = / - / 0`) and persists it.
    ZoomTerminal(TerminalZoomOp),
    /// Asynchronously scans local SSH keys (`~/.ssh/*.pub` + Vault-referenced paths) and
    /// `~/.ssh/known_hosts` entries off the Rune UI thread.
    RefreshSshKeyManager,
    /// Generates an Ed25519 OpenSSH keypair inside `~/.ssh/` off the Rune UI thread.
    GenerateEd25519Key {
        filename: String,
        comment: Option<String>,
        passphrase: Option<RedactedString>,
    },
    /// Safely deploys an OpenSSH public key onto a target **Host** over a multiplexed
    /// **Transport Session** (`ssh-copy-id` equivalent).
    DeployPublicKeyToHost {
        host_id: HostId,
        public_key_openssh: String,
    },
    /// Atomically removes a single confirmed entry from `~/.ssh/known_hosts` off the UI thread.
    DeleteKnownHostEntry {
        line_number: usize,
        expected_fingerprint: String,
    },
    /// Opens a native local OS shell **Tab** (`ConPTY` on Windows, `openpty` on Unix) tagged
    /// `本地终端` without spawning remote SFTP, **Tunnels**, or SSH metrics channels.
    OpenLocalShellTab,
    /// Toggles interactive multi-**Pane** broadcast mode on the active **Tab**.
    ToggleTabBroadcast,
    /// Includes or excludes a specific **Pane** in the active **Tab**'s broadcast target set.
    SetBroadcastPaneTarget {
        pane_id: PaneId,
        enabled: bool,
    },
    /// Selects or clears all **Panes** in the active **Tab** for interactive broadcast input.
    SetBroadcastAllPanesInTab {
        enabled: bool,
    },
    /// Manually starts or stops asciinema v2 (`.cast`) session recording for `pane_id`.
    TogglePaneRecording {
        pane_id: PaneId,
    },
    /// Toggles the per-**Pane** read-only lock (blocks keyboard input, paste, and **Snippet**
    /// broadcast writes while preserving scrollback, selection/copy, metrics, and SFTP browsing).
    TogglePaneReadOnlyLock {
        pane_id: PaneId,
    },
    /// Grants a timed write unlock for a locked **Pane**; re-engages read-only lock on expiry.
    TimedUnlockPaneWrites {
        pane_id: PaneId,
        duration_secs: u64,
    },
    /// Updates and persists the default-on read-only lock policy for newly opened `prod` **Panes**.
    SetProdReadOnlyDefault {
        enabled: bool,
    },
    /// Updates and persists the opt-in `"prod 环境自动记录"` session recording policy (default `false`).
    SetProdAutoRecordSessions {
        enabled: bool,
    },
    /// Updates and persists the configurable `.cast` session log output directory.
    SetSessionLogDir {
        dir: Option<String>,
    },
    /// Sets or clears a per-**Host** session auto-recording override (`None` inherits global policy).
    SetHostAutoRecordSession {
        host_id: HostId,
        policy: Option<bool>,
    },
    /// Validates and persists a custom PTY-safe keybind override in `VaultSettings`.
    SetKeybindOverride {
        action: BindAction,
        chord: KeyChord,
    },
    /// Resets a single [`BindAction`] back to its default shortcut(s).
    ResetKeybindOverride {
        action: BindAction,
    },
    /// Resets all customized shortcuts back to `DEFAULT_BINDS`.
    ResetAllKeybindOverrides,
    /// Initiates a non-blocking release check against the configured update manifest off the UI
    /// thread.
    CheckForUpdates,
    /// Downloads, verifies (SHA-256 + archive safety), and atomically stages the currently
    /// available update off the UI thread.
    DownloadAvailableUpdate,
    /// Marks `version` as skipped in persisted [`UpdateSettings`] and dismisses the prompt.
    SkipUpdateVersion {
        version: String,
    },
    /// Requests applying a verified staged runtime update and restarting the application.
    ApplyStagedUpdateAndRestart,
    /// Persists updated [`UpdateSettings`] in the **Vault** and synchronizes the updater runtime.
    UpdateSettingsChanged(UpdateSettings),
    /// Validates and persists BYOK / local LLM provider settings and the encrypted API key inside
    /// the **Vault** (`None` API key preserves the stored key unless `clear_api_key` is set).
    SetAiProviderSettings {
        base_url: String,
        model: String,
        timeout_secs: u64,
        include_pane_context: bool,
        api_key: Option<RedactedString>,
        clear_api_key: bool,
    },
    /// Toggles the dedicated `AI 助手` tab in the unified right tool drawer.
    ToggleAiAssistantPanel,
    /// Fill-only insertion of an AI-proposed command into the target **Pane** command line.
    ///
    /// Never appends `\r`/`\n`, never auto-executes, and is routed through **Danger Guard** and
    /// the per-**Pane** read-only lock before any PTY bytes are transmitted (Red Line #6).
    AiFillCommand {
        pane_id: Option<PaneId>,
        command: String,
    },
    /// Cancels the active right-drawer AI assistant streaming request.
    AiCancelRequest,
    /// Removes one structured context chip from the AI assistant composer.
    AiRemoveContextChip {
        id: u64,
    },
    /// Clears the right-drawer AI assistant conversation and context chips.
    AiClearConversation,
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
    PtyDisconnected {
        pane_id: PaneId,
    },
    ClipboardCopyReady {
        pane_id: PaneId,
        text: String,
    },
    ClipboardPasteRequested {
        pane_id: PaneId,
    },
    OpenExternalUrlRequested {
        url: String,
    },
    QuickConnectRequested,
    HostPaneOpened {
        host_id: HostId,
        tab_id: TabId,
        pane_id: PaneId,
    },
    HostPaneOpenFailed {
        host_id: HostId,
        reason: String,
    },
    HostSaved {
        host_id: HostId,
    },
    HostDeleted {
        host_id: HostId,
    },
    TabCreated {
        tab_id: TabId,
        pane_id: PaneId,
    },
    TabSwitched {
        tab_id: TabId,
        focused_pane_id: PaneId,
    },
    TabClosed {
        tab_id: TabId,
    },
    TabReordered {
        from_index: usize,
        to_index: usize,
    },
    TabTornOff {
        window_id: DetachedWindowId,
        tab_id: TabId,
    },
    TabReattached {
        window_id: DetachedWindowId,
        tab_id: TabId,
    },
    PaneSplit {
        tab_id: TabId,
        split_id: SplitId,
        parent_pane_id: PaneId,
        new_pane_id: PaneId,
        axis: SplitAxis,
    },
    PaneClosed {
        pane_id: PaneId,
        tab_id: TabId,
    },
    LayoutPersisted,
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
    VaultBackupExported {
        path: String,
    },
    VaultBackupImported {
        host_count: usize,
    },
    VaultBackupFailed {
        reason: String,
    },
    SshConfigReloaded {
        host_count: usize,
    },
    PersistFailed {
        target: PersistTarget,
        reason: String,
    },
    SftpTargetChanged {
        host_id: HostId,
        path: String,
        followed_cwd: bool,
    },
    SftpDirectoryLoaded {
        host_id: HostId,
        path: String,
        entry_count: usize,
    },
    SftpTransferProgressed {
        transfer_id: SftpTransferId,
        bytes_transferred: u64,
        total_bytes: Option<u64>,
        status: SftpTransferStatus,
    },
    SftpError {
        host_id: HostId,
        message: String,
    },
    SftpEditOpened {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
        local_path: PathBuf,
    },
    SftpEditDiffReady {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
    },
    SftpEditUploaded {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
    },
    SftpEditConflict {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
    },
    SftpEditClosed {
        edit_id: SftpEditId,
        host_id: HostId,
        remote_path: String,
    },
    MetricsEnabledChanged {
        enabled: bool,
    },
    MetricsSampleIngested {
        host_id: HostId,
        status: MetricsStatus,
    },
    MetricsTargetChanged {
        pane_id: Option<PaneId>,
        host_id: Option<HostId>,
    },
    TunnelSaved {
        tunnel_id: TunnelId,
        host_id: HostId,
    },
    TunnelDeleted {
        tunnel_id: TunnelId,
    },
    TunnelStatusChanged {
        tunnel_id: TunnelId,
        host_id: HostId,
        status: TunnelStatus,
    },
    TunnelTrafficUpdated {
        tunnel_id: TunnelId,
        traffic: TunnelTrafficSnapshot,
    },
    TunnelValidationFailed {
        reason: String,
    },
    FleetResultReady {
        result: FleetHostResult,
    },
    CommandBatchDispatched {
        targets: Vec<PaneId>,
        skipped_targets: Vec<PaneId>,
        payload_len: usize,
        source: CommandBatchSource,
    },
    DangerGuardBlocked {
        targets: Vec<PaneId>,
        rule_id: String,
        reason: String,
        source: CommandBatchSource,
    },
    DangerGuardConfirmed {
        targets: Vec<PaneId>,
        rule_id: String,
        source: CommandBatchSource,
    },
    DangerGuardCancelled {
        targets: Vec<PaneId>,
        rule_id: String,
        source: CommandBatchSource,
    },
    AutoExpectTriggered {
        pane_id: PaneId,
        rule_id: String,
        summary: String,
    },
    AutoExpectRateLimited {
        pane_id: PaneId,
        rule_id: String,
        reason: String,
    },
    SnippetSaved {
        snippet_id: SnippetId,
    },
    SnippetDeleted {
        snippet_id: SnippetId,
    },
    HostReconnectRequested {
        host_id: HostId,
    },
    HostReconnected {
        host_id: HostId,
        attempts: u32,
    },
    PluginSettingsUpdated,
    PluginValidationFailed {
        plugin: PluginKind,
        reason: String,
    },
    PluginReloadRequested,
    PluginReloaded {
        generation: u64,
    },
    PluginReloadFailed {
        reason: String,
    },
    PluginTrustApproved {
        plugin_id: String,
        sha256: String,
    },
    PluginTrustRevoked {
        plugin_id: String,
    },
    PluginInstalled {
        plugin_id: String,
        name: String,
        sha256: String,
    },
    PluginUninstalled {
        plugin_id: String,
    },
    PluginOperationFailed {
        plugin_id: Option<String>,
        reason: String,
    },
    HostProvidersRefreshed {
        provider_count: usize,
        host_count: usize,
    },
    HostProviderRefreshFailed {
        provider_id: String,
        reason: String,
    },
    ProviderHostPromoted {
        source_host_id: HostId,
        vault_host_id: HostId,
        alias: String,
    },
    TerminalAppearanceUpdated(TerminalAppearanceSettings),
    PaneCommandFinished {
        pane_id: PaneId,
        tab_id: Option<TabId>,
        exit_code: Option<i32>,
        duration_ms: u64,
        command_line: Option<String>,
        alerted: bool,
    },
    Osc52ClipboardWriteCopied {
        pane_id: PaneId,
        bytes: usize,
        truncated: bool,
    },
    Osc52ClipboardWriteIgnored {
        pane_id: PaneId,
    },
    Osc52ClipboardReadBlocked {
        pane_id: PaneId,
        environment: Environment,
    },
    ReadOsc52Once {
        request_id: u64,
    },
    Osc52ClipboardReadRequested {
        pane_id: PaneId,
        environment: Environment,
    },
    LastCommandOutputCopied {
        pane_id: PaneId,
        bytes: usize,
    },
    LastCommandOutputUnavailable {
        pane_id: PaneId,
    },
    DesktopNotificationDispatched {
        pane_id: PaneId,
        title: String,
        body: String,
    },
    Osc52ClipboardPolicyUpdated(Osc52ClipboardPolicy),
    DesktopNotifyOnCommandFinishUpdated {
        enabled: bool,
    },
    SshKeyManagerRefreshed {
        key_count: usize,
        known_host_count: usize,
    },
    SshKeyGenerated {
        name: String,
        fingerprint: String,
    },
    SshKeyDeployed {
        host_id: HostId,
        already_present: bool,
    },
    KnownHostDeleted {
        line_number: usize,
    },
    SshKeyManagerFailed {
        reason: String,
    },
    LocalShellTabOpened {
        tab_id: TabId,
        pane_id: PaneId,
    },
    BroadcastStateChanged {
        tab_id: TabId,
        enabled: bool,
        target_count: usize,
    },
    PaneRecordingStarted {
        pane_id: PaneId,
        path: String,
    },
    PaneRecordingStopped {
        pane_id: PaneId,
        path: String,
    },
    SessionRecordingFailed {
        pane_id: Option<PaneId>,
        reason: String,
    },
    KeybindsUpdated,
    KeybindValidationFailed {
        action: BindAction,
        reason: String,
    },
    UpdateEvent(UpdateEvent),
    UpdateSettingsUpdated(UpdateSettings),
    UpdateRestartRequested {
        staged_version: String,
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

/// Narrow non-generic host interface for workspace-level focus, Tab/Split layout, and metadata updates.
pub trait WorkspaceHost {
    fn workspace_summary(&self) -> WorkspaceSummary;
    fn focused_pane(&self) -> Option<PaneId>;
    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary>;
    fn set_focused_pane(&mut self, pane_id: PaneId);
    fn update_pane_title(&mut self, pane_id: PaneId, title: String);
    fn update_pane_cwd(&mut self, pane_id: PaneId, cwd: String);
    fn mark_layout_dirty(&mut self);

    /// Read-only **Tab** summary projections in tab-strip order.
    fn tab_summaries(&self) -> Vec<TabSummary> {
        let ws = self.workspace_summary();
        let Some(pane_id) = ws.focused_pane_id else {
            return Vec::new();
        };
        let title = self
            .pane_summary(pane_id)
            .map(|p| p.title)
            .unwrap_or_else(|| format!("Tab {}", ws.active_tab_id.0));
        vec![TabSummary {
            tab_id: ws.active_tab_id,
            title,
            pane_count: 1,
            focused_pane_id: pane_id,
            active: true,
        }]
    }

    /// Snapshot of the current workspace **Tab** & split-tree layout projection.
    fn workspace_layout(&self) -> WorkspaceLayout {
        let ws = self.workspace_summary();
        let pane_id = ws.focused_pane_id.unwrap_or(PaneId(1));
        let title = self
            .pane_summary(pane_id)
            .map(|p| p.title)
            .unwrap_or_else(|| format!("Tab {}", ws.active_tab_id.0));
        WorkspaceLayout::single_pane(ws.active_tab_id, pane_id, title)
    }

    fn create_tab(&mut self, _title: Option<String>) -> Option<CreateTabOutcome> {
        None
    }

    fn switch_tab(&mut self, _tab_id: TabId) -> Option<WorkspaceVisibilityDiff> {
        None
    }

    fn close_tab(&mut self, _tab_id: TabId) -> Option<CloseTabOutcome> {
        None
    }

    fn reorder_tab(&mut self, _from_index: usize, _to_index: usize) -> bool {
        false
    }

    fn tear_off_tab(
        &mut self,
        _tab_id: TabId,
        _drop_position: Option<[f32; 2]>,
    ) -> Option<TearOffTabOutcome> {
        None
    }

    fn reattach_tab(
        &mut self,
        _window_id: DetachedWindowId,
        _tab_id: TabId,
    ) -> Option<ReattachTabOutcome> {
        None
    }

    fn split_pane(&mut self, _pane_id: PaneId, _axis: SplitAxis) -> Option<SplitPaneOutcome> {
        None
    }

    fn close_pane(&mut self, _pane_id: PaneId) -> Option<ClosePaneOutcome> {
        None
    }

    fn set_split_ratio(&mut self, _split_id: SplitId, _ratio: f32) -> Option<Vec<PaneId>> {
        None
    }

    fn focus_next_pane(&mut self, _reverse: bool) -> Option<PaneId> {
        None
    }
}
