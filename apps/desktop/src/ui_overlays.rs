//! Desktop shell overlays, popovers, Launch canvas, Connection Lifecycle views, pointer-anchored
//! Context Menu, and Universal Secondary Delete Confirmation modal matching `vard_design_final.html`.

use std::collections::HashMap;
use std::fmt;

use app_kernel::{
    AppCommand, BackupImportMode, BindAction, BuiltInRuleSummary, DEFAULT_TERMINAL_FONT_SIZE,
    DEFAULT_TERMINAL_LINE_HEIGHT_PCT, DangerSeverity, DiscoveredPluginSummary, Environment,
    GroupId, HighlightColorPreset, HostId, HostProviderStatusSummary, HostSummary,
    KeybindOverrides, KnownHostEntrySummary, MAX_TERMINAL_FONT_SIZE, MAX_TERMINAL_LINE_HEIGHT_PCT,
    MIN_TERMINAL_FONT_SIZE, MIN_TERMINAL_LINE_HEIGHT_PCT, Osc52ClipboardPolicy, Osc52ReadMode,
    PaneId, PluginCapability, PluginKind, PluginRuntimeStatusProjection, PluginSettings,
    PluginTrustState, SshKeySummary, TabId, TerminalAppearanceSettings, TerminalColorScheme,
    TerminalCursorStyle, UpdateChannel, UpdateKind, UpdatePhase, UpdateSettings,
    UpdateStatusProjection, VaultHost,
};
use app_kit::{EnvironmentTokens, icons};
use rune::{
    Color, ColorScheme, El, Key, KeyEvent, ScrollSpec, TextEdit, TextStyle, Transition, Tx, Vec2,
    col, el, icon, row, spacer, text,
};
use rune_kit::{Loader, Spinner, TextInput};
use zeroize::Zeroize;

use crate::DesktopApp;

pub const LAUNCH_CANVAS_KEY: &str = "vard-launch-canvas";
pub const VAULT_POPOVER_KEY: &str = "vard-vault-popover";
pub const VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY: &str = "vard-vault-security-settings-btn";
pub const TRANSPORT_POPOVER_KEY: &str = "vard-transport-popover";
pub const TRANSPORT_POPOVER_PROXY_VALUE_KEY: &str = "vard-transport-popover-proxy";
pub const SETTINGS_MODAL_KEY: &str = "vard-settings-modal";
pub const SETTINGS_NAV_INDICATOR_KEY: &str = "settings-nav-indicator";
pub const SETTINGS_NAV_VAULT_KEY: &str = "settings-nav-vault";
pub const SETTINGS_NAV_BINDS_KEY: &str = "settings-nav-binds";
pub const SETTINGS_NAV_ABOUT_UPDATE_KEY: &str = "settings-nav-about-update";
pub const SETTINGS_UPDATE_VERSION_KEY: &str = "settings-update-version";
pub const SETTINGS_UPDATE_STATUS_BADGE_KEY: &str = "settings-update-status-badge";
pub const SETTINGS_UPDATE_LAST_CHECKED_KEY: &str = "settings-update-last-checked";
pub const SETTINGS_UPDATE_CHECK_BTN_KEY: &str = "settings-update-check-btn";
pub const SETTINGS_UPDATE_DOWNLOAD_BTN_KEY: &str = "settings-update-download-btn";
pub const SETTINGS_UPDATE_SKIP_BTN_KEY: &str = "settings-update-skip-btn";
pub const SETTINGS_UPDATE_RESTART_BTN_KEY: &str = "settings-update-restart-btn";
pub const SETTINGS_UPDATE_INSTALLER_BTN_KEY: &str = "settings-update-installer-btn";
pub const SETTINGS_UPDATE_CLEAR_SKIPPED_BTN_KEY: &str = "settings-update-clear-skipped-btn";
pub const SETTINGS_UPDATE_PROGRESS_CARD_KEY: &str = "settings-update-progress-card";
pub const SETTINGS_UPDATE_PROGRESS_BAR_KEY: &str = "settings-update-progress-bar";
pub const SETTINGS_UPDATE_NOTES_CARD_KEY: &str = "settings-update-notes-card";
pub const SETTINGS_UPDATE_NOTES_SCROLL_KEY: &str = "settings-update-notes-scroll";
pub const SETTINGS_UPDATE_ERROR_BANNER_KEY: &str = "settings-update-error-banner";
pub const SETTINGS_UPDATE_ROLLBACK_BANNER_KEY: &str = "settings-update-rollback-banner";
pub const SETTINGS_UPDATE_CHANNEL_SEGMENT_KEY: &str = "settings-update-channel-segment";
pub const SETTINGS_UPDATE_CHANNEL_INDICATOR_KEY: &str = "settings-update-channel-indicator";
pub const SETTINGS_UPDATE_CHANNEL_STABLE_BTN_KEY: &str = "settings-update-channel-stable";
pub const SETTINGS_UPDATE_CHANNEL_BETA_BTN_KEY: &str = "settings-update-channel-beta";
pub const SETTINGS_UPDATE_AUTO_CHECK_TOGGLE_KEY: &str = "settings-update-auto-check-toggle";
pub const UPDATE_RESTART_CONFIRM_MODAL_KEY: &str = "vard-update-restart-confirm-modal";
pub const UPDATE_RESTART_CONFIRM_CANCEL_BTN_KEY: &str = "vard-update-restart-confirm-cancel";
pub const UPDATE_RESTART_CONFIRM_OK_BTN_KEY: &str = "vard-update-restart-confirm-ok";
pub const SETTINGS_BINDS_ERROR_KEY: &str = "settings-binds-error";
pub const SETTINGS_BINDS_NOTICE_KEY: &str = "settings-binds-notice";
pub const SETTINGS_BINDS_RESET_ALL_BTN_KEY: &str = "settings-binds-reset-all-btn";
pub const SETTINGS_BINDS_RESET_ALL_CONFIRM_BTN_KEY: &str = "settings-binds-reset-all-confirm-btn";
pub const SETTINGS_BINDS_RESET_ALL_CANCEL_BTN_KEY: &str = "settings-binds-reset-all-cancel-btn";

pub fn settings_bind_record_btn_key(action: BindAction) -> String {
    format!("settings-bind-record-{action:?}")
}

pub fn settings_bind_reset_btn_key(action: BindAction) -> String {
    format!("settings-bind-reset-{action:?}")
}
pub const SETTINGS_VAULT_MODE_BADGE_KEY: &str = "settings-vault-mode-badge";
pub const SETTINGS_VAULT_NEW_PASSWORD_KEY: &str = "settings-vault-new-password";
pub const SETTINGS_VAULT_CONFIRM_PASSWORD_KEY: &str = "settings-vault-confirm-password";
pub const SETTINGS_VAULT_ERROR_KEY: &str = "settings-vault-error";
pub const SETTINGS_VAULT_NOTICE_KEY: &str = "settings-vault-notice";
pub const SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY: &str = "settings-vault-password-submit-btn";
pub const SETTINGS_VAULT_DISABLE_PASSWORD_BTN_KEY: &str = "settings-vault-disable-password-btn";
pub const SETTINGS_VAULT_BACKUP_CARD_KEY: &str = "settings-vault-backup-card";
pub const SETTINGS_VAULT_BACKUP_EXPORT_BTN_KEY: &str = "settings-vault-backup-export-btn";
pub const SETTINGS_VAULT_BACKUP_IMPORT_BTN_KEY: &str = "settings-vault-backup-import-btn";
pub const SETTINGS_VAULT_BACKUP_NOTICE_KEY: &str = "settings-vault-backup-notice";
pub const SETTINGS_VAULT_BACKUP_ERROR_KEY: &str = "settings-vault-backup-error";
pub const SETTINGS_SSH_KEY_MANAGER_CARD_KEY: &str = "settings-ssh-key-manager-card";
pub const SETTINGS_SSH_KEY_REFRESH_BTN_KEY: &str = "settings-ssh-key-refresh-btn";
pub const SETTINGS_SSH_KEY_FILENAME_INPUT_KEY: &str = "settings-ssh-key-filename-input";
pub const SETTINGS_SSH_KEY_COMMENT_INPUT_KEY: &str = "settings-ssh-key-comment-input";
pub const SETTINGS_SSH_KEY_PASSPHRASE_INPUT_KEY: &str = "settings-ssh-key-passphrase-input";
pub const SETTINGS_SSH_KEY_GENERATE_BTN_KEY: &str = "settings-ssh-key-generate-btn";
pub const SETTINGS_SSH_KEY_NOTICE_KEY: &str = "settings-ssh-key-notice";
pub const SETTINGS_SSH_KEY_ERROR_KEY: &str = "settings-ssh-key-error";
pub const SETTINGS_SSH_KEY_DEPLOY_HOST_CYCLE_BTN_KEY: &str = "settings-ssh-key-deploy-host-btn";
pub const SETTINGS_KNOWN_HOSTS_CARD_KEY: &str = "settings-known-hosts-card";
pub const SETTINGS_KNOWN_HOSTS_FILTER_INPUT_KEY: &str = "settings-known-hosts-filter-input";
pub const SETTINGS_KNOWN_HOSTS_NOTICE_KEY: &str = "settings-known-hosts-notice";
pub const SETTINGS_KNOWN_HOSTS_ERROR_KEY: &str = "settings-known-hosts-error";
pub const SETTINGS_VAULT_SUBTAB_PROTECTION_KEY: &str = "settings-vault-subtab-protection";
pub const SETTINGS_VAULT_SUBTAB_SSH_KEYS_KEY: &str = "settings-vault-subtab-ssh-keys";
pub const SETTINGS_VAULT_SUBTAB_KNOWN_HOSTS_KEY: &str = "settings-vault-subtab-known-hosts";

pub fn settings_ssh_key_copy_btn_key(name: &str) -> String {
    format!("settings-ssh-key-copy-{name}")
}

pub fn settings_ssh_key_deploy_btn_key(name: &str) -> String {
    format!("settings-ssh-key-deploy-{name}")
}

pub fn settings_known_host_delete_btn_key(line_number: usize) -> String {
    format!("settings-known-host-delete-{line_number}")
}
pub const VAULT_BACKUP_EXPORT_MODAL_KEY: &str = "vard-vault-backup-export-modal";
pub const VAULT_BACKUP_IMPORT_MODAL_KEY: &str = "vard-vault-backup-import-modal";
pub const VAULT_BACKUP_PASSWORD_KEY: &str = "vault-backup-password";
pub const VAULT_BACKUP_CONFIRM_PASSWORD_KEY: &str = "vault-backup-confirm-password";
pub const VAULT_BACKUP_PATH_BTN_KEY: &str = "vault-backup-path-btn";
pub const VAULT_BACKUP_MODE_MERGE_BTN_KEY: &str = "vault-backup-mode-merge-btn";
pub const VAULT_BACKUP_MODE_REPLACE_BTN_KEY: &str = "vault-backup-mode-replace-btn";
pub const VAULT_BACKUP_REPLACE_WARNING_KEY: &str = "vault-backup-replace-warning";
pub const VAULT_BACKUP_ERROR_KEY: &str = "vault-backup-error";
pub const VAULT_BACKUP_SPINNER_KEY: &str = "vault-backup-spinner";
pub const VAULT_BACKUP_CANCEL_BTN_KEY: &str = "vault-backup-cancel-btn";
pub const VAULT_BACKUP_SUBMIT_BTN_KEY: &str = "vault-backup-submit-btn";
pub const SETTINGS_AUTOLOCK_SEGMENT_KEY: &str = "settings-autolock-segment";
pub const SETTINGS_AUTOLOCK_OFF_BTN_KEY: &str = "settings-autolock-off";
pub const SETTINGS_AUTOLOCK_5M_BTN_KEY: &str = "settings-autolock-5m";
pub const SETTINGS_AUTOLOCK_15M_BTN_KEY: &str = "settings-autolock-15m";
pub const SETTINGS_AUTOLOCK_30M_BTN_KEY: &str = "settings-autolock-30m";
pub const SETTINGS_AUTOLOCK_60M_BTN_KEY: &str = "settings-autolock-60m";
pub const SETTINGS_THEME_INDICATOR_KEY: &str = "settings-theme-indicator";
pub const SETTINGS_TERM_FONT_FAMILY_INPUT_KEY: &str = "settings-term-font-family-input";
pub const SETTINGS_TERM_FONT_SIZE_DEC_KEY: &str = "settings-term-font-size-dec";
pub const SETTINGS_TERM_FONT_SIZE_VAL_KEY: &str = "settings-term-font-size-val";
pub const SETTINGS_TERM_FONT_SIZE_INC_KEY: &str = "settings-term-font-size-inc";
pub const SETTINGS_TERM_FONT_SIZE_RESET_KEY: &str = "settings-term-font-size-reset";
pub const SETTINGS_TERM_LINE_HEIGHT_DEC_KEY: &str = "settings-term-line-height-dec";
pub const SETTINGS_TERM_LINE_HEIGHT_VAL_KEY: &str = "settings-term-line-height-val";
pub const SETTINGS_TERM_LINE_HEIGHT_INC_KEY: &str = "settings-term-line-height-inc";
pub const SETTINGS_TERM_LINE_HEIGHT_RESET_KEY: &str = "settings-term-line-height-reset";
pub const SETTINGS_TERM_CURSOR_STYLE_SEGMENT_KEY: &str = "settings-term-cursor-style-segment";
pub const SETTINGS_TERM_CURSOR_STYLE_INDICATOR_KEY: &str = "settings-term-cursor-style-indicator";
pub const SETTINGS_TERM_CURSOR_BLINK_TOGGLE_KEY: &str = "settings-term-cursor-blink-toggle";
pub const SETTINGS_CMD_ALERT_THRESHOLD_SEGMENT_KEY: &str = "settings-cmd-alert-threshold-segment";
pub const SETTINGS_DESKTOP_NOTIFY_SWITCH_KEY: &str = "settings-desktop-notify-switch";
pub const SETTINGS_OSC52_WRITE_SWITCH_KEY: &str = "settings-osc52-write-switch";
pub const SETTINGS_OSC52_READ_NON_PROD_SWITCH_KEY: &str = "settings-osc52-read-non-prod-switch";
pub const SETTINGS_OSC52_READ_PROD_SWITCH_KEY: &str = "settings-osc52-read-prod-switch";
pub const TERMINAL_ERGONOMICS_NOTICE_BANNER_KEY: &str = "vard-terminal-ergonomics-notice";
pub const TERMINAL_ERGONOMICS_NOTICE_DISMISS_BTN_KEY: &str =
    "vard-terminal-ergonomics-notice-dismiss-btn";
pub const WORKSPACE_PRESET_MODAL_KEY: &str = "vard-workspace-preset-modal";
pub const WORKSPACE_PRESET_NAME_INPUT_KEY: &str = "vard-workspace-preset-name-input";
pub const WORKSPACE_PRESET_CONFIRM_BTN_KEY: &str = "vard-workspace-preset-confirm-btn";
pub const WORKSPACE_PRESET_CANCEL_BTN_KEY: &str = "vard-workspace-preset-cancel-btn";

pub fn workspace_preset_tunnel_switch_key(tunnel_id: app_kernel::TunnelId) -> String {
    format!("vard-workspace-preset-tunnel-{}", tunnel_id.0)
}

/// Returns the deterministic element key for a background command alert threshold option.
pub fn settings_cmd_alert_threshold_btn_key(secs: u64) -> String {
    format!("settings-cmd-alert-{secs}s")
}

/// Returns the deterministic element key for a terminal cursor style button in Settings -> 外观.
pub const fn settings_cursor_style_btn_key(style: TerminalCursorStyle) -> &'static str {
    match style {
        TerminalCursorStyle::Block => "settings-term-cursor-block",
        TerminalCursorStyle::Bar => "settings-term-cursor-bar",
        TerminalCursorStyle::Underline => "settings-term-cursor-underline",
    }
}

/// Returns the deterministic element key for a terminal color scheme preset card in Settings -> 外观.
pub fn settings_color_scheme_btn_key(scheme: TerminalColorScheme) -> String {
    format!("settings-term-scheme-{}", scheme.id())
}
pub const SETTINGS_NAV_PLUGINS_KEY: &str = "settings-nav-plugins";
pub const SETTINGS_PLUGIN_DANGER_TOGGLE_KEY: &str = "settings-plugin-toggle-danger-guard";
pub const SETTINGS_PLUGIN_LOG_TOGGLE_KEY: &str = "settings-plugin-toggle-log-highlighter";
pub const SETTINGS_PLUGIN_AUTO_EXPECT_TOGGLE_KEY: &str = "settings-plugin-toggle-auto-expect";
pub const SETTINGS_PLUGIN_DANGER_DISABLED_WARNING_KEY: &str =
    "settings-plugin-danger-disabled-banner";
pub const SETTINGS_PLUGIN_DANGER_EXPAND_KEY: &str = "settings-plugin-danger-rules-toggle";
pub const SETTINGS_PLUGIN_DANGER_RULES_KEY: &str = "settings-plugin-danger-rules-panel";
pub const SETTINGS_PLUGIN_DANGER_PATTERN_INPUT_KEY: &str = "settings-plugin-danger-pattern-input";
pub const SETTINGS_PLUGIN_DANGER_REASON_INPUT_KEY: &str = "settings-plugin-danger-reason-input";
pub const SETTINGS_DANGER_ADD_BTN_KEY: &str = "settings-plugin-danger-add-btn";
pub const SETTINGS_DANGER_ERROR_KEY: &str = "settings-plugin-danger-error";
pub const SETTINGS_PLUGIN_LOG_EXPAND_KEY: &str = "settings-plugin-log-rules-toggle";
pub const SETTINGS_PLUGIN_LOG_RULES_KEY: &str = "settings-plugin-log-rules-panel";
pub const SETTINGS_PLUGIN_LOG_KEYWORD_INPUT_KEY: &str = "settings-plugin-log-keyword-input";
pub const SETTINGS_PLUGIN_LOG_CASE_TOGGLE_KEY: &str = "settings-plugin-log-case-toggle";
pub const SETTINGS_LOG_ADD_BTN_KEY: &str = "settings-plugin-log-add-btn";
pub const SETTINGS_LOG_ERROR_KEY: &str = "settings-plugin-log-error";
pub const SETTINGS_PLUGIN_AUTO_EXPECT_RULES_TOGGLE_KEY: &str =
    "settings-plugin-auto-expect-rules-toggle";
pub const SETTINGS_PLUGIN_RELOAD_CARD_KEY: &str = "settings-plugin-reload-card";
pub const SETTINGS_PLUGIN_RELOAD_BTN_KEY: &str = "settings-plugin-reload-btn";
pub const SETTINGS_PLUGIN_RELOAD_ERROR_KEY: &str = "settings-plugin-reload-error";
pub const SETTINGS_PLUGIN_RELOAD_NOTICE_KEY: &str = "settings-plugin-reload-notice";
pub const SETTINGS_PLUGIN_BUILTIN_SECTION_KEY: &str = "settings-plugin-builtin-section";
pub const SETTINGS_PLUGIN_OFFICIAL_SECTION_KEY: &str = "settings-plugin-official-section";
pub const SETTINGS_PLUGIN_EXTERNAL_SECTION_KEY: &str = "settings-plugin-external-section";
pub const SETTINGS_PLUGIN_INSTALL_BTN_KEY: &str = "settings-plugin-install-btn";
pub const SETTINGS_PLUGIN_INSTALL_FOLDER_BTN_KEY: &str = "settings-plugin-install-folder-btn";
pub const SETTINGS_PLUGIN_REFRESH_PROVIDERS_BTN_KEY: &str = "settings-plugin-refresh-providers-btn";
pub const SETTINGS_PLUGIN_RELOAD_EXT_BTN_KEY: &str = "settings-plugin-reload-ext-btn";
pub const SETTINGS_PLUGIN_MANAGER_NOTICE_KEY: &str = "settings-plugin-manager-notice";
pub const SETTINGS_PLUGIN_MANAGER_ERROR_KEY: &str = "settings-plugin-manager-error";
pub const SETTINGS_PLUGIN_EXTERNAL_EMPTY_KEY: &str = "settings-plugin-external-empty";
pub const PLUGIN_TRUST_MODAL_KEY: &str = "vard-plugin-trust-modal";
pub const PLUGIN_TRUST_BODY_SCROLL_KEY: &str = "vard-plugin-trust-body-scroll";
pub const PLUGIN_TRUST_SHA256_KEY: &str = "vard-plugin-trust-sha256";
pub const PLUGIN_TRUST_CANCEL_BTN_KEY: &str = "vard-plugin-trust-cancel";
pub const PLUGIN_TRUST_APPROVE_BTN_KEY: &str = "vard-plugin-trust-approve";

pub fn settings_official_plugin_card_key(plugin_id: &str) -> String {
    format!("settings-official-plugin-card-{plugin_id}")
}

pub fn settings_official_plugin_toggle_key(plugin_id: &str) -> String {
    format!("settings-official-plugin-toggle-{plugin_id}")
}

pub fn settings_official_plugin_cap_key(plugin_id: &str, capability: &str) -> String {
    format!("settings-official-plugin-cap-{plugin_id}-{capability}")
}

pub fn settings_ext_plugin_card_key(plugin_id: &str) -> String {
    format!("settings-ext-plugin-card-{plugin_id}")
}

pub fn settings_ext_plugin_toggle_key(plugin_id: &str) -> String {
    format!("settings-ext-plugin-toggle-{plugin_id}")
}

pub fn settings_ext_plugin_trust_btn_key(plugin_id: &str) -> String {
    format!("settings-ext-plugin-trust-{plugin_id}")
}

pub fn settings_ext_plugin_revoke_btn_key(plugin_id: &str) -> String {
    format!("settings-ext-plugin-revoke-{plugin_id}")
}

pub fn settings_ext_plugin_uninstall_btn_key(plugin_id: &str) -> String {
    format!("settings-ext-plugin-uninstall-{plugin_id}")
}

pub fn settings_ext_plugin_diag_key(plugin_id: &str) -> String {
    format!("settings-ext-plugin-diag-{plugin_id}")
}
pub const SETTINGS_RECORDING_CARD_KEY: &str = "settings-session-recording-card";
pub const SETTINGS_PROD_AUTO_RECORD_TOGGLE_KEY: &str = "settings-prod-auto-record-toggle";
pub const SETTINGS_PROD_READONLY_CARD_KEY: &str = "settings-prod-readonly-card";
pub const SETTINGS_PROD_READONLY_DEFAULT_TOGGLE_KEY: &str = "settings-prod-readonly-default-toggle";
pub const SETTINGS_SESSION_LOG_DIR_INPUT_KEY: &str = "settings-session-log-dir-input";
pub const SETTINGS_SESSION_LOG_DIR_SAVE_BTN_KEY: &str = "settings-session-log-dir-save-btn";
pub const LAUNCH_LOCAL_SHELL_BTN_KEY: &str = "vard-launch-local-shell-btn";
pub const LAUNCH_ADJACENT_SESSION_BTN_KEY: &str = "vard-launch-adjacent-session-btn";
pub const BROADCAST_BANNER_KEY: &str = "vard-broadcast-banner";
pub const BROADCAST_SELECT_ALL_BTN_KEY: &str = "vard-broadcast-select-all-btn";
pub const BROADCAST_EXIT_BTN_KEY: &str = "vard-broadcast-exit-btn";
pub const RECORDING_NOTICE_BANNER_KEY: &str = "vard-recording-notice-banner";
pub const RECORDING_NOTICE_COPY_BTN_KEY: &str = "vard-recording-notice-copy-btn";
pub const RECORDING_NOTICE_DISMISS_BTN_KEY: &str = "vard-recording-notice-dismiss-btn";

pub fn broadcast_pane_chip_key(pane_id: PaneId) -> String {
    format!("vard-broadcast-pane-chip-{}", pane_id.0)
}

/// Minimum required character length for a Vault master password.
pub const MIN_MASTER_PASSWORD_CHARS: usize = 6;

/// Validates a new master password and confirmation pair for Settings → Vault & Security.
pub fn validate_master_password(
    new_password: &str,
    confirm_password: &str,
) -> Result<(), &'static str> {
    if new_password.chars().count() < MIN_MASTER_PASSWORD_CHARS {
        return Err("主密码长度至少为 6 个字符。");
    }
    if new_password != confirm_password {
        return Err("两次输入的主密码不一致。");
    }
    Ok(())
}

/// Validates an encrypted backup export password and confirmation pair.
pub fn validate_backup_export_password(
    password: &str,
    confirm_password: &str,
) -> Result<(), &'static str> {
    if password.chars().count() < MIN_MASTER_PASSWORD_CHARS {
        return Err("备份密码长度至少为 6 个字符。");
    }
    if password != confirm_password {
        return Err("两次输入的备份密码不一致。");
    }
    Ok(())
}

/// Computes a default backup filename `vard-backup-YYYYMMDD.vard.bak` from UTC Unix seconds
/// using pure integer civil-date conversion (zero extra crate dependencies).
pub fn default_backup_filename_for_unix_secs(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("vard-backup-{year:04}{m:02}{d:02}.vard.bak")
}

/// Computes the default encrypted backup filename (`vard-backup-YYYYMMDD.vard.bak`) for today.
pub fn default_backup_filename() -> String {
    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    default_backup_filename_for_unix_secs(unix_secs)
}
pub const SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY: &str = "settings-sync-right-drawer-toggle";
pub const SSH_DIAG_MODAL_KEY: &str = "vard-ssh-diag-modal";
pub const CONTEXT_MENU_KEY: &str = "vard-context-menu";
pub const CONFIRM_DELETE_MODAL_KEY: &str = "vard-confirm-delete-modal";
pub const CONN_LIFECYCLE_CARD_KEY: &str = "vard-conn-lifecycle-card";
pub const CONN_LIFECYCLE_CANCEL_BTN_KEY: &str = "vard-conn-lifecycle-cancel-btn";

/// Which feature tab is currently active inside the unified 372px right tool drawer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RightDrawerTab {
    Sftp,
    Tunnels,
    Snippets,
    Fleet,
    AiAssistant,
}

/// User theme preference; defaults to [`ThemeMode::System`] (follow OS appearance).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemeMode {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemeMode {
    /// Resolves whether dark mode should render given the live OS `system_dark` flag.
    pub fn resolve(self, system_dark: bool) -> bool {
        match self {
            Self::System => system_dark,
            Self::Dark => true,
            Self::Light => false,
        }
    }

    /// Maps this theme preference to Rune's native window [`ColorScheme`].
    pub fn to_color_scheme(self) -> ColorScheme {
        match self {
            Self::System => ColorScheme::System,
            Self::Dark => ColorScheme::Dark,
            Self::Light => ColorScheme::Light,
        }
    }
}

/// Active tab inside the 5-tab Settings modal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SettingsTab {
    #[default]
    Appearance,
    Plugins,
    Binds,
    VaultSecurity,
    AiAssistant,
    AboutUpdate,
}

/// Active off-thread envelope switch initiated from Settings → Vault & Security.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultSecurityPendingOp {
    EnablePassword,
    ChangePassword,
    DisablePassword,
}

/// Transient form state for Settings → Vault & Security (sensitive fields are always cleared on
/// submission, completion, tab switch, Settings close, and Vault lock).
#[derive(Debug, Default)]
pub struct VaultSecurityFormState {
    pub sync: crate::vault_sync::SyncForm,
    pub new_password_edit: TextEdit,
    pub confirm_password_edit: TextEdit,
    pub validation_error: Option<String>,
    pub status_notice: Option<String>,
    pub backup_notice: Option<String>,
    pub backup_error: Option<String>,
    pub pending_op: Option<VaultSecurityPendingOp>,
    pub in_flight: bool,
}

impl VaultSecurityFormState {
    /// Clears sensitive master-password text inputs without altering inline feedback or in-flight state.
    pub fn clear_sensitive_inputs(&mut self) {
        self.sync.clear_secrets();
        self.new_password_edit.text.zeroize();
        self.new_password_edit.replace_text("");
        self.confirm_password_edit.text.zeroize();
        self.confirm_password_edit.replace_text("");
    }

    /// Resets transient form inputs and inline feedback while preserving `in_flight` / `pending_op`
    /// if an off-thread envelope switch is still running.
    pub fn clear_form(&mut self) {
        self.clear_sensitive_inputs();
        self.validation_error = None;
        self.status_notice = None;
        self.backup_notice = None;
        self.backup_error = None;
    }

    /// Resets all form fields, inline feedback, and in-flight operation tracking (used on Vault lock).
    pub fn reset_all(&mut self) {
        self.clear_form();
        self.sync = Default::default();
        self.in_flight = false;
        self.pending_op = None;
    }
}

/// Active encrypted backup modal kind shown above Settings → Vault & Security.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultBackupModalKind {
    Export,
    Import,
}

/// Active off-thread encrypted backup operation initiated from the backup modal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultBackupPendingOp {
    Export { path: String },
    Import { mode: BackupImportMode },
}

/// Transient modal state for encrypted Vault backup export & restore (`click_outside = false`,
/// sensitive password fields always zeroized and cleared immediately on submit/cancel/lock/drop).
#[derive(Default)]
pub struct VaultBackupModalState {
    pub open_kind: Option<VaultBackupModalKind>,
    pub path: Option<String>,
    pub password_edit: TextEdit,
    pub confirm_password_edit: TextEdit,
    pub import_mode: BackupImportMode,
    pub error: Option<String>,
    pub pending_op: Option<VaultBackupPendingOp>,
    pub in_flight: bool,
}

impl fmt::Debug for VaultBackupModalState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultBackupModalState")
            .field("open_kind", &self.open_kind)
            .field("path", &self.path)
            .field("password_edit", &"[REDACTED]")
            .field("confirm_password_edit", &"[REDACTED]")
            .field("import_mode", &self.import_mode)
            .field("error", &self.error)
            .field("pending_op", &self.pending_op)
            .field("in_flight", &self.in_flight)
            .finish()
    }
}

impl Drop for VaultBackupModalState {
    fn drop(&mut self) {
        self.clear_sensitive_inputs();
    }
}

impl VaultBackupModalState {
    pub fn is_open(&self) -> bool {
        self.open_kind.is_some()
    }

    pub fn open_export(&mut self) {
        if self.in_flight {
            return;
        }
        self.open_kind = Some(VaultBackupModalKind::Export);
        self.path = None;
        self.clear_sensitive_inputs();
        self.error = None;
    }

    pub fn open_import(&mut self, path: String) {
        if self.in_flight {
            return;
        }
        self.open_kind = Some(VaultBackupModalKind::Import);
        self.path = Some(path);
        self.import_mode = BackupImportMode::Merge;
        self.clear_sensitive_inputs();
        self.error = None;
    }

    pub fn clear_sensitive_inputs(&mut self) {
        self.password_edit.text.zeroize();
        self.password_edit.replace_text("");
        self.confirm_password_edit.text.zeroize();
        self.confirm_password_edit.replace_text("");
    }

    pub fn close(&mut self) {
        self.open_kind = None;
        self.path = None;
        self.clear_sensitive_inputs();
        self.error = None;
    }

    pub fn reset_all(&mut self) {
        self.close();
        self.in_flight = false;
        self.pending_op = None;
    }
}

/// Explicit connection lifecycle presentation mode (drives Connecting / Failed / ConnectedFresh UI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionUiStage {
    Connecting {
        jump_label: Option<String>,
        identity_hint: String,
    },
    Failed {
        error_code: String,
        summary: String,
        trace_lines: Vec<String>,
    },
    ConnectedFresh {
        cipher: String,
        rtt_ms: u32,
        tunnel_count: usize,
    },
}

/// One action item inside the global pointer-anchored right-click Context Menu.
#[derive(Clone, Debug)]
pub enum ContextMenuEntry {
    Action {
        label: String,
        kbd: Option<String>,
        danger: bool,
        disabled: bool,
        action: ContextMenuAction,
    },
    Divider,
}

/// Concrete action dispatched when clicking an entry in the Context Menu.
#[derive(Clone, Debug)]
pub enum ContextMenuAction {
    DuplicateTabMux(TabId),
    ReconnectTabHost(TabId),
    TearOffTab(TabId),
    ReattachDetachedTab {
        window_id: app_kernel::DetachedWindowId,
        tab_id: TabId,
    },
    CloseOtherTabs(TabId),
    CloseTabsToRight(TabId),
    CloseAllTabs,
    CloseTab(TabId),
    ConnectHost {
        host_id: HostId,
        in_split: bool,
    },
    EditHost(HostId),
    PromoteProviderHostToVault(HostId),
    RefreshHostProviders,
    ToggleProviderSection {
        provider_id: String,
        provider_name: String,
    },
    RequestDeleteHost {
        host_id: HostId,
        label: String,
        endpoint: String,
        env: Environment,
    },
    AddHostInGroup(GroupId),
    AddHostRoot,
    NewGroup,
    ToggleGroup(GroupId),
    RequestDeleteGroup {
        group_id: GroupId,
        name: String,
    },
    PaneCopy(PaneId),
    PanePaste(PaneId),
    PaneCopyLastCommandOutput(PaneId),
    PaneJumpPrevPrompt(PaneId),
    PaneJumpNextPrompt(PaneId),
    PaneToggleLastCommandFold(PaneId),
    PaneSearchSelection(PaneId),
    PaneSaveSelectionAsSnippet(PaneId),
    PaneClearBuffer(PaneId),
    PaneFind(PaneId),
    PaneToggleZoom(PaneId),
    PaneSplitAxis {
        pane_id: PaneId,
        axis: app_kernel::SplitAxis,
    },
    PaneOpenTransportInspector,
    PaneToggleBroadcast,
    PaneToggleRecording(PaneId),
    PaneToggleReadOnlyLock(PaneId),
    PaneTimedUnlockWrites {
        pane_id: PaneId,
        duration_secs: u64,
    },
    PaneToggleHostAutoRecord {
        host_id: HostId,
        next_policy: Option<bool>,
    },
    PaneClose(PaneId),
    SftpOpenDir {
        host_id: HostId,
        path: String,
    },
    SftpNewDir,
    SftpToggleShowHidden,
    SftpToggleFollowCwd,
    SftpCopyPath(String),
    SftpCdInTerminal {
        host_id: HostId,
        remote_path: String,
    },
    SftpSafeEdit {
        host_id: HostId,
        remote_path: String,
    },
    SftpDownload {
        host_id: HostId,
        remote_path: String,
        is_dir: bool,
    },
    SftpRename(String),
    SftpRenameSelected,
    SftpOpenChmod(String),
    SftpJumpToSymlinkTarget {
        host_id: HostId,
        dest_path: String,
    },
    RequestDeleteSftp {
        host_id: HostId,
        path: String,
        is_dir: bool,
        host_label: String,
        env: Environment,
    },
    SftpQuickPreview {
        host_id: HostId,
        remote_path: String,
    },
    SftpTailFollow {
        host_id: HostId,
        remote_path: String,
    },
    SftpArchiveDownload {
        host_id: HostId,
        remote_path: String,
    },
    SftpSyncPreview {
        host_id: HostId,
        remote_path: String,
        host_label: String,
        is_prod: bool,
    },
}

/// Active pointer-anchored Context Menu state.
#[derive(Clone, Debug)]
pub struct ContextMenuState {
    pub x: f32,
    pub y: f32,
    pub items: Vec<ContextMenuEntry>,
}

/// Action executed ONLY after explicit click on `Confirm Delete` in the Secondary Confirm Modal.
#[derive(Clone, Debug)]
pub enum PendingDeleteTarget {
    Host(HostId),
    Group(GroupId),
    SftpEntry {
        host_id: HostId,
        path: String,
        is_dir: bool,
    },
    Tunnel(app_kernel::TunnelId),
    Snippet(app_kernel::SnippetId),
    KnownHostEntry {
        line_number: usize,
        expected_fingerprint: String,
    },
    ExternalPlugin {
        plugin_id: String,
    },
    WorkspacePreset(app_kernel::WorkspacePresetId),
}

/// Builds a Universal Secondary Delete Confirmation Modal (`click_outside = false`, `Enter`
/// blocked) before removing a saved workspace layout preset from the **Vault**.
pub fn workspace_preset_delete_confirm_state(
    preset_id: app_kernel::WorkspacePresetId,
    preset_name: String,
) -> DeleteConfirmState {
    DeleteConfirmState {
        badge: "删除工作区预设".to_owned(),
        env: None,
        host_name: None,
        title: format!("删除工作区预设「{preset_name}」？"),
        desc: "删除后将从凭据库移除该分屏布局与关联隧道配置，不影响已保存的主机与隧道本身。"
            .to_owned(),
        target_text: preset_name,
        target: PendingDeleteTarget::WorkspacePreset(preset_id),
    }
}

/// Builds a Universal Secondary Delete Confirmation Modal (`click_outside = false`, `Enter`
/// blocked) before removing an external plugin directory inside `~/.vard/plugins/`.
pub fn plugin_uninstall_confirm_state(
    plugin_id: String,
    plugin_name: String,
    root_dir_display: String,
) -> DeleteConfirmState {
    DeleteConfirmState {
        badge: "卸载插件".to_owned(),
        env: None,
        host_name: None,
        title: format!("确认卸载扩展插件「{plugin_name}」？"),
        desc: "确认后将删除用户插件目录中的该插件文件夹，并同步撤销其信任授权与运行实例。内置核心插件不会受到影响。"
            .to_owned(),
        target_text: format!("{plugin_id}\n{root_dir_display}"),
        target: PendingDeleteTarget::ExternalPlugin { plugin_id },
    }
}

/// Modal state for the Capability & SHA-256 Fingerprint Trust Approval Dialog
/// (`click_outside = false`, registered in `AppState::has_blocking_modal()`, `Escape` cancels,
/// `Enter` NEVER auto-trusts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginTrustDialogState {
    pub plugin_id: String,
    pub plugin_name: String,
    pub version: String,
    pub description: String,
    pub entry_display: String,
    pub sha256: String,
    pub previous_approved_sha256: Option<String>,
    pub capabilities: Vec<PluginCapability>,
    pub is_reapproval: bool,
}

impl PluginTrustDialogState {
    /// Builds a trust approval dialog payload from a discovered external plugin summary.
    pub fn from_summary(
        summary: &DiscoveredPluginSummary,
        previous_approved_sha256: Option<String>,
    ) -> Option<Self> {
        let sha256 = summary.sha256.clone()?;
        if summary.capabilities.is_empty()
            || matches!(
                summary.trust_state,
                PluginTrustState::BuiltIn | PluginTrustState::InvalidManifest
            )
        {
            return None;
        }
        let entry_path = summary.root_dir.join(&summary.entry);
        Some(Self {
            plugin_id: summary.id.clone(),
            plugin_name: summary.name.clone(),
            version: summary.version.clone(),
            description: summary.description.clone(),
            entry_display: entry_path.display().to_string(),
            sha256,
            previous_approved_sha256,
            capabilities: summary.capabilities.clone(),
            is_reapproval: summary.trust_state == PluginTrustState::ModifiedNeedsReapproval,
        })
    }
}

/// Builds a Universal Secondary Delete Confirmation Modal (`click_outside = false`, `Enter`
/// blocked) before removing a `~/.ssh/known_hosts` entry.
pub fn known_host_delete_confirm_state(
    line_number: usize,
    host_pattern: String,
    fingerprint: String,
    is_hashed: bool,
) -> DeleteConfirmState {
    let display_host = if is_hashed {
        format!("已哈希主机条目（第 {line_number} 行）")
    } else {
        host_pattern.clone()
    };
    DeleteConfirmState {
        badge: "KNOWN_HOSTS".to_owned(),
        env: None,
        host_name: None,
        title: "移除已知主机指纹？".to_owned(),
        desc: "确认后将原子重写 ~/.ssh/known_hosts 并移除该行记录（其余注释、哈希条目与主机记录保持不变）；下次连接该主机时将重新进行首次信任确认。".to_owned(),
        target_text: format!("{display_host}\n{fingerprint}"),
        target: PendingDeleteTarget::KnownHostEntry {
            line_number,
            expected_fingerprint: fingerprint,
        },
    }
}

/// Sub-view selector inside `Settings → Vault 与安全`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VaultSecuritySubTab {
    #[default]
    VaultProtection,
    Sync,
    SshKeys,
    KnownHosts,
}

/// Transient UI state for SSH Key Manager & `~/.ssh/known_hosts` Manager inside
/// `Settings → Vault 与安全`.
#[derive(Default)]
pub struct SshKeyManagerUiState {
    pub active_sub_tab: VaultSecuritySubTab,
    pub key_filename_edit: TextEdit,
    pub key_comment_edit: TextEdit,
    pub key_passphrase_edit: TextEdit,
    pub known_hosts_filter_edit: TextEdit,
    pub selected_deploy_host_id: Option<HostId>,
    pub keys: Vec<SshKeySummary>,
    pub known_hosts: Vec<KnownHostEntrySummary>,
    pub keygen_in_flight: bool,
    pub deploy_in_flight: bool,
    pub known_hosts_in_flight: bool,
    pub key_notice: Option<String>,
    pub key_error: Option<String>,
    pub known_hosts_notice: Option<String>,
    pub known_hosts_error: Option<String>,
}

impl fmt::Debug for SshKeyManagerUiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeyManagerUiState")
            .field("key_filename", &self.key_filename_edit.text)
            .field("key_passphrase", &"[REDACTED]")
            .field("keys_len", &self.keys.len())
            .field("known_hosts_len", &self.known_hosts.len())
            .field("keygen_in_flight", &self.keygen_in_flight)
            .field("deploy_in_flight", &self.deploy_in_flight)
            .field("known_hosts_in_flight", &self.known_hosts_in_flight)
            .finish()
    }
}

impl Drop for SshKeyManagerUiState {
    fn drop(&mut self) {
        self.clear_sensitive_inputs();
    }
}

impl SshKeyManagerUiState {
    pub fn clear_sensitive_inputs(&mut self) {
        let mut raw = std::mem::take(&mut self.key_passphrase_edit.text);
        raw.zeroize();
        self.key_passphrase_edit.replace_text("");
    }

    pub fn clear_transient(&mut self) {
        self.clear_sensitive_inputs();
        self.key_notice = None;
        self.key_error = None;
        self.known_hosts_notice = None;
        self.known_hosts_error = None;
    }
}

/// Universal Secondary Delete Confirmation Modal state (`Enter` NEVER confirms!).
#[derive(Clone, Debug)]
pub struct DeleteConfirmState {
    pub badge: String,
    pub env: Option<Environment>,
    pub host_name: Option<String>,
    pub title: String,
    pub desc: String,
    pub target_text: String,
    pub target: PendingDeleteTarget,
}

/// Explicit confirmation modal state shown before restarting into a staged update while active
/// production **Panes** or in-flight SFTP transfers exist (`click_outside = false`, `Enter` NEVER
/// auto-confirms).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateRestartConfirmState {
    pub staged_version: String,
    pub active_prod_panes: Vec<String>,
    pub active_sftp_transfers: Vec<String>,
}

/// Transient UI state for Settings → 插件与安全 (collapsible rule inspectors, custom rule inputs,
/// inline validation errors, hot-reload status notice, and external plugin install/uninstall state).
#[derive(Debug, Default)]
pub struct PluginSettingsFormState {
    pub danger_rules_expanded: bool,
    pub log_rules_expanded: bool,
    pub auto_expect_rules_expanded: bool,
    pub danger_pattern_edit: TextEdit,
    pub danger_reason_edit: TextEdit,
    pub danger_severity: DangerSeverity,
    pub danger_error: Option<String>,
    pub log_keyword_edit: TextEdit,
    pub log_color: HighlightColorPreset,
    pub log_case_sensitive: bool,
    pub log_error: Option<String>,
    pub reload_notice: Option<String>,
    pub session_log_dir_edit: TextEdit,
    pub recording_notice: Option<String>,
    pub install_in_flight: bool,
    pub uninstall_in_flight: bool,
    pub manager_notice: Option<String>,
    pub manager_error: Option<String>,
    pub pending_trust_dialog_target: Option<(String, String)>,
}

impl PluginSettingsFormState {
    pub fn clear_transient(&mut self) {
        self.danger_pattern_edit.replace_text("");
        self.danger_reason_edit.replace_text("");
        self.danger_error = None;
        self.log_keyword_edit.replace_text("");
        self.log_error = None;
        self.reload_notice = None;
        self.recording_notice = None;
        self.manager_notice = None;
        self.manager_error = None;
    }
}

/// Transient floating Toast shown when a **Pane** starts or stops `.cast` session recording.
#[derive(Clone, Debug, PartialEq)]
pub enum RecordingToastState {
    Started {
        pane_id: PaneId,
        path: String,
        copied: bool,
        created_at_secs: f64,
    },
    Stopped {
        pane_id: PaneId,
        path: String,
        copied: bool,
        created_at_secs: f64,
    },
}

impl RecordingToastState {
    pub fn created_at_secs(&self) -> f64 {
        match self {
            Self::Started {
                created_at_secs, ..
            }
            | Self::Stopped {
                created_at_secs, ..
            } => *created_at_secs,
        }
    }
}

/// Transient interactive chord-recorder UI state for `Settings → 快捷键`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeybindsSettingsUiState {
    pub recording_action: Option<BindAction>,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub confirm_reset_all: bool,
}

impl KeybindsSettingsUiState {
    pub fn clear_transient(&mut self) {
        self.recording_action = None;
        self.error = None;
        self.notice = None;
        self.confirm_reset_all = false;
    }
}

/// Desktop shell transient UI state (popovers, modals, drawer tab, launch mode, context menu).
#[derive(Debug, Default)]
pub struct DesktopShellUi {
    pub right_drawer_tab: Option<RightDrawerTab>,
    /// Per-**Tab** remembered right tool drawer sub-panel (`None` / absent = collapsed).
    pub per_tab_right_drawer: HashMap<TabId, Option<RightDrawerTab>>,
    pub metrics_popover_open: bool,
    pub transfer_popover_open: bool,
    pub transport_popover_open: bool,
    pub vault_popover_open: bool,
    pub settings_open: bool,
    pub settings_tab: SettingsTab,
    pub vault_security: VaultSecurityFormState,
    pub vault_backup: VaultBackupModalState,
    pub ssh_key_manager: SshKeyManagerUiState,
    pub plugin_settings_ui: PluginSettingsFormState,
    pub keybinds_ui: KeybindsSettingsUiState,
    pub ai_settings: Box<crate::ai_assistant::AiSettingsFormState>,
    pub client_import: crate::client_import::ClientImportUiState,
    pub recording_toast: Option<RecordingToastState>,
    pub ssh_diag_open: bool,
    pub launch_mode: bool,
    pub launch_input: String,
    pub launch_input_edit: TextEdit,
    pub zoomed_pane: Option<PaneId>,
    pub context_menu: Option<ContextMenuState>,
    pub context_menu_tab: Option<TabId>,
    pub delete_confirm: Option<DeleteConfirmState>,
    pub plugin_trust_dialog: Option<PluginTrustDialogState>,
    pub update_restart_confirm: Option<UpdateRestartConfirmState>,
    pub workspace_preset_modal: Option<WorkspacePresetModalState>,
    pub adjacent_session: Option<crate::adjacent_session::AdjacentSessionModalState>,
    pub stale_edit_sink: TextEdit,
    pub connection_stage: Option<ConnectionUiStage>,
    pub term_font_size: f32,
    pub terminal_font_family_edit: TextEdit,
    pub theme_mode: ThemeMode,
}

impl DesktopShellUi {
    pub fn new() -> Self {
        Self {
            term_font_size: 13.0,
            ..Self::default()
        }
    }

    pub fn close_all_popovers(&mut self) {
        self.metrics_popover_open = false;
        self.transfer_popover_open = false;
        self.transport_popover_open = false;
        self.vault_popover_open = false;
        self.context_menu = None;
        self.context_menu_tab = None;
    }

    pub fn close_settings(&mut self) {
        self.settings_open = false;
        self.vault_security.clear_form();
        self.ssh_key_manager.clear_transient();
        self.plugin_settings_ui.clear_transient();
        self.keybinds_ui.clear_transient();
        self.ai_settings.clear_transient();
        self.client_import.close();
        if !self.vault_backup.in_flight {
            self.vault_backup.close();
        }
    }

    pub fn close_topmost_overlay(&mut self) -> bool {
        if self.update_restart_confirm.take().is_some() {
            return true;
        }
        if self.workspace_preset_modal.take().is_some() {
            return true;
        }
        if self.adjacent_session.take().is_some() {
            return true;
        }
        if self.delete_confirm.take().is_some() {
            return true;
        }
        if self.plugin_trust_dialog.take().is_some() {
            return true;
        }
        if self.client_import.is_open() {
            self.client_import.close();
            return true;
        }
        if self.context_menu.take().is_some() {
            self.context_menu_tab = None;
            return true;
        }
        if self.vault_backup.is_open() {
            if !self.vault_backup.in_flight {
                self.vault_backup.close();
            }
            return true;
        }
        if self.settings_open {
            self.close_settings();
            return true;
        }
        if self.ssh_diag_open {
            self.ssh_diag_open = false;
            return true;
        }
        if self.vault_popover_open
            || self.metrics_popover_open
            || self.transfer_popover_open
            || self.transport_popover_open
        {
            self.close_all_popovers();
            return true;
        }
        false
    }
}

/// Bundled callbacks for the cold-start / New Tab Launch canvas.
#[derive(Clone, Copy)]
pub struct LaunchCanvasCallbacks {
    pub on_connect_host: fn(&mut DesktopApp, HostId, &mut Tx),
    pub on_new_host: fn(&mut DesktopApp, &mut Tx),
    pub on_open_palette: fn(&mut DesktopApp, &mut Tx),
    pub on_open_local_shell: fn(&mut DesktopApp, &mut Tx),
    pub on_open_adjacent: fn(&mut DesktopApp, &mut Tx),
}

/// Builds the OpenCode-style centered cold-start / New Tab Launch canvas (`ref_01_launch_dark.png`).
pub fn build_launch_canvas(
    hosts: &[HostSummary],
    launch_input_edit: &TextEdit,
    tokens: &EnvironmentTokens,
    callbacks: LaunchCanvasCallbacks,
) -> El {
    let LaunchCanvasCallbacks {
        on_connect_host,
        on_new_host,
        on_open_palette,
        on_open_local_shell,
        on_open_adjacent,
    } = callbacks;
    let brand_header = row()
        .w_full()
        .gap(10.0)
        .items_center()
        .child(
            el().key("vard-launch-brand-icon")
                .size(30.0, 30.0)
                .radius(7.0)
                .fill(Color::srgb(0x131317))
                .border(1.0, Color::srgb(0x3F3F46))
                .items_center()
                .justify_center()
                .child(icon(&icons::BRAND_MARK, 18.0).color(Color::srgb(0xF4F4F5))),
        )
        .child(
            text("Vard")
                .font(TextStyle::new(16.0, 600.0))
                .color(tokens.terminal_fg),
        );

    let quick_input = TextInput::new(launch_input_edit)
        .label("快速 SSH 连接")
        .placeholder("输入 user@host 或别名，按 Enter 连接...")
        .plain()
        .width(None)
        .height(28.0)
        .text_style(TextStyle::new(12.0, 400.0).mono().lh(18.0))
        .on_edit(|app: &mut DesktopApp| &mut app.app_state.shell_ui.launch_input_edit)
        .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
            app.app_state.shell_ui.launch_input =
                app.app_state.shell_ui.launch_input_edit.text.clone();
        })
        .on_submit(move |app: &mut DesktopApp, tx: &mut Tx| {
            let query = app
                .app_state
                .shell_ui
                .launch_input_edit
                .text
                .trim()
                .to_ascii_lowercase();
            if !query.is_empty() {
                let matched = app
                    .host
                    .host_summaries()
                    .into_iter()
                    .find(|h| {
                        h.alias.to_ascii_lowercase() == query
                            || h.hostname.to_ascii_lowercase() == query
                            || h.alias.to_ascii_lowercase().contains(&query)
                    })
                    .map(|h| h.host_id);
                if let Some(hid) = matched {
                    on_connect_host(app, hid, tx);
                    return;
                }
            }
            on_open_palette(app, tx);
        })
        .build(&tokens.kit);

    let quick_bar = row()
        .w_full()
        .px(8.0)
        .py(6.0)
        .gap(8.0)
        .items_center()
        .radius(8.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_strong)
        .child(
            text("ssh")
                .font(TextStyle::new(12.0, 500.0).mono())
                .color(tokens.fg_muted),
        )
        .child(el().w(0.0).grow(1.0).min_w(0.0).child(quick_input))
        .child(
            el().role("button")
                .label("连接")
                .h(28.0)
                .px(12.0)
                .radius(6.0)
                .items_center()
                .justify_center()
                .fill(tokens.btn_primary_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    let query = app
                        .app_state
                        .shell_ui
                        .launch_input_edit
                        .text
                        .trim()
                        .to_ascii_lowercase();
                    if !query.is_empty()
                        && let Some(hid) = app
                            .host
                            .host_summaries()
                            .into_iter()
                            .find(|h| {
                                h.alias.to_ascii_lowercase() == query
                                    || h.hostname.to_ascii_lowercase() == query
                                    || h.alias.to_ascii_lowercase().contains(&query)
                            })
                            .map(|h| h.host_id)
                    {
                        on_connect_host(app, hid, tx);
                        return;
                    }
                    on_open_palette(app, tx);
                })
                .child(
                    text("连接")
                        .font(TextStyle::new(11.5, 600.0))
                        .color(tokens.btn_primary_fg),
                ),
        );

    let mut recent_list = col()
        .w_full()
        .radius(8.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .clip_soft(8.0);

    if hosts.is_empty() {
        recent_list = recent_list.child(
            row()
                .key("launch-recent-empty")
                .w_full()
                .px(14.0)
                .py(18.0)
                .items_center()
                .justify_center()
                .child(
                    text("暂无主机")
                        .font(TextStyle::new(11.5, 400.0))
                        .color(tokens.fg_muted),
                ),
        );
    }

    for (idx, h) in hosts.iter().take(4).enumerate() {
        if idx > 0 {
            recent_list = recent_list.child(el().w_full().h(1.0).fill(tokens.border_hairline));
        }
        let b = EnvironmentTokens::badge_for(h.environment, tokens.dark);
        let hid = h.host_id;
        let ep = if let Some(u) = h.user.as_deref() {
            format!("{u}@{}", h.hostname)
        } else {
            h.hostname.clone()
        };
        let ep_full = if h.jump_chain.is_empty() {
            ep
        } else {
            format!("{ep} · via {}", h.jump_chain.join("→"))
        };
        recent_list = recent_list.child(
            row()
                .key(format!("launch-recent-{}", h.host_id.0))
                .role("button")
                .label(format!("Connect {}", h.alias))
                .w_full()
                .px(12.0)
                .py(10.0)
                .gap(10.0)
                .items_center()
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_connect_host(app, hid, tx);
                })
                .child(el().size(6.0, 6.0).radius(3.0).fill(b.dot))
                .child(
                    text(h.alias.clone())
                        .font(TextStyle::new(12.0, 500.0).mono())
                        .color(tokens.terminal_fg),
                )
                .child(
                    text(ep_full)
                        .font(TextStyle::new(11.0, 400.0).mono())
                        .color(tokens.fg_muted)
                        .truncate()
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    el().px(6.0)
                        .py(2.0)
                        .radius(4.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_strong)
                        .child(
                            text(format!("{}", idx + 1))
                                .font(TextStyle::new(10.0, 500.0).mono())
                                .color(tokens.fg_secondary),
                        ),
                ),
        );
    }

    let recent_block = col()
        .w_full()
        .gap(6.0)
        .child(
            row().w_full().px(4.0).child(
                text("最近连接")
                    .font(TextStyle::new(11.0, 400.0))
                    .color(tokens.fg_muted),
            ),
        )
        .child(recent_list);

    let footer_actions = row()
        .w_full()
        .gap(14.0)
        .items_center()
        .child(
            el().role("button")
                .label("添加 SSH 连接")
                .px(4.0)
                .py(2.0)
                .radius(4.0)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_new_host(app, tx);
                })
                .child(
                    text("+ 添加连接")
                        .font(TextStyle::new(12.0, 400.0))
                        .color(tokens.fg_secondary),
                ),
        )
        .child(
            el().role("button")
                .label("搜索全部主机")
                .px(4.0)
                .py(2.0)
                .radius(4.0)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_open_palette(app, tx);
                })
                .child(
                    text("⌘K 搜索主机")
                        .font(TextStyle::new(12.0, 400.0))
                        .color(tokens.fg_secondary),
                ),
        )
        .child(
            el().key(LAUNCH_LOCAL_SHELL_BTN_KEY)
                .role("button")
                .label("新建本地终端")
                .px(6.0)
                .py(2.0)
                .radius(4.0)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_open_local_shell(app, tx);
                })
                .child(
                    text(">_ 新建本地终端")
                        .font(TextStyle::new(12.0, 500.0))
                        .color(tokens.switch_on_bg),
                ),
        )
        .child(
            el().key(LAUNCH_ADJACENT_SESSION_BTN_KEY)
                .role("button")
                .label("新建容器或串口会话")
                .px(6.0)
                .py(2.0)
                .radius(4.0)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_open_adjacent(app, tx);
                })
                .child(
                    text("容器 / 串口")
                        .font(TextStyle::new(12.0, 500.0))
                        .color(tokens.switch_on_bg),
                ),
        );

    col()
        .key(LAUNCH_CANVAS_KEY)
        .w_full()
        .h_full()
        .items_center()
        .justify_center()
        .px(24.0)
        .fill(tokens.surface_bg)
        .child(
            col()
                .w(480.0)
                .max_w(480.0)
                .gap(20.0)
                .child(brand_header)
                .child(quick_bar)
                .child(recent_block)
                .child(footer_actions),
        )
}

/// Live per-**Pane** connection progress properties rendered in place of the terminal viewport
/// until the SSH channel succeeds.
pub struct LiveConnectViewProps<'a> {
    pub host_name: &'a str,
    pub env: Environment,
    pub endpoint: &'a str,
    pub jump_label: Option<&'a str>,
    pub auth_hint: &'a str,
    pub step: crate::tick::LiveConnectStep,
    pub failed_step: Option<crate::tick::LiveConnectStep>,
    pub elapsed_secs: f64,
    pub log_lines: &'a [String],
    pub error_summary: Option<&'a str>,
}

fn infer_failed_step_idx(
    failed_step: Option<crate::tick::LiveConnectStep>,
    error_summary: Option<&str>,
) -> u8 {
    match failed_step {
        Some(crate::tick::LiveConnectStep::Dialing) => 0,
        Some(crate::tick::LiveConnectStep::Authenticating) => 1,
        Some(crate::tick::LiveConnectStep::OpeningPty) => 2,
        None
        | Some(crate::tick::LiveConnectStep::Completed | crate::tick::LiveConnectStep::Failed) => {
            let lower = error_summary.unwrap_or_default().to_ascii_lowercase();
            if lower.contains("pty") || lower.contains("shell") || lower.contains("终端通道") {
                2
            } else if lower.contains("permission")
                || lower.contains("publickey")
                || lower.contains("auth")
                || lower.contains("host key")
                || lower.contains("fingerprint")
                || lower.contains("认证")
                || lower.contains("指纹")
                || lower.contains("密码")
                || lower.contains("私钥")
            {
                1
            } else {
                0
            }
        }
    }
}

fn split_trace_prefix(line: &str) -> (Option<&str>, &str) {
    if line.starts_with('[')
        && let Some(end) = line.find("] ")
    {
        return (Some(&line[..=end]), line[end + 2..].trim_start());
    }
    if let Some(rest) = line.strip_prefix("debug1:") {
        return (Some("debug1"), rest.trim_start());
    }
    if let Some(rest) = line.strip_prefix("error:") {
        return (Some("error"), rest.trim_start());
    }
    (None, line)
}

fn build_conn_route_bar(
    host_name: &str,
    jump_label: Option<&str>,
    auth_hint: &str,
    tokens: &EnvironmentTokens,
) -> El {
    let auth_icon = if auth_hint.contains("私钥")
        || auth_hint.contains("Agent")
        || auth_hint.contains("id_")
        || auth_hint.contains("密钥")
    {
        &icons::FILE_KEY
    } else {
        &icons::LOCK
    };

    let mut route_row = row()
        .w(0.0)
        .grow(1.0)
        .min_w(0.0)
        .gap(5.0)
        .items_center()
        .child(el().size(5.0, 5.0).radius(2.5).fill(tokens.ok_fg))
        .child(
            text("本机")
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary)
                .single_line(),
        )
        .child(icon(&icons::CHEVRON_RIGHT, 10.0).color(tokens.fg_muted));

    if let Some(jump) = jump_label.map(str::trim).filter(|j| !j.is_empty()) {
        route_row = route_row
            .child(
                el().key("conn-route-jump")
                    .px(6.0)
                    .py(1.5)
                    .radius(4.0)
                    .fill(tokens.elevated_bg)
                    .border(1.0, tokens.border_hairline)
                    .shrink()
                    .child(
                        text(jump.to_owned())
                            .font(TextStyle::new(10.5, 400.0).mono())
                            .color(tokens.fg_secondary)
                            .truncate()
                            .max_w(124.0),
                    ),
            )
            .child(icon(&icons::CHEVRON_RIGHT, 10.0).color(tokens.fg_muted));
    }

    route_row = route_row.child(
        text(host_name.to_owned())
            .font(TextStyle::new(11.0, 500.0).mono())
            .color(tokens.terminal_fg)
            .truncate()
            .shrink(),
    );

    row()
        .w_full()
        .px(20.0)
        .py(9.0)
        .gap(10.0)
        .items_center()
        .fill(tokens.chrome_bg)
        .child(route_row)
        .child(
            row()
                .gap(4.5)
                .items_center()
                .shrink()
                .child(icon(auth_icon, 11.5).color(tokens.fg_muted))
                .child(
                    text(auth_hint.to_owned())
                        .font(TextStyle::new(10.5, 400.0))
                        .color(tokens.fg_secondary)
                        .truncate()
                        .max_w(132.0),
                ),
        )
}

fn build_conn_trace_band(
    title: &str,
    meta_label: String,
    lines: &[String],
    fallback_line: String,
    is_failed: bool,
    tokens: &EnvironmentTokens,
) -> El {
    let trace_bg = if tokens.dark {
        tokens.surface_bg
    } else {
        tokens.chrome_bg
    };

    let mut body = col().w_full().gap(4.0);
    if lines.is_empty() {
        let (prefix, msg) = split_trace_prefix(&fallback_line);
        body = body.child(build_trace_line_row(
            "conn-trace-fallback",
            prefix,
            msg,
            tokens.fg_secondary,
            tokens.fg_muted,
        ));
    } else {
        let max_lines = if is_failed { 6 } else { 5 };
        let start = lines.len().saturating_sub(max_lines);
        let visible = &lines[start..];
        let last_idx = visible.len().saturating_sub(1);
        for (i, line) in visible.iter().enumerate() {
            let (prefix, msg) = split_trace_prefix(line);
            let is_err_line = is_failed
                && (i == last_idx
                    || prefix == Some("error")
                    || line.starts_with("错误：")
                    || msg.starts_with("错误："));
            let msg_color = if is_err_line {
                tokens.err_fg
            } else if !is_failed && i == last_idx {
                tokens.terminal_fg
            } else {
                tokens.fg_muted
            };
            let prefix_color = if is_err_line {
                tokens.err_fg.alpha(0.85)
            } else {
                tokens.fg_muted
            };
            body = body.child(build_trace_line_row(
                &format!("conn-trace-line-{}", start + i),
                prefix,
                msg,
                msg_color,
                prefix_color,
            ));
        }
    }

    col()
        .w_full()
        .px(20.0)
        .py(12.0)
        .gap(7.0)
        .fill(trace_bg)
        .child(
            row()
                .w_full()
                .gap(6.0)
                .items_center()
                .child(icon(&icons::TERMINAL, 11.0).color(tokens.fg_muted))
                .child(
                    text(title.to_owned())
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_muted)
                        .single_line(),
                )
                .child(spacer())
                .child(
                    text(meta_label)
                        .font(TextStyle::new(10.0, 400.0).mono())
                        .color(tokens.fg_muted)
                        .single_line(),
                ),
        )
        .child(body)
}

fn build_trace_line_row(
    key: &str,
    prefix: Option<&str>,
    msg: &str,
    msg_color: Color,
    prefix_color: Color,
) -> El {
    let mut r = row().key(key.to_owned()).w_full().gap(8.0);
    if let Some(p) = prefix {
        r = r.child(
            text(p.to_owned())
                .font(TextStyle::new(10.5, 400.0).mono().lh(16.0))
                .color(prefix_color)
                .single_line(),
        );
    }
    r.child(
        col().w(0.0).grow(1.0).min_w(0.0).child(
            text(msg.to_owned())
                .font(TextStyle::new(10.5, 400.0).mono().lh(16.0))
                .color(msg_color)
                .w_full()
                .wrap(),
        ),
    )
}

/// Builds the redesigned in-pane SSH connection status / failure canvas displayed inside the
/// terminal area before the remote terminal connects.
#[allow(clippy::too_many_arguments)]
pub fn build_live_connection_canvas(
    props: &LiveConnectViewProps<'_>,
    tokens: &EnvironmentTokens,
    on_retry: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_edit_host: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_open_diag: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_cancel: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
) -> El {
    let env_b = EnvironmentTokens::badge_for(props.env, tokens.dark);
    let elapsed_secs = props.elapsed_secs.max(0.0);
    let elapsed_label = format!("{elapsed_secs:.1}s");
    let route_bar =
        build_conn_route_bar(props.host_name, props.jump_label, props.auth_hint, tokens);

    if props.step == crate::tick::LiveConnectStep::Failed {
        let summary_text = props
            .error_summary
            .map(ssh_core::localize_ssh_error_message)
            .unwrap_or_else(|| "SSH 连接未能建立，请检查网络、主机地址或认证凭据。".to_owned());
        let failed_idx = infer_failed_step_idx(props.failed_step, props.error_summary);

        let stage_node = |idx: u8, label: &str| {
            let (node_el, label_color, label_weight) = if idx < failed_idx {
                (
                    el().size(16.0, 16.0)
                        .radius(8.0)
                        .fill(tokens.ok_bg)
                        .border(1.0, tokens.ok_fg.alpha(0.35))
                        .items_center()
                        .justify_center()
                        .child(icon(&icons::CHECK, 9.5).color(tokens.ok_fg)),
                    tokens.fg_secondary,
                    400.0,
                )
            } else if idx == failed_idx {
                (
                    el().size(16.0, 16.0)
                        .radius(8.0)
                        .fill(tokens.err_bg)
                        .border(1.0, tokens.err_fg.alpha(0.45))
                        .items_center()
                        .justify_center()
                        .child(icon(&icons::CLOSE, 9.0).color(tokens.err_fg)),
                    tokens.err_fg,
                    500.0,
                )
            } else {
                (
                    el().size(16.0, 16.0)
                        .radius(8.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .items_center()
                        .justify_center()
                        .child(
                            text(format!("{}", idx + 1))
                                .font(TextStyle::new(8.5, 600.0).mono())
                                .color(tokens.fg_muted),
                        ),
                    tokens.fg_muted,
                    400.0,
                )
            };
            row()
                .key(format!("conn-failed-stage-{idx}"))
                .gap(6.0)
                .items_center()
                .child(node_el)
                .child(
                    text(label.to_owned())
                        .font(TextStyle::new(11.5, label_weight))
                        .color(label_color)
                        .single_line(),
                )
        };

        let stage_connector = |after_idx: u8| {
            let color = if after_idx < failed_idx {
                tokens.ok_fg.alpha(0.45)
            } else {
                tokens.border_hairline
            };
            el().w(0.0)
                .grow(1.0)
                .min_w(12.0)
                .h(1.5)
                .radius(1.0)
                .fill(color)
        };

        let failed_pipeline = row()
            .w_full()
            .gap(8.0)
            .items_center()
            .child(stage_node(0, "传输通道"))
            .child(stage_connector(0))
            .child(stage_node(1, "身份认证"))
            .child(stage_connector(1))
            .child(stage_node(2, "远程终端"));

        let error_callout = row()
            .w_full()
            .px(12.0)
            .py(10.0)
            .gap(9.0)
            .radius(8.0)
            .fill(tokens.err_bg)
            .border(1.0, tokens.err_fg.alpha(0.24))
            .child(
                el().pt(2.0)
                    .child(icon(&icons::ALERT_TRIANGLE, 14.0).color(tokens.err_fg)),
            )
            .child(
                col().w(0.0).grow(1.0).min_w(0.0).child(
                    text(summary_text)
                        .font(TextStyle::new(12.0, 500.0).lh(18.0))
                        .color(tokens.terminal_fg)
                        .w_full()
                        .wrap(),
                ),
            );

        let mut status_pill = row()
            .px(8.0)
            .py(4.0)
            .gap(5.0)
            .radius(6.0)
            .items_center()
            .fill(tokens.err_bg)
            .border(1.0, tokens.err_fg.alpha(0.22))
            .child(
                text("连接失败")
                    .font(TextStyle::new(10.5, 600.0))
                    .color(tokens.err_fg)
                    .single_line(),
            );
        if elapsed_secs >= 0.05 {
            status_pill = status_pill.child(
                text(format!("· {elapsed_label}"))
                    .font(TextStyle::new(10.5, 400.0).mono())
                    .color(tokens.err_fg.alpha(0.8))
                    .single_line(),
            );
        }

        let mut header_title_col = col().w(0.0).grow(1.0).min_w(0.0).gap(3.0).child(
            row()
                .gap(7.0)
                .items_center()
                .child(
                    text(props.host_name.to_owned())
                        .font(TextStyle::new(14.0, 600.0))
                        .color(tokens.terminal_fg)
                        .truncate()
                        .shrink(),
                )
                .child(
                    el().px(5.5)
                        .py(1.5)
                        .radius(4.0)
                        .fill(env_b.bg)
                        .border(1.0, env_b.border)
                        .child(
                            text(env_b.label)
                                .font(TextStyle::new(9.5, 600.0).mono())
                                .color(env_b.fg),
                        ),
                ),
        );
        if props.endpoint != props.host_name {
            header_title_col = header_title_col.child(
                text(props.endpoint.to_owned())
                    .font(TextStyle::new(11.5, 400.0).mono())
                    .color(tokens.fg_secondary)
                    .truncate(),
            );
        }

        let header = row()
            .w_full()
            .px(20.0)
            .py(16.0)
            .gap(12.0)
            .items_center()
            .child(
                el().size(36.0, 36.0)
                    .radius(9.0)
                    .fill(tokens.err_bg)
                    .border(1.0, tokens.err_fg.alpha(0.28))
                    .items_center()
                    .justify_center()
                    .child(icon(&icons::ERROR_CIRCLE, 18.0).color(tokens.err_fg)),
            )
            .child(header_title_col)
            .child(status_pill);

        let trace_meta = if props.log_lines.is_empty() {
            "无详细日志".to_owned()
        } else {
            format!("{} 条记录", props.log_lines.len())
        };
        let trace_band = build_conn_trace_band(
            "诊断追踪",
            trace_meta,
            props.log_lines,
            format!("目标主机：{}", props.endpoint),
            true,
            tokens,
        );

        let footer = row()
            .w_full()
            .px(20.0)
            .py(12.0)
            .gap(8.0)
            .items_center()
            .fill(tokens.elevated_bg)
            .child(
                el().role("button")
                    .label("查看 SSH 配置诊断")
                    .px(6.0)
                    .py(5.5)
                    .radius(6.0)
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_open_diag(app, tx);
                    })
                    .child(
                        text("SSH 诊断")
                            .font(TextStyle::new(11.5, 400.0))
                            .color(tokens.fg_muted),
                    ),
            )
            .child(spacer())
            .child(
                el().key(CONN_LIFECYCLE_CANCEL_BTN_KEY)
                    .role("button")
                    .label("关闭标签")
                    .px(10.0)
                    .py(5.5)
                    .radius(6.0)
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_cancel(app, tx);
                    })
                    .child(
                        text("关闭")
                            .font(TextStyle::new(11.5, 500.0))
                            .color(tokens.fg_secondary),
                    ),
            )
            .child(
                el().role("button")
                    .label("编辑连接配置")
                    .px(11.0)
                    .py(5.5)
                    .radius(6.0)
                    .fill(tokens.chrome_bg)
                    .hover_fill(tokens.hover_bg)
                    .border(1.0, tokens.border_strong)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_edit_host(app, tx);
                    })
                    .child(
                        text("编辑主机")
                            .font(TextStyle::new(11.5, 500.0))
                            .color(tokens.terminal_fg),
                    ),
            )
            .child(
                el().key(crate::RECONNECT_NOW_BUTTON_KEY)
                    .role("button")
                    .label("重试连接")
                    .px(12.0)
                    .py(5.5)
                    .radius(6.0)
                    .fill(tokens.btn_primary_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_retry(app, tx);
                    })
                    .child(
                        row()
                            .gap(5.5)
                            .items_center()
                            .child(icon(&icons::REFRESH, 12.0).color(tokens.btn_primary_fg))
                            .child(
                                text("重试连接")
                                    .font(TextStyle::new(11.5, 600.0))
                                    .color(tokens.btn_primary_fg),
                            ),
                    ),
            );

        let card = col()
            .key(CONN_LIFECYCLE_CARD_KEY)
            .w_full()
            .max_w(480.0)
            .shrink()
            .min_h(0.0)
            .radius(12.0)
            .fill(tokens.elevated_bg)
            .border(
                1.0,
                tokens.err_fg.alpha(if tokens.dark { 0.30 } else { 0.28 }),
            )
            .clip_soft(12.0)
            .child(header)
            .child(el().w_full().h(1.0).fill(tokens.border_hairline))
            .child(
                col()
                    .w_full()
                    .shrink()
                    .min_h(0.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(
                        col()
                            .w_full()
                            .child(route_bar)
                            .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                            .child(
                                col()
                                    .w_full()
                                    .px(20.0)
                                    .py(14.0)
                                    .gap(12.0)
                                    .child(failed_pipeline)
                                    .child(error_callout),
                            )
                            .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                            .child(trace_band),
                    ),
            )
            .child(el().w_full().h(1.0).fill(tokens.border_hairline))
            .child(footer);

        return col()
            .key("vard-conn-lifecycle-canvas-failed")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .items_center()
            .justify_center()
            .py(16.0)
            .px(16.0)
            .fill(tokens.terminal_bg)
            .child(card);
    }

    let is_completed = props.step == crate::tick::LiveConnectStep::Completed;
    let step_idx: u8 = match props.step {
        crate::tick::LiveConnectStep::Dialing => 0,
        crate::tick::LiveConnectStep::Authenticating => 1,
        crate::tick::LiveConnectStep::OpeningPty => 2,
        crate::tick::LiveConnectStep::Completed => 3,
        crate::tick::LiveConnectStep::Failed => 2,
    };
    let (step1_title, step1_detail) = match props.jump_label {
        Some(jump) if !jump.is_empty() => (
            "建立跳板与加密传输通道".to_owned(),
            format!("正在经由 {jump} 协商加密通道"),
        ),
        _ => (
            "建立加密传输通道".to_owned(),
            "TCP 握手与 SSH 密钥交换".to_owned(),
        ),
    };
    let step2_title = "主机指纹校验与身份认证".to_owned();
    let step2_detail = format!("正在核验远端指纹 · {}", props.auth_hint);
    let step3_title = "分配远程终端通道".to_owned();
    let step3_detail = "请求交互式终端并同步窗口尺寸".to_owned();

    let render_step = |idx: u8, title: &str, active_detail: &str| {
        let is_done = step_idx > idx;
        let is_active = step_idx == idx;

        let indicator = if is_done {
            el().size(20.0, 20.0)
                .radius(10.0)
                .fill(tokens.ok_bg)
                .border(1.0, tokens.ok_fg.alpha(0.35))
                .items_center()
                .justify_center()
                .child(icon(&icons::CHECK, 10.5).color(tokens.ok_fg))
        } else if is_active {
            el().size(20.0, 20.0)
                .radius(10.0)
                .fill(env_b.bg)
                .border(1.0, env_b.border)
                .items_center()
                .justify_center()
                .child(
                    Loader::new()
                        .size(11.0)
                        .color(env_b.fg)
                        .essential(true)
                        .build(&tokens.kit),
                )
        } else {
            el().size(20.0, 20.0)
                .radius(10.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .items_center()
                .justify_center()
                .child(
                    text(format!("{}", idx + 1))
                        .font(TextStyle::new(9.5, 600.0).mono())
                        .color(tokens.fg_muted),
                )
        };

        let mut text_col = col().w(0.0).grow(1.0).min_w(0.0).gap(2.0).child(
            text(title.to_owned())
                .font(TextStyle::new(12.5, if is_active { 500.0 } else { 400.0 }))
                .color(if is_active {
                    tokens.terminal_fg
                } else if is_done {
                    tokens.fg_secondary
                } else {
                    tokens.fg_muted
                })
                .truncate(),
        );
        if is_active {
            text_col = text_col.child(
                text(active_detail.to_owned())
                    .font(TextStyle::new(10.5, 400.0))
                    .color(tokens.fg_muted)
                    .truncate(),
            );
        }

        let status_el = if is_done {
            text("已完成")
                .font(TextStyle::new(10.5, 500.0))
                .color(tokens.ok_fg)
                .single_line()
        } else if is_active {
            el().px(7.0).py(2.0).radius(4.0).fill(env_b.bg).child(
                text("进行中")
                    .font(TextStyle::new(10.5, 500.0))
                    .color(env_b.fg)
                    .single_line(),
            )
        } else {
            text("等待")
                .font(TextStyle::new(10.5, 400.0))
                .color(tokens.fg_muted)
                .single_line()
        };

        row()
            .key(format!("conn-step-row-{idx}"))
            .w_full()
            .gap(12.0)
            .items_start()
            .child(
                el().w(20.0)
                    .pt(1.0)
                    .items_center()
                    .justify_center()
                    .child(indicator),
            )
            .child(text_col)
            .child(el().pt(1.0).child(status_el))
    };

    let render_rail = |after_idx: u8| {
        let rail_color = if step_idx > after_idx {
            tokens.ok_fg.alpha(0.45)
        } else {
            tokens
                .border_strong
                .alpha(if tokens.dark { 0.55 } else { 0.65 })
        };
        row()
            .key(format!("conn-step-rail-{after_idx}"))
            .w_full()
            .child(
                el().w(20.0)
                    .h(14.0)
                    .items_center()
                    .justify_center()
                    .child(el().w(1.5).h(14.0).radius(1.0).fill(rail_color)),
            )
    };

    let mut header_title_col = col().w(0.0).grow(1.0).min_w(0.0).gap(3.0).child(
        row()
            .gap(7.0)
            .items_center()
            .child(
                text(props.host_name.to_owned())
                    .font(TextStyle::new(14.0, 600.0))
                    .color(tokens.terminal_fg)
                    .truncate()
                    .shrink(),
            )
            .child(
                el().px(5.5)
                    .py(1.5)
                    .radius(4.0)
                    .fill(env_b.bg)
                    .border(1.0, env_b.border)
                    .child(
                        text(env_b.label)
                            .font(TextStyle::new(9.5, 600.0).mono())
                            .color(env_b.fg),
                    ),
            ),
    );
    if props.endpoint != props.host_name {
        header_title_col = header_title_col.child(
            text(props.endpoint.to_owned())
                .font(TextStyle::new(11.5, 400.0).mono())
                .color(tokens.fg_secondary)
                .truncate(),
        );
    }

    let header_emblem = if is_completed {
        el().size(36.0, 36.0)
            .radius(9.0)
            .fill(tokens.ok_bg)
            .border(1.0, tokens.ok_fg.alpha(0.35))
            .items_center()
            .justify_center()
            .child(icon(&icons::CHECK_CIRCLE, 18.0).color(tokens.ok_fg))
    } else {
        el().size(36.0, 36.0)
            .radius(9.0)
            .fill(env_b.bg)
            .border(1.0, env_b.border)
            .items_center()
            .justify_center()
            .child(icon(&icons::TERMINAL, 17.0).color(env_b.fg))
    };

    let status_capsule = if is_completed {
        row()
            .px(8.0)
            .py(4.0)
            .gap(5.5)
            .radius(6.0)
            .items_center()
            .fill(tokens.ok_bg)
            .border(1.0, tokens.ok_fg.alpha(0.28))
            .child(icon(&icons::CHECK, 10.5).color(tokens.ok_fg))
            .child(
                text("已连接")
                    .font(TextStyle::new(10.5, 600.0))
                    .color(tokens.ok_fg)
                    .single_line(),
            )
            .child(
                text(elapsed_label)
                    .font(TextStyle::new(10.5, 500.0).mono())
                    .color(tokens.ok_fg.alpha(0.88))
                    .single_line(),
            )
    } else {
        row()
            .px(8.0)
            .py(4.0)
            .gap(6.0)
            .radius(6.0)
            .items_center()
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .child(el().size(6.0, 6.0).radius(3.0).fill(env_b.dot))
            .child(
                text("连接中")
                    .font(TextStyle::new(10.5, 500.0))
                    .color(tokens.fg_secondary)
                    .single_line(),
            )
            .child(
                text(elapsed_label)
                    .font(TextStyle::new(10.5, 500.0).mono())
                    .color(tokens.terminal_fg)
                    .single_line(),
            )
    };

    let header = row()
        .w_full()
        .px(20.0)
        .py(16.0)
        .gap(12.0)
        .items_center()
        .child(header_emblem)
        .child(header_title_col)
        .child(status_capsule);

    let pipeline = col()
        .w_full()
        .px(20.0)
        .py(16.0)
        .gap(2.0)
        .child(render_step(0, &step1_title, &step1_detail))
        .child(render_rail(0))
        .child(render_step(1, &step2_title, &step2_detail))
        .child(render_rail(1))
        .child(render_step(2, &step3_title, &step3_detail));

    let trace_band = build_conn_trace_band(
        "连接日志",
        format!(
            "{}/3",
            if is_completed {
                3
            } else {
                (step_idx + 1).min(3)
            }
        ),
        props.log_lines,
        format!("[0.0s] 正在建立到 {} 的 SSH 连接...", props.endpoint),
        false,
        tokens,
    );

    let footer_right = if is_completed {
        row()
            .px(10.0)
            .py(5.5)
            .gap(6.0)
            .items_center()
            .child(icon(&icons::CHECK, 11.5).color(tokens.ok_fg))
            .child(
                text("正在进入终端…")
                    .font(TextStyle::new(11.5, 500.0))
                    .color(tokens.ok_fg)
                    .single_line(),
            )
    } else {
        el().key(CONN_LIFECYCLE_CANCEL_BTN_KEY)
            .role("button")
            .label("取消连接")
            .px(12.0)
            .py(5.5)
            .radius(6.0)
            .fill(tokens.chrome_bg)
            .hover_fill(tokens.hover_bg)
            .border(1.0, tokens.border_strong)
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                on_cancel(app, tx);
            })
            .child(
                text("取消连接")
                    .font(TextStyle::new(11.5, 500.0))
                    .color(tokens.terminal_fg),
            )
    };

    let footer = row()
        .w_full()
        .px(20.0)
        .py(12.0)
        .gap(8.0)
        .items_center()
        .fill(tokens.elevated_bg)
        .child(
            el().role("button")
                .label("编辑主机配置")
                .px(8.0)
                .py(5.5)
                .radius(6.0)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_edit_host(app, tx);
                })
                .child(
                    row()
                        .gap(5.0)
                        .items_center()
                        .child(icon(&icons::EDIT, 12.0).color(tokens.fg_muted))
                        .child(
                            text("编辑主机")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.fg_secondary),
                        ),
                ),
        )
        .child(spacer())
        .child(footer_right);

    let card_border = if is_completed {
        tokens.ok_fg.alpha(if tokens.dark { 0.36 } else { 0.32 })
    } else {
        tokens.border_strong
    };

    let card = col()
        .key(CONN_LIFECYCLE_CARD_KEY)
        .w_full()
        .max_w(480.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, card_border)
        .clip_soft(12.0)
        .child(header)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            col()
                .w_full()
                .shrink()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(
                    col()
                        .w_full()
                        .child(route_bar)
                        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                        .child(pipeline)
                        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                        .child(trace_band),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(footer);

    col()
        .key("vard-conn-lifecycle-canvas-connecting")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .items_center()
        .justify_center()
        .py(16.0)
        .px(16.0)
        .fill(tokens.terminal_bg)
        .child(card)
}

/// Builds the Connecting / Connection Failed lifecycle cards for explicit headless design scenes.
#[allow(clippy::too_many_arguments)]
pub fn build_connection_lifecycle_canvas(
    host_name: &str,
    env: Environment,
    stage: &ConnectionUiStage,
    tokens: &EnvironmentTokens,
    on_retry: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_edit_host: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_open_diag: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_cancel: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
) -> Option<El> {
    match stage {
        ConnectionUiStage::Connecting {
            jump_label,
            identity_hint,
        } => {
            let demo_logs = vec![
                format!("[0.0s] 正在建立到 {host_name} 的 SSH 连接..."),
                format!("[0.2s] 正在校验主机指纹并进行认证 ({identity_hint})..."),
            ];
            let props = LiveConnectViewProps {
                host_name,
                env,
                endpoint: host_name,
                jump_label: jump_label.as_deref(),
                auth_hint: identity_hint,
                step: crate::tick::LiveConnectStep::Authenticating,
                failed_step: None,
                elapsed_secs: 0.4,
                log_lines: &demo_logs,
                error_summary: None,
            };
            Some(build_live_connection_canvas(
                &props,
                tokens,
                on_retry,
                on_edit_host,
                on_open_diag,
                on_cancel,
            ))
        }
        ConnectionUiStage::Failed {
            error_code: _,
            summary,
            trace_lines,
        } => {
            let props = LiveConnectViewProps {
                host_name,
                env,
                endpoint: host_name,
                jump_label: None,
                auth_hint: "SSH 认证",
                step: crate::tick::LiveConnectStep::Failed,
                failed_step: None,
                elapsed_secs: 1.2,
                log_lines: trace_lines,
                error_summary: Some(summary),
            };
            Some(build_live_connection_canvas(
                &props,
                tokens,
                on_retry,
                on_edit_host,
                on_open_diag,
                on_cancel,
            ))
        }
        ConnectionUiStage::ConnectedFresh { .. } => None,
    }
}

/// Builds the floating Vault Popover (anchored top-right beneath the Vault lock icon).
#[allow(clippy::too_many_arguments)]
pub fn build_vault_popover(
    vault_status: &app_kernel::VaultStatusProjection,
    tokens: &EnvironmentTokens,
    on_toggle_export: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_open_security_settings: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_lock: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_open_diag: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_close: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let unlock_mode = vault_status.lock_state.effective_mode();
    let export_enabled = vault_status.managed_export_enabled;
    let (mode_label, mode_bg, mode_fg) = match unlock_mode {
        app_kernel::VaultUnlockMode::Keyring => ("钥匙串", tokens.ok_bg, tokens.ok_fg),
        app_kernel::VaultUnlockMode::Argon2id => ("主密码", tokens.warn_bg, tokens.warn_fg),
    };
    let card = col()
        .key(VAULT_POPOVER_KEY)
        .w(268.0)
        .px(12.0)
        .py(12.0)
        .gap(10.0)
        .radius(8.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .child(
            row()
                .w_full()
                .items_center()
                .child(
                    text("Vault")
                        .font(TextStyle::new(12.0, 600.0))
                        .color(tokens.terminal_fg),
                )
                .child(spacer())
                .child(
                    el().key(crate::VAULT_POPOVER_MODE_BADGE_KEY)
                        .px(6.0)
                        .py(2.0)
                        .radius(4.0)
                        .fill(mode_bg)
                        .child(
                            text(mode_label)
                                .font(TextStyle::new(10.0, 600.0).mono())
                                .color(mode_fg),
                        ),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .px(8.0)
                .py(6.0)
                .gap(8.0)
                .radius(6.0)
                .items_center()
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    col()
                        .grow(1.0)
                        .gap(1.0)
                        .child(
                            text("导出 vard.conf")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("~/.ssh/config.d/vard.conf")
                                .font(TextStyle::new(10.0, 400.0).mono())
                                .color(tokens.fg_muted),
                        ),
                )
                .child(
                    app_kit::square_switch(export_enabled, tokens)
                        .key(crate::VARD_CONF_EXPORT_TOGGLE_KEY)
                        .label("切换托管 vard.conf 导出")
                        .hide_label()
                        .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_toggle_export(app, tx);
                        })
                        .build(&tokens.kit),
                ),
        )
        .child(
            row()
                .key(VAULT_POPOVER_SECURITY_SETTINGS_BTN_KEY)
                .role("button")
                .label("安全设置")
                .w_full()
                .px(8.0)
                .py(7.0)
                .gap(8.0)
                .radius(6.0)
                .items_center()
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_open_security_settings(app, tx);
                })
                .child(icon(&icons::SHIELD, 12.0).color(tokens.fg_secondary))
                .child(
                    col()
                        .grow(1.0)
                        .gap(1.0)
                        .child(
                            text("安全设置...")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("保护模式与自动锁定")
                                .font(TextStyle::new(10.0, 400.0))
                                .color(tokens.fg_muted),
                        ),
                )
                .child(icon(&icons::SETTINGS, 12.0).color(tokens.fg_muted)),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .child(
                    el().role("button")
                        .label("SSH 配置诊断")
                        .w(0.0)
                        .grow(1.2)
                        .h(28.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_hairline)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_open_diag(app, tx);
                        })
                        .child(
                            text("~/.ssh/config")
                                .font(TextStyle::new(10.5, 500.0).mono())
                                .color(tokens.fg_secondary),
                        ),
                )
                .child(
                    el().key(crate::VAULT_LOCK_BUTTON_KEY)
                        .role("button")
                        .label("锁定凭据库")
                        .w(0.0)
                        .grow(1.0)
                        .h(28.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.active_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_lock(app, tx);
                        })
                        .child(
                            text("锁定 Vault")
                                .font(TextStyle::new(11.0, 500.0))
                                .color(tokens.terminal_fg),
                        ),
                ),
        );

    let overlay_motion = tokens.kit.motion.overlay;
    let card = card
        .transition(Transition::scale_anchor(0.96, Vec2::new(0.88, 0.0)))
        .motion(overlay_motion)
        .modal_tx(true, move |app: &mut DesktopApp, tx: &mut Tx| {
            on_close(app, tx);
        });

    overlays.push(
        row()
            .key("vard-vault-popover-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .pt(40.0)
            .pr(12.0)
            .child(spacer())
            .child(card),
    );
}

/// Builds the Transport Session & SSH2 Mux Inspector popover anchored bottom-left above the 26px
/// Read-only diagnostics rendered inside the floating Transport Session popover.
#[derive(Clone, Copy, Debug)]
pub struct TransportPopoverProps<'a> {
    pub host_label: &'a str,
    pub proxy_label: &'a str,
    pub active_panes: usize,
    pub active_tunnels: usize,
    pub backpressure_drops: u64,
}

/// footer.
pub fn build_transport_popover(
    props: TransportPopoverProps<'_>,
    tokens: &EnvironmentTokens,
    on_close: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let TransportPopoverProps {
        host_label,
        proxy_label,
        active_panes,
        active_tunnels,
        backpressure_drops,
    } = props;
    let ch_count = active_panes + active_tunnels + 1;
    let card = col()
        .key(TRANSPORT_POPOVER_KEY)
        .w(396.0)
        .px(14.0)
        .py(12.0)
        .gap(10.0)
        .radius(8.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .child(
            row()
                .w_full()
                .items_center()
                .child(
                    col()
                        .gap(2.0)
                        .child(
                            text("连接诊断")
                                .font(TextStyle::new(12.0, 600.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text(host_label.to_owned())
                                .font(TextStyle::new(11.0, 400.0).mono())
                                .color(tokens.fg_muted),
                        ),
                )
                .child(spacer())
                .child(
                    el().role("button")
                        .label("关闭传输诊断")
                        .size(22.0, 22.0)
                        .radius(4.0)
                        .items_center()
                        .justify_center()
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_close(app, tx);
                        })
                        .child(icon(&icons::CLOSE, 11.0).color(tokens.fg_muted)),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .px(8.0)
                        .py(6.0)
                        .gap(2.0)
                        .radius(6.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text("密钥交换 / 加密套件")
                                .font(TextStyle::new(10.0, 400.0).mono())
                                .color(tokens.fg_muted),
                        )
                        .child(
                            text("curve25519 · chacha20")
                                .font(TextStyle::new(10.5, 500.0).mono())
                                .color(tokens.terminal_fg),
                        ),
                )
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .px(8.0)
                        .py(6.0)
                        .gap(2.0)
                        .radius(6.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text("缓冲水位")
                                .font(TextStyle::new(10.0, 400.0).mono())
                                .color(tokens.fg_muted),
                        )
                        .child(
                            text(if backpressure_drops == 0 {
                                "4 / 64 · 正常".to_owned()
                            } else {
                                format!("{backpressure_drops} 次丢弃")
                            })
                            .font(TextStyle::new(10.5, 500.0).mono())
                            .color(if backpressure_drops == 0 {
                                tokens.ok_fg
                            } else {
                                tokens.warn_fg
                            }),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .px(8.0)
                .py(6.0)
                .gap(8.0)
                .items_center()
                .radius(6.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text("出站传输模式")
                        .font(TextStyle::new(10.5, 400.0))
                        .color(tokens.fg_muted),
                )
                .child(spacer())
                .child(
                    text(proxy_label.to_owned())
                        .key(TRANSPORT_POPOVER_PROXY_VALUE_KEY)
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.terminal_fg)
                        .truncate(),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(5.0)
                .child(
                    row()
                        .w_full()
                        .child(
                            text(format!("复用通道（{ch_count} 活跃）"))
                                .font(TextStyle::new(11.0, 400.0))
                                .color(tokens.fg_muted),
                        )
                        .child(spacer())
                        .child(
                            text("心跳保活 15s")
                                .font(TextStyle::new(10.5, 400.0).mono())
                                .color(tokens.fg_muted),
                        ),
                )
                .child(
                    col()
                        .w_full()
                        .radius(6.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(channel_row(
                            "PTY",
                            &format!("{active_panes} 个终端窗格"),
                            "64×16 KB",
                            tokens,
                        ))
                        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                        .child(channel_row("SFTP", "SFTP 通道", "就绪", tokens))
                        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
                        .child(channel_row(
                            "TUN",
                            &format!("{active_tunnels} 条活跃隧道"),
                            "复用",
                            tokens,
                        )),
                ),
        );

    let overlay_motion = tokens.kit.motion.overlay;
    let card = card
        .transition(Transition::scale_anchor(0.96, Vec2::new(0.2, 1.0)))
        .motion(overlay_motion)
        .modal_tx(true, move |app: &mut DesktopApp, tx: &mut Tx| {
            on_close(app, tx);
        });

    overlays.push(
        col()
            .key("vard-transport-popover-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .pb(32.0)
            .pl(12.0)
            .child(spacer())
            .child(card),
    );
}

fn channel_row(kind: &str, label: &str, meta: &str, tokens: &EnvironmentTokens) -> El {
    row()
        .w_full()
        .px(10.0)
        .py(6.0)
        .gap(8.0)
        .items_center()
        .child(
            el().px(5.0)
                .py(1.5)
                .radius(3.0)
                .fill(tokens.hover_bg)
                .child(
                    text(kind)
                        .font(TextStyle::new(9.5, 600.0).mono())
                        .color(tokens.fg_secondary),
                ),
        )
        .child(
            text(label)
                .font(TextStyle::new(11.0, 400.0).mono())
                .color(tokens.terminal_fg)
                .truncate()
                .grow(1.0)
                .shrink(),
        )
        .child(
            text(meta)
                .font(TextStyle::new(10.5, 400.0).mono())
                .color(tokens.fg_muted),
        )
}

/// Builds the `~/.ssh/config` Read-Only Import & Diagnostics Modal (ADR-0002).
pub fn build_ssh_diag_modal(
    diagnostics: &[String],
    export_enabled: bool,
    tokens: &EnvironmentTokens,
    on_close: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let mut diag_body = col().w_full().px(18.0).py(14.0).gap(12.0).child(
        col()
            .w_full()
            .px(12.0)
            .py(10.0)
            .gap(6.0)
            .radius(8.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_hairline)
            .child(
                row()
                    .w_full()
                    .child(
                        text("导出到 vard.conf")
                            .font(TextStyle::new(12.0, 500.0))
                            .color(tokens.terminal_fg),
                    )
                    .child(spacer())
                    .child(
                        text(if export_enabled {
                            "~/.ssh/config.d/vard.conf（已开启）"
                        } else {
                            "~/.ssh/config.d/vard.conf（已关闭）"
                        })
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.ok_fg),
                    ),
            )
            .child(
                text("如需在外部终端使用，请在 ~/.ssh/config 中添加：")
                    .font(TextStyle::new(11.0, 400.0).lh(16.0))
                    .color(tokens.fg_secondary)
                    .wrap(),
            )
            .child(
                el().w_full()
                    .px(10.0)
                    .py(6.0)
                    .radius(6.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        text("Include ~/.ssh/config.d/vard.conf")
                            .font(TextStyle::new(11.0, 500.0).mono())
                            .color(tokens.terminal_fg),
                    ),
            ),
    );

    if diagnostics.is_empty() {
        diag_body = diag_body.child(
            el().w_full()
                .px(12.0)
                .py(8.0)
                .radius(8.0)
                .fill(tokens.ok_bg)
                .child(
                    text("解析正常，0 条告警")
                        .font(TextStyle::new(11.0, 500.0).mono())
                        .color(tokens.ok_fg),
                ),
        );
    } else {
        let mut warn_box = col()
            .w_full()
            .px(12.0)
            .py(10.0)
            .gap(4.0)
            .radius(8.0)
            .fill(tokens.warn_bg)
            .border(1.0, Color::srgb(0xF59E0B).alpha(0.3));
        for d in diagnostics.iter().take(5) {
            warn_box = warn_box.child(
                text(d.clone())
                    .font(TextStyle::new(11.0, 400.0).mono())
                    .color(tokens.warn_fg)
                    .wrap(),
            );
        }
        diag_body = diag_body.child(warn_box);
    }

    let diag_scroll = col()
        .key("ssh-diag-body-scroll")
        .w_full()
        .shrink()
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(diag_body);

    let card = col()
        .key(SSH_DIAG_MODAL_KEY)
        .w_full()
        .max_w(600.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(
            row()
                .w_full()
                .px(18.0)
                .py(12.0)
                .gap(8.0)
                .items_center()
                .child(
                    text("~/.ssh/config 诊断")
                        .font(TextStyle::new(13.5, 600.0))
                        .color(tokens.terminal_fg),
                )
                .child(spacer())
                .child(
                    el().role("button")
                        .label("关闭")
                        .size(24.0, 24.0)
                        .radius(4.0)
                        .items_center()
                        .justify_center()
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_close(app, tx);
                        })
                        .child(icon(&icons::CLOSE, 12.0).color(tokens.fg_muted)),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(diag_scroll)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .px(18.0)
                .py(10.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(spacer())
                .child(
                    el().role("button")
                        .label("完成")
                        .px(14.0)
                        .py(6.0)
                        .radius(6.0)
                        .fill(tokens.btn_primary_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_close(app, tx);
                        })
                        .child(
                            text("完成")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.btn_primary_fg),
                        ),
                ),
        );

    push_centered_modal(card, tokens, on_close, overlays);
}

/// Bundled read-only inputs rendered inside the 5-tab Settings modal.
pub struct SettingsModalProps<'a> {
    pub active_tab: SettingsTab,
    pub theme_mode: ThemeMode,
    pub system_dark: bool,
    pub terminal_appearance: &'a TerminalAppearanceSettings,
    pub terminal_font_family_edit: &'a TextEdit,
    pub command_alert_threshold_secs: u64,
    pub desktop_notify_on_command_finish: bool,
    pub osc52_clipboard_policy: Osc52ClipboardPolicy,
    pub vault_status: &'a app_kernel::VaultStatusProjection,
    pub vault_security: &'a VaultSecurityFormState,
    pub ssh_key_manager: &'a SshKeyManagerUiState,
    pub hosts: &'a [HostSummary],
    pub plugin_settings: &'a PluginSettings,
    pub plugin_status: &'a PluginRuntimeStatusProjection,
    pub plugin_ui: &'a PluginSettingsFormState,
    pub prod_auto_record_sessions: bool,
    pub prod_read_only_default: bool,
    pub keybind_overrides: &'a KeybindOverrides,
    pub keybinds_ui: &'a KeybindsSettingsUiState,
    pub update_settings: &'a UpdateSettings,
    pub update_status: &'a UpdateStatusProjection,
    pub ai_settings: &'a crate::ai_assistant::AiSettingsFormState,
    pub ai_provider: &'a app_kernel::AiProviderProjection,
}

/// Bundled action callbacks dispatched from the 6-tab Settings modal.
#[derive(Clone, Copy)]
pub struct SettingsModalCallbacks {
    pub on_select_tab: fn(&mut DesktopApp, SettingsTab, &mut Tx),
    pub on_select_theme: fn(&mut DesktopApp, ThemeMode, bool, &mut Tx),
    pub on_set_terminal_appearance: fn(&mut DesktopApp, TerminalAppearanceSettings, &mut Tx),
    pub on_set_command_alert_threshold: fn(&mut DesktopApp, u64, &mut Tx),
    pub on_toggle_desktop_notify: fn(&mut DesktopApp, bool, &mut Tx),
    pub on_set_osc52_policy: fn(&mut DesktopApp, Osc52ClipboardPolicy, &mut Tx),
    pub on_toggle_sync_right_drawer: fn(&mut DesktopApp, bool, &mut Tx),
    pub on_plugin_command: fn(&mut DesktopApp, AppCommand, &mut Tx),
    pub on_install_plugin_archive: fn(&mut DesktopApp, &mut Tx),
    pub on_install_plugin_folder: fn(&mut DesktopApp, &mut Tx),
    pub on_open_plugin_trust_dialog: fn(&mut DesktopApp, PluginTrustDialogState, &mut Tx),
    pub on_request_uninstall_plugin: fn(&mut DesktopApp, String, String, String, &mut Tx),
    pub on_update_command: fn(&mut DesktopApp, AppCommand, &mut Tx),
    pub on_submit_master_password: fn(&mut DesktopApp, &mut Tx),
    pub on_disable_master_password: fn(&mut DesktopApp, &mut Tx),
    pub on_select_auto_lock_timeout: fn(&mut DesktopApp, Option<u64>, &mut Tx),
    pub on_open_backup_export: fn(&mut DesktopApp, &mut Tx),
    pub on_open_backup_import: fn(&mut DesktopApp, &mut Tx),
    pub on_open_client_import_xshell: fn(&mut DesktopApp, &mut Tx),
    pub on_open_client_import_finalshell: fn(&mut DesktopApp, &mut Tx),
    pub on_refresh_ssh_key_manager: fn(&mut DesktopApp, &mut Tx),
    pub on_generate_ed25519_key: fn(&mut DesktopApp, &mut Tx),
    pub on_copy_ssh_public_key: fn(&mut DesktopApp, String, String, &mut Tx),
    pub on_deploy_ssh_public_key: fn(&mut DesktopApp, HostId, String, &mut Tx),
    pub on_cycle_deploy_host: fn(&mut DesktopApp, &mut Tx),
    pub on_request_delete_known_host: fn(&mut DesktopApp, usize, String, String, bool, &mut Tx),
    pub on_open_audit_view: fn(&mut DesktopApp, &mut Tx),
    pub on_save_ai_settings: fn(&mut DesktopApp, &mut Tx),
    pub on_close: fn(&mut DesktopApp, &mut Tx),
}

/// Builds the Settings Modal with a left navigation sidebar and right content panel
/// (外观 / 插件与安全 / 快捷键 / Vault 与安全 / 关于与更新).
pub fn build_settings_modal(
    props: SettingsModalProps<'_>,
    callbacks: SettingsModalCallbacks,
    tokens: &EnvironmentTokens,
    overlays: &mut Vec<El>,
) {
    let SettingsModalProps {
        active_tab,
        theme_mode,
        system_dark,
        terminal_appearance,
        terminal_font_family_edit,
        command_alert_threshold_secs,
        desktop_notify_on_command_finish,
        osc52_clipboard_policy,
        vault_status,
        vault_security,
        ssh_key_manager,
        hosts,
        plugin_settings,
        plugin_status,
        plugin_ui,
        prod_auto_record_sessions,
        prod_read_only_default,
        keybind_overrides,
        keybinds_ui,
        update_settings,
        update_status,
        ai_settings,
        ai_provider,
    } = props;
    let SettingsModalCallbacks {
        on_select_tab,
        on_select_theme: on_select_theme_raw,
        on_set_terminal_appearance,
        on_set_command_alert_threshold,
        on_toggle_desktop_notify,
        on_set_osc52_policy,
        on_toggle_sync_right_drawer,
        on_plugin_command,
        on_install_plugin_archive,
        on_install_plugin_folder,
        on_open_plugin_trust_dialog,
        on_request_uninstall_plugin,
        on_update_command,
        on_submit_master_password,
        on_disable_master_password,
        on_select_auto_lock_timeout,
        on_open_backup_export,
        on_open_backup_import,
        on_open_client_import_xshell,
        on_open_client_import_finalshell,
        on_refresh_ssh_key_manager,
        on_generate_ed25519_key,
        on_copy_ssh_public_key,
        on_deploy_ssh_public_key,
        on_cycle_deploy_host,
        on_request_delete_known_host,
        on_open_audit_view,
        on_save_ai_settings,
        on_close,
    } = callbacks;
    let on_select_theme = move |app: &mut DesktopApp, mode: ThemeMode, tx: &mut Tx| {
        on_select_theme_raw(app, mode, system_dark, tx);
    };
    let sync_right_drawer_across_tabs = vault_status.sync_right_drawer_across_tabs;
    let nav_row_h = 32.0_f32;
    let nav_gap = 4.0_f32;
    let active_nav_idx = match active_tab {
        SettingsTab::Appearance => 0usize,
        SettingsTab::Plugins => 1usize,
        SettingsTab::Binds => 2usize,
        SettingsTab::VaultSecurity => 3usize,
        SettingsTab::AiAssistant => 4usize,
        SettingsTab::AboutUpdate => 5usize,
    };
    let nav_indicator = row()
        .key(SETTINGS_NAV_INDICATOR_KEY)
        .absolute(0.0, active_nav_idx as f32 * (nav_row_h + nav_gap))
        .w_full()
        .h(nav_row_h)
        .px(10.0)
        .items_center()
        .radius(6.0)
        .fill(tokens.active_bg)
        .motion(tokens.kit.motion.control)
        .a11y_hidden()
        .child(el().size(4.0, 12.0).radius(2.0).fill(tokens.btn_primary_bg));

    let nav_item = |tab: SettingsTab, key: &'static str, label: &'static str| {
        let active = active_tab == tab;
        row()
            .key(key)
            .role("tab")
            .label(label)
            .w_full()
            .h(nav_row_h)
            .pl(22.0)
            .pr(10.0)
            .radius(6.0)
            .items_center()
            .fill(Color::TRANSPARENT)
            .hover_fill(if active {
                Color::TRANSPARENT
            } else {
                tokens.hover_bg
            })
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                on_select_tab(app, tab, tx);
            })
            .child(
                text(label)
                    .font(TextStyle::new(12.0, if active { 600.0 } else { 400.0 }))
                    .color(if active {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_secondary
                    }),
            )
    };

    let nav_list = col()
        .key("settings-nav-list")
        .w_full()
        .gap(nav_gap)
        .child(nav_indicator)
        .child(nav_item(
            SettingsTab::Appearance,
            "settings-nav-appearance",
            "外观",
        ))
        .child(nav_item(
            SettingsTab::Plugins,
            "settings-nav-plugins",
            "插件与安全",
        ))
        .child(nav_item(
            SettingsTab::Binds,
            SETTINGS_NAV_BINDS_KEY,
            "快捷键",
        ))
        .child(nav_item(
            SettingsTab::VaultSecurity,
            SETTINGS_NAV_VAULT_KEY,
            "Vault 与安全",
        ))
        .child(nav_item(
            SettingsTab::AiAssistant,
            crate::ai_assistant::SETTINGS_NAV_AI_KEY,
            "AI 助手",
        ))
        .child(nav_item(
            SettingsTab::AboutUpdate,
            SETTINGS_NAV_ABOUT_UPDATE_KEY,
            "关于与更新",
        ));

    let sidebar = col()
        .key("settings-sidebar")
        .w(168.0)
        .h_full()
        .min_h(0.0)
        .px(10.0)
        .py(14.0)
        .gap(4.0)
        .fill(tokens.chrome_bg)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            row()
                .gap(7.0)
                .items_center()
                .px(10.0)
                .pb(10.0)
                .child(icon(&icons::BRAND_MARK, 15.0).color(tokens.terminal_fg))
                .child(
                    text("Vard 设置")
                        .font(TextStyle::new(13.0, 600.0))
                        .color(tokens.terminal_fg),
                ),
        )
        .child(nav_list)
        .child(spacer())
        .child(
            text("Vard")
                .font(TextStyle::new(10.0, 400.0).mono())
                .color(tokens.fg_muted)
                .px(10.0),
        );

    let theme_idx = match theme_mode {
        ThemeMode::System => 0usize,
        ThemeMode::Dark => 1usize,
        ThemeMode::Light => 2usize,
    };
    let theme_indicator = el()
        .key(SETTINGS_THEME_INDICATOR_KEY)
        .h(22.0)
        .radius(5.0)
        .fill(tokens.active_bg)
        .motion(tokens.kit.motion.control)
        .a11y_hidden()
        .grid_cell(theme_idx);

    let theme_seg_btn = |idx: usize,
                         mode: ThemeMode,
                         key: &'static str,
                         label: &'static str,
                         ic: &'static rune::Icon| {
        let active = theme_mode == mode;
        el().key(key)
            .role("tab")
            .label(label)
            .help(label)
            .h(22.0)
            .w(30.0)
            .radius(5.0)
            .items_center()
            .justify_center()
            .fill(Color::TRANSPARENT)
            .hover_fill(if active {
                Color::TRANSPARENT
            } else {
                tokens.hover_bg
            })
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                on_select_theme(app, mode, tx);
            })
            .grid_cell(idx)
            .child(icon(ic, 13.5).color(if active {
                tokens.terminal_fg
            } else {
                tokens.fg_muted
            }))
    };

    let theme_segment = row()
        .key("settings-theme-segment")
        .h(28.0)
        .px(2.0)
        .py(2.0)
        .gap(2.0)
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .items_center()
        .equal_columns(3)
        .child(theme_indicator)
        .child(theme_seg_btn(
            0,
            ThemeMode::System,
            "vard-theme-system",
            "跟随系统",
            &icons::THEME_SYSTEM,
        ))
        .child(theme_seg_btn(
            1,
            ThemeMode::Dark,
            "vard-theme-dark",
            "深色",
            &icons::THEME_DARK,
        ))
        .child(theme_seg_btn(
            2,
            ThemeMode::Light,
            "vard-theme-light",
            "浅色",
            &icons::THEME_LIGHT,
        ));

    let sys_label = if system_dark { "深色" } else { "浅色" };
    let theme_desc = match theme_mode {
        ThemeMode::System => format!("跟随系统（当前：{sys_label}）"),
        ThemeMode::Dark => "深色模式".to_owned(),
        ThemeMode::Light => "浅色模式".to_owned(),
    };
    let section_title = match active_tab {
        SettingsTab::Appearance => "外观",
        SettingsTab::Plugins => "插件与安全",
        SettingsTab::Binds => "快捷键",
        SettingsTab::VaultSecurity => "Vault 与安全",
        SettingsTab::AiAssistant => "AI 助手",
        SettingsTab::AboutUpdate => "关于与更新",
    };

    let body = match active_tab {
        SettingsTab::Appearance => col()
            .key("settings-tab-body-appearance")
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(14.0)
                    .py(12.0)
                    .gap(12.0)
                    .radius(8.0)
                    .items_center()
                    .fill(tokens.surface_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        col()
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(3.0)
                            .child(
                                text("外观主题")
                                    .font(TextStyle::new(12.0, 500.0))
                                    .color(tokens.terminal_fg),
                            )
                            .child(
                                text(theme_desc)
                                    .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                    .color(tokens.fg_muted)
                                    .w_full()
                                    .wrap(),
                            ),
                    )
                    .child(theme_segment),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(14.0)
                    .py(12.0)
                    .gap(12.0)
                    .radius(8.0)
                    .items_center()
                    .fill(tokens.surface_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        col()
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(3.0)
                            .child(
                                text("右侧面板跨标签同步")
                                    .font(TextStyle::new(12.0, 500.0))
                                    .color(tokens.terminal_fg),
                            )
                            .child(
                                text("开启后，SFTP / 隧道 / 片段抽屉在切换标签时保持全局同步；关闭时各标签独立记忆。")
                                    .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                    .color(tokens.fg_muted)
                                    .w_full()
                                    .wrap(),
                            ),
                    )
                    .child(
                        app_kit::square_switch(sync_right_drawer_across_tabs, tokens)
                            .key(SETTINGS_SYNC_RIGHT_DRAWER_TOGGLE_KEY)
                            .label("右侧面板跨标签同步")
                            .hide_label()
                            .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                                on_toggle_sync_right_drawer(
                                    app,
                                    !sync_right_drawer_across_tabs,
                                    tx,
                                );
                            })
                            .build(&tokens.kit),
                    ),
            )
            .child(build_terminal_font_card(
                terminal_appearance,
                terminal_font_family_edit,
                tokens,
                on_set_terminal_appearance,
            ))
            .child(build_terminal_cursor_card(
                terminal_appearance,
                tokens,
                on_set_terminal_appearance,
            ))
            .child(build_terminal_color_scheme_card(
                terminal_appearance,
                tokens,
                on_set_terminal_appearance,
            ))
            .child(build_command_alert_threshold_card(
                command_alert_threshold_secs,
                desktop_notify_on_command_finish,
                tokens,
                on_set_command_alert_threshold,
                on_toggle_desktop_notify,
            ))
            .child(build_osc52_clipboard_policy_card(
                osc52_clipboard_policy,
                tokens,
                on_set_osc52_policy,
            )),
        SettingsTab::Plugins => build_plugins_settings_tab(
            plugin_settings,
            plugin_status,
            plugin_ui,
            prod_auto_record_sessions,
            prod_read_only_default,
            tokens,
            PluginTabCallbacks {
                on_command: on_plugin_command,
                on_install_archive: on_install_plugin_archive,
                on_install_folder: on_install_plugin_folder,
                on_open_trust_dialog: on_open_plugin_trust_dialog,
                on_request_uninstall: on_request_uninstall_plugin,
            },
        ),
        SettingsTab::Binds => build_keybinds_settings_tab(
            keybind_overrides,
            keybinds_ui,
            tokens,
            on_plugin_command,
        ),
        SettingsTab::AboutUpdate => {
            build_about_update_settings_tab(update_settings, update_status, tokens, on_update_command)
        }
        SettingsTab::AiAssistant => crate::ai_assistant::build_ai_settings_tab(
            ai_settings,
            ai_provider,
            tokens,
            on_save_ai_settings,
        ),
        SettingsTab::VaultSecurity => {
            let unlock_mode = vault_status.lock_state.effective_mode();
            let (mode_label, mode_desc, mode_bg, mode_fg) = match unlock_mode {
                app_kernel::VaultUnlockMode::Keyring => (
                    "系统钥匙串",
                    "主密钥 (DEK) 由操作系统钥匙串自动保护，可按需启用主密码保护。",
                    tokens.ok_bg,
                    tokens.ok_fg,
                ),
                app_kernel::VaultUnlockMode::Argon2id => (
                    "主密码保护",
                    "主密钥由主密码派生的密钥加密保护，仅重写信封头，无需重加密记录。",
                    tokens.warn_bg,
                    tokens.warn_fg,
                ),
            };
            let is_argon2 = unlock_mode == app_kernel::VaultUnlockMode::Argon2id;
            let (pw_title, pw_subtitle, submit_label) = if is_argon2 {
                (
                    "更改主密码",
                    "Vault 已解锁，可直接设置新主密码（至少 6 位），无需重新输入旧密码。",
                    if vault_security.in_flight {
                        "处理中..."
                    } else {
                        "更新主密码"
                    },
                )
            } else {
                (
                    "启用主密码保护",
                    "设置主密码（至少 6 位）后，将仅重写信封头并默认开启 15 分钟空闲自动锁定。",
                    if vault_security.in_flight {
                        "处理中..."
                    } else {
                        "启用主密码"
                    },
                )
            };

            let error_text = vault_security.validation_error.as_deref();

            let mut password_card = col()
                .w_full()
                .min_w(0.0)
                .px(14.0)
                .py(11.0)
                .gap(8.0)
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    col()
                        .w_full()
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(pw_title)
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text(pw_subtitle)
                                .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    row()
                        .key(SETTINGS_VAULT_NEW_PASSWORD_KEY)
                        .w_full()
                        .h(30.0)
                        .px(10.0)
                        .gap(8.0)
                        .items_center()
                        .radius(6.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .child(icon(&icons::LOCK, 12.0).color(tokens.fg_muted))
                        .child(
                            el().w(0.0).grow(1.0).min_w(0.0).child(
                                TextInput::new(&vault_security.new_password_edit)
                                    .label("新主密码")
                                    .placeholder("输入新主密码（至少 6 位）")
                                    .secure()
                                    .plain()
                                    .width(None)
                                    .height(24.0)
                                    .text_style(TextStyle::new(12.0, 400.0).mono().lh(18.0))
                                    .on_edit(|app: &mut DesktopApp| {
                                        &mut app.app_state.shell_ui.vault_security.new_password_edit
                                    })
                                    .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                                        app.app_state.shell_ui.vault_security.validation_error =
                                            None;
                                        app.app_state.shell_ui.vault_security.status_notice = None;
                                    })
                                    .build(&tokens.kit),
                            ),
                        ),
                )
                .child(
                    row()
                        .key(SETTINGS_VAULT_CONFIRM_PASSWORD_KEY)
                        .w_full()
                        .h(30.0)
                        .px(10.0)
                        .gap(8.0)
                        .items_center()
                        .radius(6.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .child(icon(&icons::LOCK, 12.0).color(tokens.fg_muted))
                        .child(
                            el().w(0.0).grow(1.0).min_w(0.0).child(
                                TextInput::new(&vault_security.confirm_password_edit)
                                    .label("确认新主密码")
                                    .placeholder("再次输入新主密码以确认")
                                    .secure()
                                    .plain()
                                    .width(None)
                                    .height(24.0)
                                    .text_style(TextStyle::new(12.0, 400.0).mono().lh(18.0))
                                    .on_edit(|app: &mut DesktopApp| {
                                        &mut app
                                            .app_state
                                            .shell_ui
                                            .vault_security
                                            .confirm_password_edit
                                    })
                                    .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                                        app.app_state.shell_ui.vault_security.validation_error =
                                            None;
                                        app.app_state.shell_ui.vault_security.status_notice = None;
                                    })
                                    .on_submit(move |app: &mut DesktopApp, tx: &mut Tx| {
                                        on_submit_master_password(app, tx);
                                    })
                                    .build(&tokens.kit),
                            ),
                        ),
                );

            if let Some(err) = error_text {
                password_card = password_card.child(
                    el().key(SETTINGS_VAULT_ERROR_KEY)
                        .w_full()
                        .px(10.0)
                        .py(6.0)
                        .radius(6.0)
                        .fill(tokens.err_bg)
                        .child(
                            text(err)
                                .font(TextStyle::new(11.0, 500.0).lh(15.0))
                                .color(tokens.err_fg)
                                .w_full()
                                .wrap(),
                        ),
                );
            } else if let Some(notice) = vault_security.status_notice.as_deref() {
                password_card = password_card.child(
                    el().key(SETTINGS_VAULT_NOTICE_KEY)
                        .w_full()
                        .px(10.0)
                        .py(6.0)
                        .radius(6.0)
                        .fill(tokens.ok_bg)
                        .child(
                            text(notice)
                                .font(TextStyle::new(11.0, 500.0).lh(15.0))
                                .color(tokens.ok_fg)
                                .w_full()
                                .wrap(),
                        ),
                );
            }

            let in_flight = vault_security.in_flight;
            let submit_btn = el()
                .key(SETTINGS_VAULT_PASSWORD_SUBMIT_BTN_KEY)
                .role("button")
                .label(submit_label)
                .h(28.0)
                .px(12.0)
                .radius(6.0)
                .items_center()
                .justify_center()
                .fill(tokens.btn_primary_bg)
                .opacity(if in_flight { 0.6 } else { 1.0 })
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    if !app.app_state.shell_ui.vault_security.in_flight {
                        on_submit_master_password(app, tx);
                    }
                })
                .child(
                    text(submit_label)
                        .font(TextStyle::new(11.5, 600.0))
                        .color(tokens.btn_primary_fg)
                        .single_line(),
                );

            let mut actions_row = row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(submit_btn);

            if is_argon2 {
                let disable_btn = el()
                    .key(SETTINGS_VAULT_DISABLE_PASSWORD_BTN_KEY)
                    .role("button")
                    .label("停用主密码并切换回系统钥匙串")
                    .h(28.0)
                    .px(10.0)
                    .radius(6.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_strong)
                    .hover_fill(tokens.hover_bg)
                    .opacity(if in_flight { 0.6 } else { 1.0 })
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        if !app.app_state.shell_ui.vault_security.in_flight {
                            on_disable_master_password(app, tx);
                        }
                    })
                    .child(
                        text("停用主密码（切换回系统钥匙串）")
                            .font(TextStyle::new(11.0, 500.0))
                            .color(tokens.fg_secondary)
                            .single_line(),
                    );
                actions_row = actions_row.child(disable_btn);
            }

            password_card = password_card.child(actions_row);

            let current_timeout = vault_status.auto_lock_timeout_secs.filter(|&s| s > 0);
            let timeout_options: [(usize, Option<u64>, &'static str, &'static str); 5] = [
                (0, None, SETTINGS_AUTOLOCK_OFF_BTN_KEY, "关闭"),
                (1, Some(300), SETTINGS_AUTOLOCK_5M_BTN_KEY, "5 分钟"),
                (2, Some(900), SETTINGS_AUTOLOCK_15M_BTN_KEY, "15 分钟"),
                (3, Some(1800), SETTINGS_AUTOLOCK_30M_BTN_KEY, "30 分钟"),
                (4, Some(3600), SETTINGS_AUTOLOCK_60M_BTN_KEY, "60 分钟"),
            ];
            let matched_preset = timeout_options.iter().any(|(_, v, _, _)| *v == current_timeout);
            let timeout_desc = match current_timeout {
                None => "无操作时不自动锁定 Vault（支持系统钥匙串与主密码模式）。".to_owned(),
                Some(secs) if matched_preset => format!(
                    "连续空闲 {} 分钟后自动锁定 Vault（已连接会话在后台保持不断开）。",
                    secs / 60
                ),
                Some(secs) => format!("当前自定义空闲锁定阈值：{secs} 秒。"),
            };

            let mut auto_lock_segment = row()
                .key(SETTINGS_AUTOLOCK_SEGMENT_KEY)
                .w_full()
                .h(28.0)
                .px(2.0)
                .py(2.0)
                .gap(2.0)
                .radius(6.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .items_center()
                .equal_columns(5);

            for (idx, value, key, label) in timeout_options {
                let active = current_timeout == value;
                auto_lock_segment = auto_lock_segment.child(
                    el().key(key)
                        .role("radio")
                        .label(format!("空闲自动锁定：{label}"))
                        .h(22.0)
                        .px(6.0)
                        .radius(5.0)
                        .items_center()
                        .justify_center()
                        .fill(if active {
                            tokens.active_bg
                        } else {
                            Color::TRANSPARENT
                        })
                        .hover_fill(if active {
                            tokens.active_bg
                        } else {
                            tokens.hover_bg
                        })
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_select_auto_lock_timeout(app, value, tx);
                        })
                        .grid_cell(idx)
                        .child(
                            text(label)
                                .font(TextStyle::new(11.0, if active { 600.0 } else { 400.0 }))
                                .color(if active {
                                    tokens.terminal_fg
                                } else {
                                    tokens.fg_muted
                                })
                                .single_line(),
                        ),
                );
            }

            let auto_lock_card = col()
                .w_full()
                .min_w(0.0)
                .px(14.0)
                .py(11.0)
                .gap(8.0)
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    col()
                        .w_full()
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("空闲自动锁定")
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text(timeout_desc)
                                .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(auto_lock_segment);

            let mut vault_tab_col = col()
                .key("settings-tab-body-vault")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .px(14.0)
                        .py(11.0)
                        .gap(12.0)
                        .radius(8.0)
                        .items_center()
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            col()
                                .w(0.0)
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(3.0)
                                .child(
                                    text("当前保护模式")
                                        .font(TextStyle::new(12.0, 500.0))
                                        .color(tokens.terminal_fg),
                                )
                                .child(
                                    text(mode_desc)
                                        .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                        .color(tokens.fg_muted)
                                        .w_full()
                                        .wrap(),
                                ),
                        )
                        .child(
                            el().key(SETTINGS_VAULT_MODE_BADGE_KEY)
                                .px(8.0)
                                .py(3.0)
                                .radius(5.0)
                                .fill(mode_bg)
                                .child(
                                    text(mode_label)
                                        .font(TextStyle::new(10.5, 600.0))
                                        .color(mode_fg)
                                        .single_line(),
                                ),
                        ),
                )
                .child(auto_lock_card)
                .child(password_card);

            if vault_status.lock_state.is_unlocked() {
                let mut backup_card = col()
                    .key(SETTINGS_VAULT_BACKUP_CARD_KEY)
                    .w_full()
                    .min_w(0.0)
                    .px(14.0)
                    .py(11.0)
                    .gap(8.0)
                    .radius(8.0)
                    .fill(tokens.surface_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        col()
                            .w_full()
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text("加密备份与恢复")
                                    .font(TextStyle::new(12.0, 500.0))
                                    .color(tokens.terminal_fg),
                            )
                            .child(
                                text("将主机配置、凭据、隧道与命令片段导出为独立密码保护的便携备份文件，或从备份文件恢复。")
                                    .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                    .color(tokens.fg_muted)
                                    .w_full()
                                    .wrap(),
                            ),
                    )
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .items_center()
                            .child(
                                el().key(SETTINGS_VAULT_BACKUP_EXPORT_BTN_KEY)
                                    .role("button")
                                    .label("导出加密备份")
                                    .h(28.0)
                                    .px(12.0)
                                    .radius(6.0)
                                    .items_center()
                                    .justify_center()
                                    .fill(tokens.btn_primary_bg)
                                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                        on_open_backup_export(app, tx);
                                    })
                                    .child(
                                        text("导出加密备份")
                                            .font(TextStyle::new(11.5, 600.0))
                                            .color(tokens.btn_primary_fg)
                                            .single_line(),
                                    ),
                            )
                            .child(
                                el().key(SETTINGS_VAULT_BACKUP_IMPORT_BTN_KEY)
                                    .role("button")
                                    .label("从备份恢复")
                                    .h(28.0)
                                    .px(12.0)
                                    .radius(6.0)
                                    .items_center()
                                    .justify_center()
                                    .fill(tokens.chrome_bg)
                                    .border(1.0, tokens.border_strong)
                                    .hover_fill(tokens.hover_bg)
                                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                        on_open_backup_import(app, tx);
                                    })
                                    .child(
                                        text("从备份恢复")
                                            .font(TextStyle::new(11.5, 500.0))
                                            .color(tokens.terminal_fg)
                                            .single_line(),
                                    ),
                            ),
                    );

                if let Some(err) = vault_security.backup_error.as_deref() {
                    backup_card = backup_card.child(
                        el().key(SETTINGS_VAULT_BACKUP_ERROR_KEY)
                            .w_full()
                            .px(10.0)
                            .py(6.0)
                            .radius(6.0)
                            .fill(tokens.err_bg)
                            .child(
                                text(err)
                                    .font(TextStyle::new(11.0, 500.0).lh(15.0))
                                    .color(tokens.err_fg)
                                    .w_full()
                                    .wrap(),
                            ),
                    );
                } else if let Some(notice) = vault_security.backup_notice.as_deref() {
                    backup_card = backup_card.child(
                        el().key(SETTINGS_VAULT_BACKUP_NOTICE_KEY)
                            .w_full()
                            .px(10.0)
                            .py(6.0)
                            .radius(6.0)
                            .fill(tokens.ok_bg)
                            .child(
                                text(notice)
                                    .font(TextStyle::new(11.0, 500.0).lh(15.0))
                                    .color(tokens.ok_fg)
                                    .w_full()
                                    .wrap(),
                            ),
                    );
                }

                vault_tab_col = vault_tab_col.child(backup_card);

                let audit_card = row()
                    .key("settings-audit-card")
                    .w_full()
                    .px(12.0)
                    .py(10.0)
                    .gap(10.0)
                    .items_center()
                    .radius(8.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        col()
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text("生产审计日志与会话回放")
                                    .font(TextStyle::new(12.0, 600.0))
                                    .color(tokens.terminal_fg)
                                    .single_line(),
                            )
                            .child(
                                text("查看自动脱敏的高危拦截、SFTP、隧道与主机密钥记录，或离线回放 .cast 录制。")
                                    .font(TextStyle::new(10.5, 400.0).lh(14.5))
                                    .color(tokens.fg_muted)
                                    .w_full()
                                    .wrap(),
                            ),
                    )
                    .child(
                        el().key("settings-open-audit-btn")
                            .role("button")
                            .label("打开审计日志与回放")
                            .h(28.0)
                            .px(10.0)
                            .radius(6.0)
                            .items_center()
                            .justify_center()
                            .fill(tokens.active_bg)
                            .hover_fill(tokens.hover_bg)
                            .border(1.0, tokens.border_strong)
                            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                on_open_audit_view(app, tx);
                            })
                            .child(
                                text("查看审计与回放")
                                    .font(TextStyle::new(11.0, 500.0))
                                    .color(tokens.terminal_fg)
                                    .single_line(),
                            ),
                    );
                vault_tab_col = vault_tab_col.child(audit_card);
            }

            match ssh_key_manager.active_sub_tab {
                VaultSecuritySubTab::VaultProtection => vault_tab_col.child(
                    crate::client_import::build_client_import_settings_card(
                        tokens,
                        on_open_client_import_xshell,
                        on_open_client_import_finalshell,
                    ),
                ),
                VaultSecuritySubTab::Sync => vault_security.sync.view(tokens),
                VaultSecuritySubTab::SshKeys => col()
                    .key("settings-tab-body-ssh-keys")
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .child(build_ssh_key_manager_card(
                        ssh_key_manager,
                        hosts,
                        SshKeyManagerCallbacks {
                            on_refresh: on_refresh_ssh_key_manager,
                            on_generate: on_generate_ed25519_key,
                            on_copy_pubkey: on_copy_ssh_public_key,
                            on_deploy_pubkey: on_deploy_ssh_public_key,
                            on_cycle_deploy_host,
                        },
                        tokens,
                    )),
                VaultSecuritySubTab::KnownHosts => col()
                    .key("settings-tab-body-known-hosts")
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .child(build_known_hosts_manager_card(
                        ssh_key_manager,
                        on_refresh_ssh_key_manager,
                        on_request_delete_known_host,
                        tokens,
                    )),
            }
        }
    };

    let mut modal_header = row()
        .key("settings-modal-header")
        .w_full()
        .px(20.0)
        .py(13.0)
        .gap(10.0)
        .items_center()
        .child(
            text(section_title)
                .font(TextStyle::new(13.5, 600.0))
                .color(tokens.terminal_fg)
                .single_line(),
        );

    if active_tab == SettingsTab::VaultSecurity {
        let sub_tabs: [(VaultSecuritySubTab, &'static str, &'static str); 4] = [
            (
                VaultSecuritySubTab::VaultProtection,
                SETTINGS_VAULT_SUBTAB_PROTECTION_KEY,
                "凭据库",
            ),
            (
                VaultSecuritySubTab::Sync,
                "settings-vault-subtab-sync",
                "同步",
            ),
            (
                VaultSecuritySubTab::SshKeys,
                SETTINGS_VAULT_SUBTAB_SSH_KEYS_KEY,
                "SSH 密钥",
            ),
            (
                VaultSecuritySubTab::KnownHosts,
                SETTINGS_VAULT_SUBTAB_KNOWN_HOSTS_KEY,
                "已知主机",
            ),
        ];
        let mut sub_tab_bar = row()
            .key("settings-vault-subtab-bar")
            .h(24.0)
            .px(2.0)
            .py(2.0)
            .gap(2.0)
            .radius(6.0)
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .items_center();

        for (sub_tab, key, label) in sub_tabs {
            let active = ssh_key_manager.active_sub_tab == sub_tab;
            sub_tab_bar = sub_tab_bar.child(
                el().key(key)
                    .role("tab")
                    .label(label)
                    .h(20.0)
                    .px(8.0)
                    .radius(4.0)
                    .items_center()
                    .justify_center()
                    .fill(if active {
                        tokens.active_bg
                    } else {
                        Color::TRANSPARENT
                    })
                    .hover_fill(if active {
                        tokens.active_bg
                    } else {
                        tokens.hover_bg
                    })
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        app.app_state.shell_ui.ssh_key_manager.active_sub_tab = sub_tab;
                        if sub_tab != VaultSecuritySubTab::Sync {
                            app.app_state.shell_ui.vault_security.sync.clear_secrets();
                        }
                        if matches!(
                            sub_tab,
                            VaultSecuritySubTab::SshKeys | VaultSecuritySubTab::KnownHosts
                        ) {
                            on_refresh_ssh_key_manager(app, tx);
                        }
                    })
                    .child(
                        text(label)
                            .font(TextStyle::new(10.5, if active { 600.0 } else { 400.0 }))
                            .color(if active {
                                tokens.terminal_fg
                            } else {
                                tokens.fg_muted
                            })
                            .single_line(),
                    ),
            );
        }
        modal_header = modal_header.child(sub_tab_bar);
    }

    modal_header = modal_header.child(spacer()).child(
        el().role("button")
            .label("关闭设置")
            .size(24.0, 24.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .hover_fill(tokens.hover_bg)
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                on_close(app, tx);
            })
            .child(icon(&icons::CLOSE, 12.0).color(tokens.fg_muted)),
    );

    let content_pane = col()
        .key("settings-content-pane")
        .w(0.0)
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(modal_header)
        .child(
            el().key("settings-div-top")
                .w_full()
                .h(1.0)
                .fill(tokens.border_hairline),
        )
        .child(
            col()
                .key("settings-content-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .min_w(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(col().w_full().min_w(0.0).px(20.0).py(16.0).child(body)),
        )
        .child(
            el().key("settings-div-bot")
                .w_full()
                .h(1.0)
                .fill(tokens.border_hairline),
        )
        .child(
            row()
                .key("settings-modal-footer")
                .w_full()
                .px(20.0)
                .py(10.0)
                .fill(tokens.chrome_bg)
                .child(spacer())
                .child(
                    el().role("button")
                        .label("完成")
                        .px(14.0)
                        .py(6.0)
                        .radius(6.0)
                        .fill(tokens.btn_primary_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_close(app, tx);
                        })
                        .child(
                            text("完成")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.btn_primary_fg),
                        ),
                ),
        );

    let card = row()
        .key(SETTINGS_MODAL_KEY)
        .w_full()
        .max_w(660.0)
        .h(480.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(sidebar)
        .child(
            el().key("settings-sidebar-div")
                .w(1.0)
                .h_full()
                .fill(tokens.border_hairline),
        )
        .child(content_pane);

    push_centered_modal(card, tokens, on_close, overlays);
}

#[derive(Clone, Copy)]
struct SshKeyManagerCallbacks {
    on_refresh: fn(&mut DesktopApp, &mut Tx),
    on_generate: fn(&mut DesktopApp, &mut Tx),
    on_copy_pubkey: fn(&mut DesktopApp, String, String, &mut Tx),
    on_deploy_pubkey: fn(&mut DesktopApp, HostId, String, &mut Tx),
    on_cycle_deploy_host: fn(&mut DesktopApp, &mut Tx),
}

fn build_ssh_key_manager_card(
    ssh_key_manager: &SshKeyManagerUiState,
    hosts: &[HostSummary],
    callbacks: SshKeyManagerCallbacks,
    tokens: &EnvironmentTokens,
) -> El {
    let SshKeyManagerCallbacks {
        on_refresh,
        on_generate,
        on_copy_pubkey,
        on_deploy_pubkey,
        on_cycle_deploy_host,
    } = callbacks;
    let selected_host = ssh_key_manager
        .selected_deploy_host_id
        .and_then(|id| hosts.iter().find(|h| h.host_id == id))
        .or_else(|| hosts.first());

    let deploy_host_label = selected_host
        .map(|h| {
            if !h.label.is_empty() {
                h.label.clone()
            } else {
                h.alias.clone()
            }
        })
        .unwrap_or_else(|| "暂无可用主机".to_owned());

    let gen_busy = ssh_key_manager.keygen_in_flight;
    let deploy_busy = ssh_key_manager.deploy_in_flight;
    let gen_btn_label = if gen_busy {
        "正在生成..."
    } else {
        "生成 Ed25519 密钥"
    };

    let mut card = col()
        .key(SETTINGS_SSH_KEY_MANAGER_CARD_KEY)
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(11.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(8.0)
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("SSH 密钥管理")
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("在 ~/.ssh 中生成 Ed25519 密钥对、查看本地与凭据库关联公钥指纹，并安全部署公钥至目标主机。")
                                .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    el().key(SETTINGS_SSH_KEY_REFRESH_BTN_KEY)
                        .role("button")
                        .label("刷新密钥列表")
                        .h(26.0)
                        .px(10.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_refresh(app, tx);
                        })
                        .child(
                            text("刷新")
                                .font(TextStyle::new(11.0, 500.0))
                                .color(tokens.terminal_fg)
                                .single_line(),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .items_center()
                .child(
                    row()
                        .key(SETTINGS_SSH_KEY_FILENAME_INPUT_KEY)
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .h(28.0)
                        .px(8.0)
                        .items_center()
                        .radius(6.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .child(
                            el().w(0.0).grow(1.0).min_w(0.0).child(
                                TextInput::new(&ssh_key_manager.key_filename_edit)
                                    .label("密钥文件名")
                                    .placeholder("文件名（如 id_ed25519_vard）")
                                    .plain()
                                    .width(None)
                                    .height(22.0)
                                    .text_style(TextStyle::new(11.5, 400.0).mono().lh(16.0))
                                    .on_edit(|app: &mut DesktopApp| {
                                        &mut app.app_state.shell_ui.ssh_key_manager.key_filename_edit
                                    })
                                    .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                                        app.app_state.shell_ui.ssh_key_manager.key_error = None;
                                    })
                                    .build(&tokens.kit),
                            ),
                        ),
                )
                .child(
                    row()
                        .key(SETTINGS_SSH_KEY_COMMENT_INPUT_KEY)
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .h(28.0)
                        .px(8.0)
                        .items_center()
                        .radius(6.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .child(
                            el().w(0.0).grow(1.0).min_w(0.0).child(
                                TextInput::new(&ssh_key_manager.key_comment_edit)
                                    .label("密钥注释")
                                    .placeholder("可选注释（如 ops@vard）")
                                    .plain()
                                    .width(None)
                                    .height(22.0)
                                    .text_style(TextStyle::new(11.5, 400.0).mono().lh(16.0))
                                    .on_edit(|app: &mut DesktopApp| {
                                        &mut app.app_state.shell_ui.ssh_key_manager.key_comment_edit
                                    })
                                    .build(&tokens.kit),
                            ),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    row()
                        .key(SETTINGS_SSH_KEY_PASSPHRASE_INPUT_KEY)
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .h(28.0)
                        .px(8.0)
                        .gap(6.0)
                        .items_center()
                        .radius(6.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .child(icon(&icons::LOCK, 11.5).color(tokens.fg_muted))
                        .child(
                            el().w(0.0).grow(1.0).min_w(0.0).child(
                                TextInput::new(&ssh_key_manager.key_passphrase_edit)
                                    .label("密钥保护口令")
                                    .placeholder("可选口令（留空则生成无口令私钥）")
                                    .secure()
                                    .plain()
                                    .width(None)
                                    .height(22.0)
                                    .text_style(TextStyle::new(11.5, 400.0).mono().lh(16.0))
                                    .on_edit(|app: &mut DesktopApp| {
                                        &mut app
                                            .app_state
                                            .shell_ui
                                            .ssh_key_manager
                                            .key_passphrase_edit
                                    })
                                    .on_submit(move |app: &mut DesktopApp, tx: &mut Tx| {
                                        if !app.app_state.shell_ui.ssh_key_manager.keygen_in_flight {
                                            on_generate(app, tx);
                                        }
                                    })
                                    .build(&tokens.kit),
                            ),
                        ),
                )
                .child(
                    el().key(SETTINGS_SSH_KEY_GENERATE_BTN_KEY)
                        .role("button")
                        .label(gen_btn_label)
                        .h(28.0)
                        .px(12.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.btn_primary_bg)
                        .opacity(if gen_busy { 0.6 } else { 1.0 })
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            if !app.app_state.shell_ui.ssh_key_manager.keygen_in_flight {
                                on_generate(app, tx);
                            }
                        })
                        .child(
                            text(gen_btn_label)
                                .font(TextStyle::new(11.0, 600.0))
                                .color(tokens.btn_primary_fg)
                                .single_line(),
                        ),
                ),
        );

    if let Some(err) = ssh_key_manager.key_error.as_deref() {
        card = card.child(
            el().key(SETTINGS_SSH_KEY_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(err)
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    } else if let Some(notice) = ssh_key_manager.key_notice.as_deref() {
        card = card.child(
            el().key(SETTINGS_SSH_KEY_NOTICE_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.ok_bg)
                .child(
                    text(notice)
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.ok_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    card = card.child(
        row()
            .w_full()
            .gap(8.0)
            .items_center()
            .child(
                text("公钥部署目标主机")
                    .font(TextStyle::new(11.0, 500.0))
                    .color(tokens.fg_secondary)
                    .single_line(),
            )
            .child(
                el().key(SETTINGS_SSH_KEY_DEPLOY_HOST_CYCLE_BTN_KEY)
                    .role("button")
                    .label("切换部署目标主机")
                    .h(24.0)
                    .px(8.0)
                    .radius(5.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_strong)
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_cycle_deploy_host(app, tx);
                    })
                    .child(
                        text(deploy_host_label)
                            .font(TextStyle::new(11.0, 500.0).mono())
                            .color(tokens.terminal_fg)
                            .single_line(),
                    ),
            )
            .child(spacer())
            .child(
                text(format!("共 {} 个本地公钥", ssh_key_manager.keys.len()))
                    .font(TextStyle::new(10.5, 400.0))
                    .color(tokens.fg_muted)
                    .single_line(),
            ),
    );

    if ssh_key_manager.keys.is_empty() {
        card = card.child(
            el().key("settings-ssh-keys-empty")
                .w_full()
                .px(10.0)
                .py(8.0)
                .radius(6.0)
                .fill(tokens.chrome_bg)
                .child(
                    text("暂未发现 ~/.ssh/*.pub 公钥文件，可在上方生成新的 Ed25519 密钥对。")
                        .font(TextStyle::new(11.0, 400.0).lh(16.0))
                        .color(tokens.fg_muted)
                        .w_full()
                        .wrap(),
                ),
        );
    } else {
        let mut list = col()
            .key("settings-ssh-keys-list")
            .w_full()
            .min_w(0.0)
            .gap(6.0);
        for key in &ssh_key_manager.keys {
            let copy_name = key.name.clone();
            let copy_pubkey = key.public_key_openssh.clone();
            let deploy_pubkey = key.public_key_openssh.clone();
            let deploy_target = selected_host.map(|h| h.host_id);
            let meta = match key.comment.as_deref() {
                Some(comment) => format!("{} · {comment}", key.algorithm),
                None => key.algorithm.clone(),
            };
            let mut row_el = row()
                .key(format!("settings-ssh-key-row-{}", key.public_key_path))
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(7.0)
                .gap(8.0)
                .radius(6.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .items_center()
                                .child(
                                    text(key.name.clone())
                                        .font(TextStyle::new(11.5, 600.0).mono())
                                        .color(tokens.terminal_fg)
                                        .single_line(),
                                )
                                .child(
                                    text(meta)
                                        .font(TextStyle::new(10.5, 400.0))
                                        .color(tokens.fg_muted)
                                        .single_line(),
                                ),
                        )
                        .child(
                            text(key.fingerprint.clone())
                                .font(TextStyle::new(10.0, 400.0).mono())
                                .color(tokens.fg_secondary)
                                .single_line(),
                        )
                        .child(if let Some(cert) = &key.certificate {
                            let color = match cert.validity {
                                app_kernel::SshCertValidity::Valid { .. } => tokens.ok_fg,
                                app_kernel::SshCertValidity::ExpiringSoon { .. } => tokens.warn_fg,
                                _ => tokens.err_fg,
                            };
                            text(format!(
                                "{} · 适用用户：{}",
                                cert.status_badge_label(),
                                cert.principals_display()
                            ))
                            .key(format!("ssh-key-certificate-{}", key.public_key_path))
                            .font(TextStyle::new(10.5, 500.0))
                            .color(color)
                            .w_full()
                            .wrap()
                        } else {
                            el().key("ssh-key-without-certificate")
                        }),
                )
                .child(
                    el().key(settings_ssh_key_copy_btn_key(&key.name))
                        .role("button")
                        .label(format!("复制公钥 {}", key.name))
                        .h(24.0)
                        .px(8.0)
                        .radius(5.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_copy_pubkey(app, copy_name.clone(), copy_pubkey.clone(), tx);
                        })
                        .child(
                            text("复制公钥")
                                .font(TextStyle::new(10.5, 500.0))
                                .color(tokens.terminal_fg)
                                .single_line(),
                        ),
                );
            if let Some(target_host_id) = deploy_target {
                let deploy_label = if deploy_busy {
                    "部署中..."
                } else {
                    "部署公钥"
                };
                row_el = row_el.child(
                    el().key(settings_ssh_key_deploy_btn_key(&key.name))
                        .role("button")
                        .label(format!("部署公钥 {} 到目标主机", key.name))
                        .h(24.0)
                        .px(8.0)
                        .radius(5.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.btn_primary_bg)
                        .opacity(if deploy_busy { 0.6 } else { 1.0 })
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            if !app.app_state.shell_ui.ssh_key_manager.deploy_in_flight {
                                on_deploy_pubkey(app, target_host_id, deploy_pubkey.clone(), tx);
                            }
                        })
                        .child(
                            text(deploy_label)
                                .font(TextStyle::new(10.5, 600.0))
                                .color(tokens.btn_primary_fg)
                                .single_line(),
                        ),
                );
            }
            list = list.child(row_el);
        }
        card = card.child(list);
    }

    card
}

fn build_known_hosts_manager_card(
    ssh_key_manager: &SshKeyManagerUiState,
    on_refresh: fn(&mut DesktopApp, &mut Tx),
    on_request_delete: fn(&mut DesktopApp, usize, String, String, bool, &mut Tx),
    tokens: &EnvironmentTokens,
) -> El {
    let filter_lc = ssh_key_manager
        .known_hosts_filter_edit
        .text
        .trim()
        .to_ascii_lowercase();
    let filtered: Vec<&KnownHostEntrySummary> = ssh_key_manager
        .known_hosts
        .iter()
        .filter(|entry| {
            if filter_lc.is_empty() {
                return true;
            }
            entry.host_pattern.to_ascii_lowercase().contains(&filter_lc)
                || entry.algorithm.to_ascii_lowercase().contains(&filter_lc)
                || entry.fingerprint.to_ascii_lowercase().contains(&filter_lc)
                || entry
                    .marker
                    .as_deref()
                    .is_some_and(|m| m.to_ascii_lowercase().contains(&filter_lc))
        })
        .collect();

    let mut card = col()
        .key(SETTINGS_KNOWN_HOSTS_CARD_KEY)
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(11.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(8.0)
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(format!(
                                "已知主机 (known_hosts) · {} 条",
                                ssh_key_manager.known_hosts.len()
                            ))
                            .font(TextStyle::new(12.0, 500.0))
                            .color(tokens.terminal_fg),
                        )
                        .child(
                            text("查看、筛选并按行安全清理 ~/.ssh/known_hosts 指纹，保留注释与已哈希主机记录。")
                                .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    el().role("button")
                        .label("刷新已知主机列表")
                        .h(26.0)
                        .px(10.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_refresh(app, tx);
                        })
                        .child(
                            text("刷新")
                                .font(TextStyle::new(11.0, 500.0))
                                .color(tokens.terminal_fg)
                                .single_line(),
                        ),
                ),
        )
        .child(
            row()
                .key(SETTINGS_KNOWN_HOSTS_FILTER_INPUT_KEY)
                .w_full()
                .h(28.0)
                .px(8.0)
                .gap(6.0)
                .items_center()
                .radius(6.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .child(icon(&icons::SEARCH, 11.5).color(tokens.fg_muted))
                .child(
                    el().w(0.0).grow(1.0).min_w(0.0).child(
                        TextInput::new(&ssh_key_manager.known_hosts_filter_edit)
                            .label("筛选已知主机")
                            .placeholder("按主机名、算法或指纹筛选...")
                            .plain()
                            .width(None)
                            .height(22.0)
                            .text_style(TextStyle::new(11.5, 400.0).mono().lh(16.0))
                            .on_edit(|app: &mut DesktopApp| {
                                &mut app
                                    .app_state
                                    .shell_ui
                                    .ssh_key_manager
                                    .known_hosts_filter_edit
                            })
                            .build(&tokens.kit),
                    ),
                ),
        );

    if let Some(err) = ssh_key_manager.known_hosts_error.as_deref() {
        card = card.child(
            el().key(SETTINGS_KNOWN_HOSTS_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(err)
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    } else if let Some(notice) = ssh_key_manager.known_hosts_notice.as_deref() {
        card = card.child(
            el().key(SETTINGS_KNOWN_HOSTS_NOTICE_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.ok_bg)
                .child(
                    text(notice)
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.ok_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    if filtered.is_empty() {
        let empty_msg = if ssh_key_manager.known_hosts.is_empty() {
            "当前 ~/.ssh/known_hosts 暂无记录。"
        } else {
            "未找到匹配的已知主机记录。"
        };
        card = card.child(
            el().key("settings-known-hosts-empty")
                .w_full()
                .px(10.0)
                .py(8.0)
                .radius(6.0)
                .fill(tokens.chrome_bg)
                .child(
                    text(empty_msg)
                        .font(TextStyle::new(11.0, 400.0))
                        .color(tokens.fg_muted),
                ),
        );
    } else {
        let mut list = col()
            .key("settings-known-hosts-list")
            .w_full()
            .min_w(0.0)
            .gap(5.0);
        for entry in filtered.into_iter().take(40) {
            let line_number = entry.line_number;
            let host_pattern = entry.host_pattern.clone();
            let fingerprint = entry.fingerprint.clone();
            let is_hashed = entry.is_hashed;
            let display_host = if is_hashed {
                format!("已哈希主机 (第 {line_number} 行)")
            } else {
                host_pattern.clone()
            };
            let mut title_row = row().w_full().gap(6.0).items_center().child(
                text(display_host)
                    .font(TextStyle::new(11.5, 600.0).mono())
                    .color(tokens.terminal_fg)
                    .single_line(),
            );
            if let Some(marker) = entry.marker.as_deref() {
                title_row = title_row.child(
                    el().key("marker")
                        .px(5.0)
                        .py(1.0)
                        .radius(4.0)
                        .fill(tokens.warn_bg)
                        .child(
                            text(marker)
                                .font(TextStyle::new(9.5, 600.0).mono())
                                .color(tokens.warn_fg)
                                .single_line(),
                        ),
                );
            }
            title_row = title_row.child(
                text(entry.algorithm.clone())
                    .font(TextStyle::new(10.0, 400.0).mono())
                    .color(tokens.fg_muted)
                    .single_line(),
            );
            list = list.child(
                row()
                    .key(format!("settings-known-host-row-{line_number}"))
                    .w_full()
                    .min_w(0.0)
                    .px(10.0)
                    .py(6.0)
                    .gap(8.0)
                    .radius(6.0)
                    .items_center()
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        col()
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(title_row)
                            .child(
                                text(format!("第 {line_number} 行 · {}", entry.fingerprint))
                                    .font(TextStyle::new(10.0, 400.0).mono())
                                    .color(tokens.fg_secondary)
                                    .single_line(),
                            ),
                    )
                    .child(
                        el().key(settings_known_host_delete_btn_key(line_number))
                            .role("button")
                            .label(format!("删除已知主机第 {line_number} 行"))
                            .h(24.0)
                            .px(8.0)
                            .radius(5.0)
                            .items_center()
                            .justify_center()
                            .fill(Color::srgb(0xEF4444).alpha(0.14))
                            .border(1.0, Color::srgb(0xEF4444).alpha(0.35))
                            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                on_request_delete(
                                    app,
                                    line_number,
                                    host_pattern.clone(),
                                    fingerprint.clone(),
                                    is_hashed,
                                    tx,
                                );
                            })
                            .child(
                                text("删除")
                                    .font(TextStyle::new(10.5, 600.0))
                                    .color(tokens.err_fg)
                                    .single_line(),
                            ),
                    ),
            );
        }
        card = card.child(list);
    }

    card
}

/// Builds the dedicated Encrypted Backup Export / Import modal rendered above Settings
/// (`click_outside = false`, `12px` radius, `.clip_soft(12.0)`, `Spinner` while in-flight).
pub fn build_vault_backup_modal(
    backup: &VaultBackupModalState,
    tokens: &EnvironmentTokens,
    on_pick_path: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_select_import_mode: impl Fn(&mut DesktopApp, BackupImportMode, &mut Tx) + Copy + 'static,
    on_submit: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_cancel: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let Some(kind) = backup.open_kind else {
        return;
    };
    let in_flight = backup.in_flight;
    let is_export = kind == VaultBackupModalKind::Export;
    let is_replace = !is_export && backup.import_mode == BackupImportMode::Replace;
    let modal_key = if is_export {
        VAULT_BACKUP_EXPORT_MODAL_KEY
    } else {
        VAULT_BACKUP_IMPORT_MODAL_KEY
    };
    let title = if is_export {
        "导出加密备份"
    } else {
        "从备份恢复"
    };
    let subtitle = if is_export {
        "请设置独立的备份密码（至少 6 位）并选择保存路径。恢复此备份时必须提供该密码。"
    } else {
        "请输入导出该备份时设置的密码，并选择恢复策略。"
    };

    let path_label = if is_export {
        "保存路径"
    } else {
        "备份文件"
    };
    let path_display = backup
        .path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .unwrap_or(if is_export {
            "尚未选择保存路径（点击选择）"
        } else {
            "尚未选择备份文件"
        });
    let has_path = backup.path.as_deref().is_some_and(|p| !p.trim().is_empty());

    let path_row = col()
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .child(
            text(path_label)
                .font(TextStyle::new(11.5, 500.0))
                .color(tokens.terminal_fg),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .items_center()
                .child(
                    row()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .h(30.0)
                        .px(9.0)
                        .gap(6.0)
                        .items_center()
                        .radius(6.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(icon(&icons::FILE_ARCHIVE, 12.0).color(if has_path {
                            tokens.fg_secondary
                        } else {
                            tokens.fg_muted
                        }))
                        .child(
                            text(path_display)
                                .font(TextStyle::new(11.0, 400.0).mono())
                                .color(if has_path {
                                    tokens.terminal_fg
                                } else {
                                    tokens.fg_muted
                                })
                                .truncate()
                                .grow(1.0)
                                .shrink(),
                        ),
                )
                .child(
                    el().key(VAULT_BACKUP_PATH_BTN_KEY)
                        .role("button")
                        .label(if is_export {
                            "选择保存位置"
                        } else {
                            "重新选择备份文件"
                        })
                        .disabled(in_flight)
                        .h(30.0)
                        .px(10.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .opacity(if in_flight { 0.6 } else { 1.0 })
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            if !app.app_state.shell_ui.vault_backup.in_flight {
                                on_pick_path(app, tx);
                            }
                        })
                        .child(
                            text(if is_export {
                                "选择位置..."
                            } else {
                                "重新选择"
                            })
                            .font(TextStyle::new(11.0, 500.0))
                            .color(tokens.terminal_fg)
                            .single_line(),
                        ),
                ),
        );

    let password_field = col()
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .child(
            text("备份密码")
                .font(TextStyle::new(11.5, 500.0))
                .color(tokens.terminal_fg),
        )
        .child(
            row()
                .key(VAULT_BACKUP_PASSWORD_KEY)
                .w_full()
                .h(30.0)
                .px(10.0)
                .gap(8.0)
                .items_center()
                .radius(6.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_strong)
                .child(icon(&icons::LOCK, 12.0).color(tokens.fg_muted))
                .child(
                    el().w(0.0).grow(1.0).min_w(0.0).child(
                        TextInput::new(&backup.password_edit)
                            .label("备份密码")
                            .placeholder(if is_export {
                                "输入备份密码（至少 6 位）"
                            } else {
                                "输入导出该备份时设置的密码"
                            })
                            .secure()
                            .plain()
                            .width(None)
                            .height(24.0)
                            .text_style(TextStyle::new(12.0, 400.0).mono().lh(18.0))
                            .on_edit(|app: &mut DesktopApp| {
                                &mut app.app_state.shell_ui.vault_backup.password_edit
                            })
                            .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                                app.app_state.shell_ui.vault_backup.error = None;
                            })
                            .on_key_preview(
                                move |app: &mut DesktopApp, ev: &KeyEvent, tx: &mut Tx| {
                                    if ev.key == Key::Escape {
                                        on_cancel(app, tx);
                                        return true;
                                    }
                                    false
                                },
                            )
                            .on_submit(move |app: &mut DesktopApp, tx: &mut Tx| {
                                if !is_export
                                    && app.app_state.shell_ui.vault_backup.import_mode
                                        == BackupImportMode::Merge
                                {
                                    on_submit(app, tx);
                                }
                            })
                            .build(&tokens.kit),
                    ),
                ),
        );

    let mut form_body = col()
        .w_full()
        .min_w(0.0)
        .px(20.0)
        .py(14.0)
        .gap(12.0)
        .child(
            text(subtitle)
                .font(TextStyle::new(11.5, 400.0).lh(17.0))
                .color(tokens.fg_secondary)
                .w_full()
                .wrap(),
        )
        .child(path_row)
        .child(password_field);

    if is_export {
        form_body = form_body.child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(5.0)
                .child(
                    text("确认备份密码")
                        .font(TextStyle::new(11.5, 500.0))
                        .color(tokens.terminal_fg),
                )
                .child(
                    row()
                        .key(VAULT_BACKUP_CONFIRM_PASSWORD_KEY)
                        .w_full()
                        .h(30.0)
                        .px(10.0)
                        .gap(8.0)
                        .items_center()
                        .radius(6.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_strong)
                        .child(icon(&icons::LOCK, 12.0).color(tokens.fg_muted))
                        .child(
                            el().w(0.0).grow(1.0).min_w(0.0).child(
                                TextInput::new(&backup.confirm_password_edit)
                                    .label("确认备份密码")
                                    .placeholder("再次输入备份密码以确认")
                                    .secure()
                                    .plain()
                                    .width(None)
                                    .height(24.0)
                                    .text_style(TextStyle::new(12.0, 400.0).mono().lh(18.0))
                                    .on_edit(|app: &mut DesktopApp| {
                                        &mut app
                                            .app_state
                                            .shell_ui
                                            .vault_backup
                                            .confirm_password_edit
                                    })
                                    .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                                        app.app_state.shell_ui.vault_backup.error = None;
                                    })
                                    .on_key_preview(
                                        move |app: &mut DesktopApp, ev: &KeyEvent, tx: &mut Tx| {
                                            if ev.key == Key::Escape {
                                                on_cancel(app, tx);
                                                return true;
                                            }
                                            false
                                        },
                                    )
                                    .on_submit(move |app: &mut DesktopApp, tx: &mut Tx| {
                                        on_submit(app, tx);
                                    })
                                    .build(&tokens.kit),
                            ),
                        ),
                ),
        );
    } else {
        let mode_btn =
            |mode: BackupImportMode, key: &'static str, label: &'static str, desc: &'static str| {
                let active = backup.import_mode == mode;
                let border_col = if active && mode == BackupImportMode::Replace {
                    Color::srgb(0xEF4444).alpha(0.55)
                } else if active {
                    tokens.btn_primary_bg.alpha(0.5)
                } else {
                    tokens.border_hairline
                };
                let bg_col = if active && mode == BackupImportMode::Replace {
                    tokens.err_bg
                } else if active {
                    tokens.active_bg
                } else {
                    tokens.surface_bg
                };
                row()
                    .key(key)
                    .role("radio")
                    .label(label)
                    .disabled(in_flight)
                    .w_full()
                    .min_w(0.0)
                    .px(10.0)
                    .py(8.0)
                    .gap(8.0)
                    .items_center()
                    .radius(6.0)
                    .fill(bg_col)
                    .border(1.0, border_col)
                    .hover_fill(if active { bg_col } else { tokens.hover_bg })
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        if !app.app_state.shell_ui.vault_backup.in_flight {
                            on_select_import_mode(app, mode, tx);
                        }
                    })
                    .child(
                        el().size(12.0, 12.0)
                            .radius(6.0)
                            .border(
                                1.5,
                                if active {
                                    if mode == BackupImportMode::Replace {
                                        tokens.err_fg
                                    } else {
                                        tokens.btn_primary_bg
                                    }
                                } else {
                                    tokens.fg_muted
                                },
                            )
                            .items_center()
                            .justify_center()
                            .child(if active {
                                el().size(6.0, 6.0).radius(3.0).fill(
                                    if mode == BackupImportMode::Replace {
                                        tokens.err_fg
                                    } else {
                                        tokens.btn_primary_bg
                                    },
                                )
                            } else {
                                el().size(0.0, 0.0)
                            }),
                    )
                    .child(
                        col()
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(label)
                                    .font(TextStyle::new(11.5, if active { 600.0 } else { 500.0 }))
                                    .color(if active && mode == BackupImportMode::Replace {
                                        tokens.err_fg
                                    } else {
                                        tokens.terminal_fg
                                    }),
                            )
                            .child(
                                text(desc)
                                    .font(TextStyle::new(10.5, 400.0).lh(15.0))
                                    .color(tokens.fg_muted)
                                    .w_full()
                                    .wrap(),
                            ),
                    )
            };

        form_body = form_body.child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(
                    text("恢复策略")
                        .font(TextStyle::new(11.5, 500.0))
                        .color(tokens.terminal_fg),
                )
                .child(mode_btn(
                    BackupImportMode::Merge,
                    VAULT_BACKUP_MODE_MERGE_BTN_KEY,
                    "合并新记录",
                    "保留当前凭据库中的现有记录，仅追加并合并备份中的新增主机、分组、隧道与命令片段。",
                ))
                .child(mode_btn(
                    BackupImportMode::Replace,
                    VAULT_BACKUP_MODE_REPLACE_BTN_KEY,
                    "完全替换当前凭据库",
                    "清空当前凭据库并完全替换为备份文件内容。",
                )),
        );

        if is_replace {
            form_body = form_body.child(
                row()
                    .key(VAULT_BACKUP_REPLACE_WARNING_KEY)
                    .w_full()
                    .min_w(0.0)
                    .px(10.0)
                    .py(8.0)
                    .gap(8.0)
                    .items_center()
                    .radius(6.0)
                    .fill(tokens.err_bg)
                    .border(1.0, Color::srgb(0xEF4444).alpha(0.45))
                    .child(icon(&icons::SHIELD, 14.0).color(tokens.err_fg))
                    .child(
                        col().w(0.0).grow(1.0).min_w(0.0).child(
                            text("警告：完全替换将覆盖当前凭据库中的全部主机、凭据、分组、隧道与命令片段，此操作不可撤销。建议先导出当前备份。")
                                .font(TextStyle::new(11.0, 500.0).lh(16.0))
                                .color(tokens.err_fg)
                                .w_full()
                                .wrap(),
                        ),
                    ),
            );
        }
    }

    if let Some(err) = backup.error.as_deref() {
        form_body = form_body.child(
            el().key(VAULT_BACKUP_ERROR_KEY)
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(err)
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    let submit_label = if is_export {
        "导出备份"
    } else if is_replace {
        "确认替换并恢复"
    } else {
        "开始恢复"
    };
    let loading_label = if is_export {
        "正在加密导出..."
    } else {
        "正在解密恢复..."
    };

    let (submit_bg, submit_fg, submit_border) = if is_replace {
        (
            Color::srgb(0xEF4444).alpha(0.18),
            tokens.err_fg,
            Some(Color::srgb(0xEF4444).alpha(0.45)),
        )
    } else {
        (tokens.btn_primary_bg, tokens.btn_primary_fg, None)
    };

    let mut submit_btn = el()
        .key(VAULT_BACKUP_SUBMIT_BTN_KEY)
        .role("button")
        .label(submit_label)
        .disabled(in_flight)
        .h(30.0)
        .px(14.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(submit_bg)
        .opacity(if in_flight { 0.78 } else { 1.0 });
    if let Some(border_col) = submit_border {
        submit_btn = submit_btn.border(1.0, border_col);
    }
    if in_flight {
        submit_btn = submit_btn.child(
            row()
                .gap(7.0)
                .items_center()
                .justify_center()
                .child(
                    el().key(VAULT_BACKUP_SPINNER_KEY).child(
                        Spinner::new()
                            .size(12.0)
                            .color(submit_fg)
                            .build(&tokens.kit),
                    ),
                )
                .child(
                    text(loading_label)
                        .font(TextStyle::new(11.5, 600.0))
                        .color(submit_fg)
                        .single_line(),
                ),
        );
    } else {
        submit_btn = submit_btn
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                on_submit(app, tx);
            })
            .child(
                text(submit_label)
                    .font(TextStyle::new(11.5, 600.0))
                    .color(submit_fg)
                    .single_line(),
            );
    }

    let body_scroll = col()
        .key("vard-vault-backup-body-scroll")
        .w_full()
        .shrink()
        .min_h(0.0)
        .min_w(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(form_body);

    let card = col()
        .key(modal_key)
        .w_full()
        .max_w(460.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(
            row()
                .w_full()
                .px(20.0)
                .py(13.0)
                .gap(8.0)
                .items_center()
                .child(icon(&icons::FILE_ARCHIVE, 14.0).color(tokens.fg_secondary))
                .child(
                    text(title)
                        .font(TextStyle::new(13.5, 600.0))
                        .color(tokens.terminal_fg),
                )
                .child(spacer())
                .child(
                    el().role("button")
                        .label("关闭备份窗口")
                        .disabled(in_flight)
                        .size(24.0, 24.0)
                        .radius(4.0)
                        .items_center()
                        .justify_center()
                        .hover_fill(tokens.hover_bg)
                        .opacity(if in_flight { 0.45 } else { 1.0 })
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            if !app.app_state.shell_ui.vault_backup.in_flight {
                                on_cancel(app, tx);
                            }
                        })
                        .child(icon(&icons::CLOSE, 12.0).color(tokens.fg_muted)),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(body_scroll)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .px(20.0)
                .py(11.0)
                .gap(8.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(spacer())
                .child(
                    el().key(VAULT_BACKUP_CANCEL_BTN_KEY)
                        .role("button")
                        .label("取消")
                        .disabled(in_flight)
                        .h(30.0)
                        .px(12.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.hover_bg)
                        .border(1.0, tokens.border_hairline)
                        .opacity(if in_flight { 0.55 } else { 1.0 })
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            if !app.app_state.shell_ui.vault_backup.in_flight {
                                on_cancel(app, tx);
                            }
                        })
                        .child(
                            text("取消")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                )
                .child(submit_btn),
        );

    push_centered_modal_opts(
        "vard-vault-backup",
        card,
        tokens,
        false,
        on_cancel,
        overlays,
    );
}

#[derive(Clone, Copy)]
struct PluginTabCallbacks {
    on_command: fn(&mut DesktopApp, AppCommand, &mut Tx),
    on_install_archive: fn(&mut DesktopApp, &mut Tx),
    on_install_folder: fn(&mut DesktopApp, &mut Tx),
    on_open_trust_dialog: fn(&mut DesktopApp, PluginTrustDialogState, &mut Tx),
    on_request_uninstall: fn(&mut DesktopApp, String, String, String, &mut Tx),
}

fn build_plugins_settings_tab(
    plugin_settings: &PluginSettings,
    plugin_status: &PluginRuntimeStatusProjection,
    plugin_ui: &PluginSettingsFormState,
    prod_auto_record_sessions: bool,
    prod_read_only_default: bool,
    tokens: &EnvironmentTokens,
    callbacks: PluginTabCallbacks,
) -> El {
    let on_plugin_command = callbacks.on_command;
    let mut tab_col = col()
        .key("settings-tab-body-plugins")
        .w_full()
        .min_w(0.0)
        .gap(12.0);

    // ---- Section 1: Built-in Security & Enhancement Plugins ----
    let mut builtin_section = col()
        .key(SETTINGS_PLUGIN_BUILTIN_SECTION_KEY)
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .items_center()
                .child(
                    text("内置安全与增强插件")
                        .font(TextStyle::new(11.5, 600.0))
                        .color(tokens.fg_secondary),
                )
                .child(
                    el().px(6.0)
                        .py(1.5)
                        .radius(4.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text("3 个内置")
                                .font(TextStyle::new(9.5, 600.0))
                                .color(tokens.fg_muted),
                        ),
                ),
        );

    // ---- 1. Danger Guard card ----
    let dg_enabled = plugin_settings.danger_guard_enabled;
    let built_in_dg = plugin_runtime::built_in_danger_guard_rules();
    let custom_dg_count = plugin_settings.custom_danger_rules.len();
    let mut dg_card = col()
        .key("settings-plugin-card-danger-guard")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(plugin_card_header(
            PluginCardSpec {
                name: "danger-guard",
                desc: "高危命令拦截：回车、粘贴与多窗格广播发送前弹窗二次确认",
                toggle_key: SETTINGS_PLUGIN_DANGER_TOGGLE_KEY,
                toggle_label: "切换 danger-guard 插件",
                kind: PluginKind::DangerGuard,
                enabled: dg_enabled,
            },
            tokens,
            on_plugin_command,
        ))
        .child(
            row()
                .key("settings-plugin-danger-floor-note")
                .w_full()
                .min_w(0.0)
                .px(9.0)
                .py(6.0)
                .gap(6.0)
                .radius(6.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(icon(&icons::SHIELD, 12.0).color(tokens.fg_secondary))
                .child(
                    col().w(0.0).grow(1.0).min_w(0.0).child(
                        text("安全底线保护：外部扩展插件仅可追加拦截或提高风险级别，无法绕过或削弱内置高危拦截。")
                            .font(TextStyle::new(10.5, 400.0).lh(15.0))
                            .color(tokens.fg_muted)
                            .w_full()
                            .wrap(),
                    ),
                ),
        );

    if !dg_enabled {
        dg_card = dg_card.child(
            el().key(SETTINGS_PLUGIN_DANGER_DISABLED_WARNING_KEY)
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.warn_bg)
                .child(
                    text("高危命令拦截已关闭：终端回车、粘贴与多窗格广播将不再弹出二次确认，请谨慎操作生产环境。")
                        .font(TextStyle::new(11.0, 500.0).lh(16.0))
                        .color(tokens.warn_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    dg_card = dg_card.child(collapsible_rules_toggle(
        SETTINGS_PLUGIN_DANGER_EXPAND_KEY,
        &format!(
            "规则列表（内置 {} 条 · 自定义 {} 条）",
            built_in_dg.len(),
            custom_dg_count
        ),
        plugin_ui.danger_rules_expanded,
        tokens,
        |app: &mut DesktopApp, _tx: &mut Tx| {
            app.app_state
                .shell_ui
                .plugin_settings_ui
                .danger_rules_expanded = !app
                .app_state
                .shell_ui
                .plugin_settings_ui
                .danger_rules_expanded;
        },
    ));

    if plugin_ui.danger_rules_expanded {
        let mut rules_panel = col()
            .key(SETTINGS_PLUGIN_DANGER_RULES_KEY)
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .pt(4.0);

        if !plugin_settings.custom_danger_rules.is_empty() {
            let mut custom_col = col()
                .key("settings-plugin-danger-custom-list")
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text("自定义正则规则")
                        .font(TextStyle::new(10.5, 600.0))
                        .color(tokens.fg_secondary),
                );
            for rule in &plugin_settings.custom_danger_rules {
                let rule_id = rule.id.clone();
                let desc = if rule.reason.is_empty() {
                    "自定义高危命令拦截规则".to_owned()
                } else {
                    rule.reason.clone()
                };
                custom_col = custom_col.child(
                    row()
                        .key(format!("settings-plugin-danger-rule-{}", rule.id))
                        .w_full()
                        .min_w(0.0)
                        .px(8.0)
                        .py(6.0)
                        .gap(8.0)
                        .radius(6.0)
                        .items_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            col()
                                .w(0.0)
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(2.0)
                                .child(
                                    row()
                                        .w_full()
                                        .min_w(0.0)
                                        .gap(6.0)
                                        .items_center()
                                        .child(
                                            text(rule.pattern.clone())
                                                .font(TextStyle::new(11.0, 500.0).mono())
                                                .color(tokens.terminal_fg)
                                                .truncate()
                                                .shrink(),
                                        )
                                        .child(
                                            el().px(5.0)
                                                .py(1.5)
                                                .radius(3.0)
                                                .fill(tokens.err_bg)
                                                .child(
                                                    text(rule.severity.badge_label())
                                                        .font(TextStyle::new(9.0, 700.0).mono())
                                                        .color(tokens.err_fg),
                                                ),
                                        ),
                                )
                                .child(
                                    text(desc)
                                        .font(TextStyle::new(10.5, 400.0).lh(14.0))
                                        .color(tokens.fg_muted)
                                        .w_full()
                                        .wrap(),
                                ),
                        )
                        .child(
                            el().key(format!("settings-plugin-danger-remove-{}", rule.id))
                                .role("button")
                                .label(format!("删除规则 {}", rule.pattern))
                                .h(22.0)
                                .px(8.0)
                                .radius(4.0)
                                .items_center()
                                .justify_center()
                                .fill(tokens.surface_bg)
                                .border(1.0, tokens.border_strong)
                                .hover_fill(tokens.err_bg)
                                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                    on_plugin_command(
                                        app,
                                        AppCommand::RemoveCustomDangerRule {
                                            rule_id: rule_id.clone(),
                                        },
                                        tx,
                                    );
                                })
                                .child(
                                    text("删除")
                                        .font(TextStyle::new(10.5, 500.0))
                                        .color(tokens.err_fg)
                                        .single_line(),
                                ),
                        ),
                );
            }
            rules_panel = rules_panel.child(custom_col);
        }

        let severity_row = row()
            .key("settings-plugin-danger-severity-row")
            .w_full()
            .gap(6.0)
            .items_center()
            .child(
                text("风险级别")
                    .font(TextStyle::new(10.5, 500.0))
                    .color(tokens.fg_muted),
            )
            .child(severity_chip(
                DangerSeverity::Medium,
                "中",
                plugin_ui.danger_severity == DangerSeverity::Medium,
                tokens,
            ))
            .child(severity_chip(
                DangerSeverity::High,
                "高",
                plugin_ui.danger_severity == DangerSeverity::High,
                tokens,
            ))
            .child(severity_chip(
                DangerSeverity::Critical,
                "严重",
                plugin_ui.danger_severity == DangerSeverity::Critical,
                tokens,
            ));

        let pattern_input = row()
            .key(SETTINGS_PLUGIN_DANGER_PATTERN_INPUT_KEY)
            .w_full()
            .h(28.0)
            .px(8.0)
            .items_center()
            .radius(5.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_strong)
            .child(
                el().w(0.0).grow(1.0).min_w(0.0).child(
                    TextInput::new(&plugin_ui.danger_pattern_edit)
                        .label("自定义正则表达式")
                        .placeholder("自定义正则表达式，例如：\\btruncate\\s+table\\b")
                        .plain()
                        .width(None)
                        .height(22.0)
                        .text_style(TextStyle::new(11.5, 400.0).mono().lh(17.0))
                        .on_edit(|app: &mut DesktopApp| {
                            &mut app
                                .app_state
                                .shell_ui
                                .plugin_settings_ui
                                .danger_pattern_edit
                        })
                        .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                            app.app_state.shell_ui.plugin_settings_ui.danger_error = None;
                        })
                        .on_submit(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let ui = &app.app_state.shell_ui.plugin_settings_ui;
                            let cmd = AppCommand::AddCustomDangerRule {
                                pattern: ui.danger_pattern_edit.text.clone(),
                                severity: ui.danger_severity,
                                reason: ui.danger_reason_edit.text.clone(),
                            };
                            on_plugin_command(app, cmd, tx);
                        })
                        .build(&tokens.kit),
                ),
            );

        let reason_input = row()
            .key(SETTINGS_PLUGIN_DANGER_REASON_INPUT_KEY)
            .w_full()
            .h(28.0)
            .px(8.0)
            .items_center()
            .radius(5.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_strong)
            .child(
                el().w(0.0).grow(1.0).min_w(0.0).child(
                    TextInput::new(&plugin_ui.danger_reason_edit)
                        .label("拦截说明")
                        .placeholder("拦截说明（可选）")
                        .plain()
                        .width(None)
                        .height(22.0)
                        .text_style(TextStyle::new(11.5, 400.0).lh(17.0))
                        .on_edit(|app: &mut DesktopApp| {
                            &mut app.app_state.shell_ui.plugin_settings_ui.danger_reason_edit
                        })
                        .on_submit(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let ui = &app.app_state.shell_ui.plugin_settings_ui;
                            let cmd = AppCommand::AddCustomDangerRule {
                                pattern: ui.danger_pattern_edit.text.clone(),
                                severity: ui.danger_severity,
                                reason: ui.danger_reason_edit.text.clone(),
                            };
                            on_plugin_command(app, cmd, tx);
                        })
                        .build(&tokens.kit),
                ),
            );

        let add_dg_form = col()
            .key("settings-plugin-danger-add-form")
            .w_full()
            .min_w(0.0)
            .px(8.0)
            .py(8.0)
            .gap(6.0)
            .radius(6.0)
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .child(
                text("新增自定义拦截规则")
                    .font(TextStyle::new(10.5, 600.0))
                    .color(tokens.fg_secondary),
            )
            .child(pattern_input)
            .child(reason_input)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .items_center()
                    .child(col().w(0.0).grow(1.0).min_w(0.0).child(severity_row))
                    .child(
                        el().key(SETTINGS_DANGER_ADD_BTN_KEY)
                            .role("button")
                            .label("添加高危拦截规则")
                            .h(26.0)
                            .px(10.0)
                            .radius(5.0)
                            .items_center()
                            .justify_center()
                            .fill(tokens.btn_primary_bg)
                            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                let ui = &app.app_state.shell_ui.plugin_settings_ui;
                                let cmd = AppCommand::AddCustomDangerRule {
                                    pattern: ui.danger_pattern_edit.text.clone(),
                                    severity: ui.danger_severity,
                                    reason: ui.danger_reason_edit.text.clone(),
                                };
                                on_plugin_command(app, cmd, tx);
                            })
                            .child(
                                text("添加规则")
                                    .font(TextStyle::new(11.0, 600.0))
                                    .color(tokens.btn_primary_fg)
                                    .single_line(),
                            ),
                    ),
            );

        rules_panel = rules_panel.child(add_dg_form);
        if let Some(err) = plugin_ui.danger_error.as_deref() {
            rules_panel = rules_panel.child(
                el().key(SETTINGS_DANGER_ERROR_KEY)
                    .w_full()
                    .px(10.0)
                    .py(6.0)
                    .radius(6.0)
                    .fill(tokens.err_bg)
                    .child(
                        text(err)
                            .font(TextStyle::new(11.0, 500.0).lh(15.0))
                            .color(tokens.err_fg)
                            .w_full()
                            .wrap(),
                    ),
            );
        }
        rules_panel = rules_panel.child(built_in_rules_list("danger", built_in_dg, tokens));
        dg_card = dg_card.child(rules_panel);
    }

    builtin_section = builtin_section.child(dg_card);

    // ---- 2. Log Highlighter card ----
    let lh_enabled = plugin_settings.log_highlighter_enabled;
    let built_in_lh = plugin_runtime::built_in_log_highlighter_rules();
    let custom_lh_count = plugin_settings.custom_log_highlight_rules.len();
    let mut lh_card = col()
        .key("settings-plugin-card-log-highlighter")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(plugin_card_header(
            PluginCardSpec {
                name: "log-highlighter",
                desc: "终端日志关键字、报错、IP 与状态码增量着色",
                toggle_key: SETTINGS_PLUGIN_LOG_TOGGLE_KEY,
                toggle_label: "切换 log-highlighter 插件",
                kind: PluginKind::LogHighlighter,
                enabled: lh_enabled,
            },
            tokens,
            on_plugin_command,
        ))
        .child(collapsible_rules_toggle(
            SETTINGS_PLUGIN_LOG_EXPAND_KEY,
            &format!(
                "高亮规则（内置 {} 条 · 自定义 {} 条）",
                built_in_lh.len(),
                custom_lh_count
            ),
            plugin_ui.log_rules_expanded,
            tokens,
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.plugin_settings_ui.log_rules_expanded =
                    !app.app_state.shell_ui.plugin_settings_ui.log_rules_expanded;
            },
        ));

    if plugin_ui.log_rules_expanded {
        let mut rules_panel = col()
            .key(SETTINGS_PLUGIN_LOG_RULES_KEY)
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .pt(4.0);

        if !plugin_settings.custom_log_highlight_rules.is_empty() {
            let mut custom_col = col()
                .key("settings-plugin-log-custom-list")
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text("自定义关键字规则")
                        .font(TextStyle::new(10.5, 600.0))
                        .color(tokens.fg_secondary),
                );
            for rule in &plugin_settings.custom_log_highlight_rules {
                let rule_id = rule.id.clone();
                let (r, g, b) = rule.color.swatch_rgb();
                let swatch = Color::srgb_u8(r, g, b);
                let case_label = if rule.case_sensitive {
                    "区分大小写"
                } else {
                    "忽略大小写"
                };
                custom_col = custom_col.child(
                    row()
                        .key(format!("settings-plugin-log-rule-{}", rule.id))
                        .w_full()
                        .min_w(0.0)
                        .px(8.0)
                        .py(6.0)
                        .gap(8.0)
                        .radius(6.0)
                        .items_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(el().size(10.0, 10.0).radius(3.0).fill(swatch))
                        .child(
                            col()
                                .w(0.0)
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(1.0)
                                .child(
                                    text(rule.keyword.clone())
                                        .font(TextStyle::new(11.0, 500.0).mono())
                                        .color(tokens.terminal_fg)
                                        .truncate(),
                                )
                                .child(
                                    text(format!("{} · {}", rule.color.label_zh(), case_label))
                                        .font(TextStyle::new(10.0, 400.0))
                                        .color(tokens.fg_muted),
                                ),
                        )
                        .child(
                            el().key(format!("settings-plugin-log-remove-{}", rule.id))
                                .role("button")
                                .label(format!("删除高亮关键字 {}", rule.keyword))
                                .h(22.0)
                                .px(8.0)
                                .radius(4.0)
                                .items_center()
                                .justify_center()
                                .fill(tokens.surface_bg)
                                .border(1.0, tokens.border_strong)
                                .hover_fill(tokens.err_bg)
                                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                    on_plugin_command(
                                        app,
                                        AppCommand::RemoveCustomLogHighlightRule {
                                            rule_id: rule_id.clone(),
                                        },
                                        tx,
                                    );
                                })
                                .child(
                                    text("删除")
                                        .font(TextStyle::new(10.5, 500.0))
                                        .color(tokens.err_fg)
                                        .single_line(),
                                ),
                        ),
                );
            }
            rules_panel = rules_panel.child(custom_col);
        }

        let mut color_row = row()
            .key("settings-plugin-log-color-row")
            .w_full()
            .gap(5.0)
            .items_center()
            .child(
                text("着色")
                    .font(TextStyle::new(10.5, 500.0))
                    .color(tokens.fg_muted),
            );
        for preset in HighlightColorPreset::ALL {
            let active = plugin_ui.log_color == preset;
            let (r, g, b) = preset.swatch_rgb();
            color_row = color_row.child(
                el().key(format!("settings-plugin-log-color-{}", preset.key_suffix()))
                    .role("button")
                    .label(format!("高亮颜色 {}", preset.label_zh()))
                    .h(22.0)
                    .px(6.0)
                    .radius(4.0)
                    .items_center()
                    .justify_center()
                    .fill(if active {
                        tokens.active_bg
                    } else {
                        tokens.surface_bg
                    })
                    .border(
                        1.0,
                        if active {
                            tokens.btn_primary_bg
                        } else {
                            tokens.border_hairline
                        },
                    )
                    .on_press(move |app: &mut DesktopApp, _tx: &mut Tx| {
                        app.app_state.shell_ui.plugin_settings_ui.log_color = preset;
                    })
                    .child(
                        row()
                            .gap(4.0)
                            .items_center()
                            .child(
                                el().size(8.0, 8.0)
                                    .radius(2.0)
                                    .fill(Color::srgb_u8(r, g, b)),
                            )
                            .child(
                                text(preset.label_zh())
                                    .font(TextStyle::new(10.0, 500.0))
                                    .color(tokens.terminal_fg)
                                    .single_line(),
                            ),
                    ),
            );
        }

        let kw_input = row()
            .key(SETTINGS_PLUGIN_LOG_KEYWORD_INPUT_KEY)
            .w_full()
            .h(28.0)
            .px(8.0)
            .items_center()
            .radius(5.0)
            .fill(tokens.surface_bg)
            .border(1.0, tokens.border_strong)
            .child(
                el().w(0.0).grow(1.0).min_w(0.0).child(
                    TextInput::new(&plugin_ui.log_keyword_edit)
                        .label("自定义高亮关键字")
                        .placeholder("自定义关键字，例如：OOMKilled / SLOW_QUERY")
                        .plain()
                        .width(None)
                        .height(22.0)
                        .text_style(TextStyle::new(11.5, 400.0).mono().lh(17.0))
                        .on_edit(|app: &mut DesktopApp| {
                            &mut app.app_state.shell_ui.plugin_settings_ui.log_keyword_edit
                        })
                        .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                            app.app_state.shell_ui.plugin_settings_ui.log_error = None;
                        })
                        .on_submit(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let ui = &app.app_state.shell_ui.plugin_settings_ui;
                            let cmd = AppCommand::AddCustomLogHighlightRule {
                                keyword: ui.log_keyword_edit.text.clone(),
                                color: ui.log_color,
                                case_sensitive: ui.log_case_sensitive,
                            };
                            on_plugin_command(app, cmd, tx);
                        })
                        .build(&tokens.kit),
                ),
            );

        let case_sensitive = plugin_ui.log_case_sensitive;
        let case_switch = app_kit::square_switch(case_sensitive, tokens)
            .key(SETTINGS_PLUGIN_LOG_CASE_TOGGLE_KEY)
            .label("区分大小写")
            .hide_label()
            .on_toggle_tx(move |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state.shell_ui.plugin_settings_ui.log_case_sensitive = !case_sensitive;
            })
            .build(&tokens.kit);

        let add_lh_form = col()
            .key("settings-plugin-log-add-form")
            .w_full()
            .min_w(0.0)
            .px(8.0)
            .py(8.0)
            .gap(6.0)
            .radius(6.0)
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .child(
                text("新增自定义高亮关键字")
                    .font(TextStyle::new(10.5, 600.0))
                    .color(tokens.fg_secondary),
            )
            .child(kw_input)
            .child(color_row)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .items_center()
                    .child(case_switch)
                    .child(
                        text("区分大小写")
                            .font(TextStyle::new(10.5, 400.0))
                            .color(tokens.fg_secondary),
                    )
                    .child(spacer())
                    .child(
                        el().key(SETTINGS_LOG_ADD_BTN_KEY)
                            .role("button")
                            .label("添加高亮关键字规则")
                            .h(26.0)
                            .px(10.0)
                            .radius(5.0)
                            .items_center()
                            .justify_center()
                            .fill(tokens.btn_primary_bg)
                            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                let ui = &app.app_state.shell_ui.plugin_settings_ui;
                                let cmd = AppCommand::AddCustomLogHighlightRule {
                                    keyword: ui.log_keyword_edit.text.clone(),
                                    color: ui.log_color,
                                    case_sensitive: ui.log_case_sensitive,
                                };
                                on_plugin_command(app, cmd, tx);
                            })
                            .child(
                                text("添加规则")
                                    .font(TextStyle::new(11.0, 600.0))
                                    .color(tokens.btn_primary_fg)
                                    .single_line(),
                            ),
                    ),
            );

        rules_panel = rules_panel.child(add_lh_form);
        if let Some(err) = plugin_ui.log_error.as_deref() {
            rules_panel = rules_panel.child(
                el().key(SETTINGS_LOG_ERROR_KEY)
                    .w_full()
                    .px(10.0)
                    .py(6.0)
                    .radius(6.0)
                    .fill(tokens.err_bg)
                    .child(
                        text(err)
                            .font(TextStyle::new(11.0, 500.0).lh(15.0))
                            .color(tokens.err_fg)
                            .w_full()
                            .wrap(),
                    ),
            );
        }
        rules_panel = rules_panel.child(built_in_rules_list("log", built_in_lh, tokens));
        lh_card = lh_card.child(rules_panel);
    }

    builtin_section = builtin_section.child(lh_card);

    // ---- 3. Auto-Expect card ----
    let ae_enabled = plugin_settings.auto_expect_enabled;
    let built_in_ae = plugin_runtime::built_in_auto_expect_rules();
    let mut ae_card = col()
        .key("settings-plugin-card-auto-expect")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(plugin_card_header(
            PluginCardSpec {
                name: "auto-expect",
                desc: "堡垒机二次验证与交互菜单受控自动应答（受速率限制保护）",
                toggle_key: SETTINGS_PLUGIN_AUTO_EXPECT_TOGGLE_KEY,
                toggle_label: "切换 auto-expect 插件",
                kind: PluginKind::AutoExpect,
                enabled: ae_enabled,
            },
            tokens,
            on_plugin_command,
        ))
        .child(collapsible_rules_toggle(
            SETTINGS_PLUGIN_AUTO_EXPECT_RULES_TOGGLE_KEY,
            &format!("内置规则（{} 条）", built_in_ae.len()),
            plugin_ui.auto_expect_rules_expanded,
            tokens,
            |app: &mut DesktopApp, _tx: &mut Tx| {
                app.app_state
                    .shell_ui
                    .plugin_settings_ui
                    .auto_expect_rules_expanded = !app
                    .app_state
                    .shell_ui
                    .plugin_settings_ui
                    .auto_expect_rules_expanded;
            },
        ));
    if plugin_ui.auto_expect_rules_expanded {
        ae_card = ae_card.child(built_in_rules_list("auto-expect", built_in_ae, tokens));
    }
    builtin_section = builtin_section.child(ae_card);
    tab_col = tab_col.child(builtin_section);

    // ---- Section 2: Installed External Plugins (~/.vard/plugins/) ----
    tab_col = tab_col.child(build_external_plugins_section(
        plugin_settings,
        plugin_status,
        plugin_ui,
        tokens,
        callbacks,
    ));

    // ---- Section 3: Plugin source & hot-reload status card ----
    let (source_badge, source_bg, source_fg, source_desc) = if let Some(dir) =
        plugin_status.plugins_dir.as_ref()
    {
        let dir_str = dir.display().to_string();
        if plugin_status.hot_reload_active {
            (
                "热重载已开启",
                tokens.ok_bg,
                tokens.ok_fg,
                format!("本地插件目录：{dir_str}（已自动监听变更，支持手动触发重载）"),
            )
        } else {
            (
                "本地插件目录",
                tokens.warn_bg,
                tokens.warn_fg,
                format!("本地插件目录：{dir_str}（可点击右侧按钮手动重新加载脚本）"),
            )
        }
    } else {
        (
                "内置规则",
                tokens.chrome_bg,
                tokens.fg_secondary,
                "当前运行编译内置插件（默认安全模式）。如需本地热重载，请使用 --plugin-hot 或 --plugins-dir 启动。".to_owned(),
            )
    };

    let reload_meta = if plugin_status.reload_generation > 0 {
        if let Some(secs) = plugin_status.last_reload_epoch_secs {
            format!(
                "已成功重载 {} 次 · 最近重载 {}",
                plugin_status.reload_generation,
                format_utc_hms(secs)
            )
        } else {
            format!("已成功重载 {} 次", plugin_status.reload_generation)
        }
    } else if plugin_status.plugins_dir.is_some() {
        "尚未触发热重载".to_owned()
    } else {
        "无需重载".to_owned()
    };

    let mut reload_header = row().w_full().min_w(0.0).gap(8.0).items_center().child(
        col()
            .w(0.0)
            .grow(1.0)
            .min_w(0.0)
            .gap(3.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .items_center()
                    .child(
                        text("插件来源与热重载")
                            .font(TextStyle::new(12.0, 500.0))
                            .color(tokens.terminal_fg),
                    )
                    .child(
                        el().px(6.0).py(1.5).radius(4.0).fill(source_bg).child(
                            text(source_badge)
                                .font(TextStyle::new(9.5, 600.0))
                                .color(source_fg),
                        ),
                    ),
            )
            .child(
                text(source_desc)
                    .font(TextStyle::new(11.0, 400.0).lh(16.0))
                    .color(tokens.fg_muted)
                    .w_full()
                    .wrap(),
            )
            .child(
                text(reload_meta)
                    .key("settings-plugin-reload-meta")
                    .font(TextStyle::new(10.5, 500.0).mono())
                    .color(tokens.fg_secondary),
            ),
    );

    if plugin_status.plugins_dir.is_some() {
        reload_header = reload_header.child(
            el().key(SETTINGS_PLUGIN_RELOAD_BTN_KEY)
                .role("button")
                .label("重新加载插件")
                .h(28.0)
                .px(10.0)
                .radius(6.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_plugin_command(app, AppCommand::TriggerPluginReload, tx);
                })
                .child(
                    text("重新加载插件")
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        );
    }

    let mut reload_card = col()
        .key(SETTINGS_PLUGIN_RELOAD_CARD_KEY)
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(reload_header);

    if let Some(err) = plugin_status.last_reload_error.as_deref() {
        let localized = crate::plugin_installer::format_plugin_error_zh(err);
        reload_card = reload_card.child(
            el().key(SETTINGS_PLUGIN_RELOAD_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(format!("最近重载失败（已保留旧版规则）：{localized}"))
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    } else if let Some(notice) = plugin_ui.reload_notice.as_deref() {
        reload_card = reload_card.child(
            el().key(SETTINGS_PLUGIN_RELOAD_NOTICE_KEY)
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.ok_bg)
                .child(
                    text(notice)
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.ok_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    let mut recording_card = col()
        .key(SETTINGS_RECORDING_CARD_KEY)
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(10.0)
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("prod 环境自动记录")
                                .font(TextStyle::new(12.0, 600.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("默认仅通过窗格标题栏或右键菜单手动开始/停止 .cast 会话录制；启用后，新打开的生产环境窗格将自动后台写入 asciinema v2 录像。")
                                .font(TextStyle::new(11.0, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(prod_auto_record_sessions, tokens)
                        .key(SETTINGS_PROD_AUTO_RECORD_TOGGLE_KEY)
                        .label("prod 环境自动记录")
                        .hide_label()
                        .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let next = !app.host.prod_auto_record_sessions();
                            on_plugin_command(
                                app,
                                AppCommand::SetProdAutoRecordSessions { enabled: next },
                                tx,
                            );
                        })
                        .build(&tokens.kit),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    row()
                        .key(SETTINGS_SESSION_LOG_DIR_INPUT_KEY)
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .h(28.0)
                        .px(8.0)
                        .items_center()
                        .radius(6.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .child(
                            el().w(0.0).grow(1.0).min_w(0.0).child(
                                TextInput::new(&plugin_ui.session_log_dir_edit)
                                    .label("录像输出目录")
                                    .placeholder("录像目录（默认 ~/.vard/recordings）")
                                    .plain()
                                    .width(None)
                                    .height(22.0)
                                    .text_style(TextStyle::new(11.5, 400.0).mono().lh(16.0))
                                    .on_edit(|app: &mut DesktopApp| {
                                        &mut app
                                            .app_state
                                            .shell_ui
                                            .plugin_settings_ui
                                            .session_log_dir_edit
                                    })
                                    .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
                                        app.app_state.shell_ui.plugin_settings_ui.recording_notice =
                                            None;
                                    })
                                    .build(&tokens.kit),
                            ),
                        ),
                )
                .child(
                    el().key(SETTINGS_SESSION_LOG_DIR_SAVE_BTN_KEY)
                        .role("button")
                        .label("保存录像目录")
                        .h(28.0)
                        .px(10.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let dir = app
                                .app_state
                                .shell_ui
                                .plugin_settings_ui
                                .session_log_dir_edit
                                .text
                                .trim()
                                .to_owned();
                            let opt = (!dir.is_empty()).then_some(dir);
                            on_plugin_command(app, AppCommand::SetSessionLogDir { dir: opt }, tx);
                            app.app_state.shell_ui.plugin_settings_ui.recording_notice =
                                Some("已保存会话录像目录设置。".to_owned());
                        })
                        .child(
                            text("保存目录")
                                .font(TextStyle::new(11.0, 500.0))
                                .color(tokens.terminal_fg)
                                .single_line(),
                        ),
                ),
        );

    if let Some(notice) = plugin_ui.recording_notice.as_deref() {
        recording_card = recording_card.child(
            el().key("settings-session-recording-notice")
                .w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.ok_bg)
                .child(
                    text(notice)
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.ok_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    let prod_readonly_card = col()
        .key(SETTINGS_PROD_READONLY_CARD_KEY)
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(10.0)
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("prod 环境窗格默认只读")
                                .font(TextStyle::new(12.0, 600.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("开启后，新打开的生产环境窗格默认进入只读锁定，阻止键盘输入、粘贴与命令片段广播写入；仍可查看回滚输出、复制文本、查看监控与只读浏览 SFTP，并可在窗格标题栏或右键菜单中临时解锁 10 分钟。")
                                .font(TextStyle::new(11.0, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(prod_read_only_default, tokens)
                        .key(SETTINGS_PROD_READONLY_DEFAULT_TOGGLE_KEY)
                        .label("prod 环境窗格默认只读")
                        .hide_label()
                        .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let next = !app.host.prod_read_only_default();
                            on_plugin_command(
                                app,
                                AppCommand::SetProdReadOnlyDefault { enabled: next },
                                tx,
                            );
                        })
                        .build(&tokens.kit),
                ),
        );

    tab_col
        .child(reload_card)
        .child(recording_card)
        .child(prod_readonly_card)
}

fn build_external_plugins_section(
    plugin_settings: &PluginSettings,
    plugin_status: &PluginRuntimeStatusProjection,
    plugin_ui: &PluginSettingsFormState,
    tokens: &EnvironmentTokens,
    callbacks: PluginTabCallbacks,
) -> El {
    let official_plugins = plugin_status.official_plugins.as_slice();
    let external_plugins: Vec<&DiscoveredPluginSummary> = plugin_status
        .discovered_plugins
        .iter()
        .filter(|p| p.trust_state != PluginTrustState::BuiltIn)
        .collect();
    let user_dir_label = plugin_status
        .user_plugins_dir
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "~/.vard/plugins".to_owned());
    let has_host_providers = !plugin_status.host_providers.is_empty()
        || external_plugins
            .iter()
            .copied()
            .chain(official_plugins.iter())
            .any(|p| {
                p.trust_state == PluginTrustState::Trusted
                    && p.enabled
                    && p.capabilities.contains(&PluginCapability::HostProvider)
            });
    let busy = plugin_ui.install_in_flight || plugin_ui.uninstall_in_flight;

    let mut section = col()
        .key(SETTINGS_PLUGIN_EXTERNAL_SECTION_KEY)
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .items_center()
                        .child(
                            text("已安装扩展插件")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.fg_secondary),
                        )
                        .child(
                            el().px(6.0)
                                .py(1.5)
                                .radius(4.0)
                                .fill(tokens.chrome_bg)
                                .border(1.0, tokens.border_hairline)
                                .child(
                                    text(format!("{} 个扩展", external_plugins.len()))
                                        .font(TextStyle::new(9.5, 600.0))
                                        .color(tokens.fg_muted),
                                ),
                        )
                        .child(spacer())
                        .child(
                            text(user_dir_label)
                                .font(TextStyle::new(10.0, 400.0).mono())
                                .color(tokens.fg_muted)
                                .truncate()
                                .shrink(),
                        ),
                )
                .child(
                    row()
                        .key("settings-plugin-external-toolbar")
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .items_center()
                        .child(
                            el().key(SETTINGS_PLUGIN_INSTALL_BTN_KEY)
                                .role("button")
                                .label("安装本地插件")
                                .disabled(busy)
                                .h(26.0)
                                .px(10.0)
                                .radius(5.0)
                                .items_center()
                                .justify_center()
                                .fill(tokens.btn_primary_bg)
                                .opacity(if busy { 0.55 } else { 1.0 })
                                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                    (callbacks.on_install_archive)(app, tx);
                                })
                                .child(
                                    text("安装本地插件")
                                        .font(TextStyle::new(11.0, 600.0))
                                        .color(tokens.btn_primary_fg)
                                        .single_line(),
                                ),
                        )
                        .child(
                            el().key(SETTINGS_PLUGIN_INSTALL_FOLDER_BTN_KEY)
                                .role("button")
                                .label("选择插件目录")
                                .disabled(busy)
                                .h(26.0)
                                .px(9.0)
                                .radius(5.0)
                                .items_center()
                                .justify_center()
                                .fill(tokens.chrome_bg)
                                .border(1.0, tokens.border_strong)
                                .hover_fill(tokens.hover_bg)
                                .opacity(if busy { 0.55 } else { 1.0 })
                                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                    (callbacks.on_install_folder)(app, tx);
                                })
                                .child(
                                    text("选择目录")
                                        .font(TextStyle::new(11.0, 500.0))
                                        .color(tokens.terminal_fg)
                                        .single_line(),
                                ),
                        )
                        .child(spacer())
                        .child(
                            el().key(SETTINGS_PLUGIN_REFRESH_PROVIDERS_BTN_KEY)
                                .role("button")
                                .label("刷新主机清单")
                                .disabled(!has_host_providers)
                                .h(26.0)
                                .px(9.0)
                                .radius(5.0)
                                .items_center()
                                .justify_center()
                                .fill(tokens.chrome_bg)
                                .border(1.0, tokens.border_strong)
                                .hover_fill(tokens.hover_bg)
                                .opacity(if has_host_providers { 1.0 } else { 0.45 })
                                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                    (callbacks.on_command)(
                                        app,
                                        AppCommand::RefreshHostProviders,
                                        tx,
                                    );
                                })
                                .child(
                                    text("刷新主机清单")
                                        .font(TextStyle::new(10.5, 500.0))
                                        .color(tokens.terminal_fg)
                                        .single_line(),
                                ),
                        )
                        .child(
                            el().key(SETTINGS_PLUGIN_RELOAD_EXT_BTN_KEY)
                                .role("button")
                                .label("重新加载")
                                .h(26.0)
                                .px(9.0)
                                .radius(5.0)
                                .items_center()
                                .justify_center()
                                .fill(tokens.chrome_bg)
                                .border(1.0, tokens.border_strong)
                                .hover_fill(tokens.hover_bg)
                                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                    (callbacks.on_command)(
                                        app,
                                        AppCommand::TriggerPluginReload,
                                        tx,
                                    );
                                })
                                .child(
                                    text("重新加载")
                                        .font(TextStyle::new(10.5, 500.0))
                                        .color(tokens.terminal_fg)
                                        .single_line(),
                                ),
                        ),
                ),
        );

    if busy {
        let busy_text = if plugin_ui.install_in_flight {
            "正在校验并安装本地插件..."
        } else {
            "正在卸载扩展插件..."
        };
        section = section.child(
            row()
                .key("settings-plugin-manager-busy")
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(7.0)
                .gap(8.0)
                .radius(6.0)
                .items_center()
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(Spinner::new().size(12.0).build(&tokens.kit))
                .child(
                    text(busy_text)
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.fg_secondary),
                ),
        );
    }

    if let Some(err) = plugin_ui.manager_error.as_deref() {
        section = section.child(
            el().key(SETTINGS_PLUGIN_MANAGER_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(err)
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    } else if let Some(notice) = plugin_ui.manager_notice.as_deref() {
        section = section.child(
            el().key(SETTINGS_PLUGIN_MANAGER_NOTICE_KEY)
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.ok_bg)
                .child(
                    text(notice)
                        .font(TextStyle::new(11.0, 500.0).lh(15.0))
                        .color(tokens.ok_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    let provider_map: HashMap<&str, &HostProviderStatusSummary> = plugin_status
        .host_providers
        .iter()
        .map(|hp| (hp.provider_id.as_str(), hp))
        .collect();

    if external_plugins.is_empty() {
        section = section.child(
            col()
                .key(SETTINGS_PLUGIN_EXTERNAL_EMPTY_KEY)
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(12.0)
                .gap(4.0)
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text("尚未安装外部扩展插件")
                        .font(TextStyle::new(12.0, 500.0))
                        .color(tokens.terminal_fg),
                )
                .child(
                    text("点击上方「安装本地插件」选择 .zip 插件包，或点击「选择目录」安装包含 plugin.json 的本地目录。所有外部插件均需审核权限与 SHA-256 指纹后才会运行。")
                        .font(TextStyle::new(11.0, 400.0).lh(16.0))
                        .color(tokens.fg_muted)
                        .w_full()
                        .wrap(),
                ),
        );
    } else {
        for plugin in external_plugins {
            let previous_sha = plugin_settings
                .trusted_plugins
                .get(&plugin.id)
                .map(|r| r.approved_sha256.clone());
            let provider_status = provider_map.get(plugin.id.as_str()).copied();
            let can_uninstall = plugin_status
                .user_plugins_dir
                .as_ref()
                .is_some_and(|user_dir| plugin.root_dir.starts_with(user_dir));
            section = section.child(build_external_plugin_card(
                plugin,
                previous_sha,
                provider_status,
                can_uninstall,
                busy,
                tokens,
                callbacks,
            ));
        }
    }

    if official_plugins.is_empty() {
        return section;
    }

    let mut official_section = col()
        .key(SETTINGS_PLUGIN_OFFICIAL_SECTION_KEY)
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            col().w_full().min_w(0.0).gap(4.0).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .items_center()
                    .child(
                        text("官方精选插件包")
                            .font(TextStyle::new(11.5, 600.0))
                            .color(tokens.fg_secondary),
                    )
                    .child(
                        el().px(6.0)
                            .py(1.5)
                            .radius(4.0)
                            .fill(tokens.chrome_bg)
                            .border(1.0, tokens.border_hairline)
                            .child(
                                text(format!("{} 个官方", official_plugins.len()))
                                    .font(TextStyle::new(9.5, 600.0))
                                    .color(tokens.fg_muted),
                            ),
                    )
                    .child(spacer())
                    .child(
                        text("一键启用 · 记录 SHA-256 指纹与能力授权")
                            .font(TextStyle::new(10.0, 400.0))
                            .color(tokens.fg_muted)
                            .truncate()
                            .shrink(),
                    ),
            ),
        );
    for plugin in official_plugins {
        let provider_status = provider_map.get(plugin.id.as_str()).copied();
        official_section = official_section.child(build_official_plugin_card(
            plugin,
            provider_status,
            tokens,
            callbacks,
        ));
    }

    col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(official_section)
        .child(section)
}

fn build_official_plugin_card(
    plugin: &DiscoveredPluginSummary,
    provider_status: Option<&HostProviderStatusSummary>,
    tokens: &EnvironmentTokens,
    callbacks: PluginTabCallbacks,
) -> El {
    let has_runtime_error =
        plugin.runtime_error.is_some() || provider_status.is_some_and(|hp| hp.last_error.is_some());
    let (status_label, status_bg, status_fg) = match plugin.trust_state {
        PluginTrustState::Trusted if plugin.enabled && has_runtime_error => {
            ("运行异常", tokens.err_bg, tokens.err_fg)
        }
        PluginTrustState::Trusted if plugin.enabled => ("已启用", tokens.ok_bg, tokens.ok_fg),
        PluginTrustState::Trusted => ("已停用", tokens.chrome_bg, tokens.fg_secondary),
        PluginTrustState::PendingTrust => ("未启用", tokens.chrome_bg, tokens.fg_secondary),
        PluginTrustState::ModifiedNeedsReapproval => ("需重新授权", tokens.warn_bg, tokens.warn_fg),
        PluginTrustState::InvalidManifest => ("清单无效", tokens.err_bg, tokens.err_fg),
        PluginTrustState::BuiltIn => ("官方内置", tokens.chrome_bg, tokens.fg_secondary),
    };

    let version_text = if plugin.version.trim().is_empty() {
        "v0.0.0".to_owned()
    } else if plugin.version.starts_with('v') {
        plugin.version.clone()
    } else {
        format!("v{}", plugin.version)
    };

    let short_sha = plugin
        .sha256
        .as_deref()
        .map(|hash| {
            let prefix: String = hash.chars().take(12).collect();
            format!("SHA-256: {prefix}…")
        })
        .unwrap_or_else(|| "SHA-256: 未校验".to_owned());

    let trusted = plugin.trust_state == PluginTrustState::Trusted;
    let switch_checked = trusted && plugin.enabled;
    let toggle_command = if trusted {
        AppCommand::SetExternalPluginEnabled {
            plugin_id: plugin.id.clone(),
            enabled: !plugin.enabled,
        }
    } else {
        AppCommand::ApprovePluginTrust {
            plugin_id: plugin.id.clone(),
            sha256: plugin.sha256.clone().unwrap_or_default(),
            capabilities: plugin.capabilities.clone(),
        }
    };
    let on_command = callbacks.on_command;

    let mut title_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .items_center()
        .child(
            text(plugin.name.clone())
                .font(TextStyle::new(12.0, 600.0))
                .color(tokens.terminal_fg)
                .truncate()
                .shrink(),
        )
        .child(
            el().px(5.0)
                .py(1.5)
                .radius(4.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text(version_text)
                        .font(TextStyle::new(9.5, 500.0).mono())
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
        )
        .child(
            el().px(6.0).py(1.5).radius(4.0).fill(status_bg).child(
                text(status_label)
                    .font(TextStyle::new(9.5, 600.0))
                    .color(status_fg)
                    .single_line(),
            ),
        );

    if plugin.error.is_none() && plugin.sha256.is_some() {
        title_row = title_row.child(
            app_kit::square_switch(switch_checked, tokens)
                .key(settings_official_plugin_toggle_key(&plugin.id))
                .label(format!("启用或停用官方插件包 {}", plugin.name))
                .hide_label()
                .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_command(app, toggle_command.clone(), tx);
                })
                .build(&tokens.kit),
        );
    }

    let mut card = col()
        .key(settings_official_plugin_card_key(&plugin.id))
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(7.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(title_row);

    if !plugin.description.trim().is_empty() {
        card = card.child(
            text(plugin.description.clone())
                .font(TextStyle::new(11.0, 400.0).lh(15.5))
                .color(tokens.fg_muted)
                .w_full()
                .wrap(),
        );
    }

    if !plugin.capabilities.is_empty() {
        let mut cap_row = row()
            .key(format!("settings-official-plugin-caps-{}", plugin.id))
            .w_full()
            .min_w(0.0)
            .gap(5.0)
            .items_center();
        for cap in &plugin.capabilities {
            cap_row = cap_row.child(
                el().key(settings_official_plugin_cap_key(&plugin.id, cap.as_str()))
                    .px(6.0)
                    .py(2.0)
                    .radius(4.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        text(cap.label_zh())
                            .font(TextStyle::new(10.0, 500.0))
                            .color(tokens.fg_secondary)
                            .single_line(),
                    ),
            );
        }
        card = card.child(cap_row);
    }

    if plugin
        .capabilities
        .contains(&PluginCapability::HostProvider)
    {
        card = card.child(
            text(format!(
                "清单路径：~/.vard/inventories/{}.json（支持原生 CLI JSON 导出或 .txt 管道格式）",
                plugin.id
            ))
            .font(TextStyle::new(10.0, 400.0).mono().lh(14.0))
            .color(tokens.fg_secondary)
            .w_full()
            .wrap(),
        );
    }

    card = card.child(
        text(short_sha)
            .font(TextStyle::new(10.0, 400.0).mono())
            .color(tokens.fg_muted)
            .truncate()
            .shrink(),
    );

    if let Some(err) = plugin.error.as_deref() {
        let localized = crate::plugin_installer::format_plugin_error_zh(err);
        card = card.child(
            el().key(format!("settings-official-plugin-diag-{}", plugin.id))
                .w_full()
                .px(9.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(format!("清单校验异常：{localized}"))
                        .font(TextStyle::new(10.5, 500.0).lh(15.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    } else {
        let mut diag_key_used = false;
        if let Some(rt_err) = plugin.runtime_error.as_deref() {
            let localized = crate::plugin_installer::format_plugin_error_zh(rt_err);
            diag_key_used = true;
            card = card.child(
                el().key(format!("settings-official-plugin-diag-{}", plugin.id))
                    .w_full()
                    .px(9.0)
                    .py(6.0)
                    .radius(6.0)
                    .fill(tokens.err_bg)
                    .child(
                        text(format!("运行异常（已隔离，不影响其他插件）：{localized}"))
                            .font(TextStyle::new(10.5, 500.0).lh(15.0))
                            .color(tokens.err_fg)
                            .w_full()
                            .wrap(),
                    ),
            );
        }
        if let Some(hp) = provider_status {
            let hp_key = if diag_key_used {
                format!("settings-official-plugin-diag-{}-provider", plugin.id)
            } else {
                format!("settings-official-plugin-diag-{}", plugin.id)
            };
            if let Some(hp_err) = hp.last_error.as_deref() {
                let localized = crate::plugin_installer::format_plugin_error_zh(hp_err);
                card = card.child(
                    el().key(hp_key)
                        .w_full()
                        .px(9.0)
                        .py(6.0)
                        .radius(6.0)
                        .fill(tokens.err_bg)
                        .child(
                            text(format!("只读主机清单异常：{localized}"))
                                .font(TextStyle::new(10.5, 500.0).lh(15.0))
                                .color(tokens.err_fg)
                                .w_full()
                                .wrap(),
                        ),
                );
            } else {
                let hp_text = if hp.refreshing {
                    "正在后台刷新主机清单...".to_owned()
                } else if let Some(ts) = hp.last_refreshed_epoch_secs {
                    format!(
                        "只读主机清单：已同步 {} 台只读主机 · 最近刷新 {}",
                        hp.host_count,
                        format_utc_hms(ts)
                    )
                } else {
                    format!("只读主机清单：已就绪（{} 台只读主机）", hp.host_count)
                };
                card = card.child(
                    el().key(hp_key)
                        .w_full()
                        .px(9.0)
                        .py(5.0)
                        .radius(6.0)
                        .fill(tokens.chrome_bg)
                        .child(
                            text(hp_text)
                                .font(TextStyle::new(10.5, 400.0).mono())
                                .color(tokens.fg_secondary)
                                .w_full()
                                .wrap(),
                        ),
                );
            }
        }
    }

    card
}

fn build_external_plugin_card(
    plugin: &DiscoveredPluginSummary,
    previous_approved_sha256: Option<String>,
    provider_status: Option<&HostProviderStatusSummary>,
    can_uninstall: bool,
    busy: bool,
    tokens: &EnvironmentTokens,
    callbacks: PluginTabCallbacks,
) -> El {
    let has_runtime_error =
        plugin.runtime_error.is_some() || provider_status.is_some_and(|hp| hp.last_error.is_some());
    let (status_label, status_bg, status_fg) = match plugin.trust_state {
        PluginTrustState::Trusted if plugin.enabled && has_runtime_error => {
            ("运行异常", tokens.err_bg, tokens.err_fg)
        }
        PluginTrustState::Trusted if plugin.enabled => ("已启用", tokens.ok_bg, tokens.ok_fg),
        PluginTrustState::Trusted => ("已禁用", tokens.chrome_bg, tokens.fg_secondary),
        PluginTrustState::PendingTrust => ("待信任确认", tokens.warn_bg, tokens.warn_fg),
        PluginTrustState::ModifiedNeedsReapproval => ("文件已变更", tokens.warn_bg, tokens.warn_fg),
        PluginTrustState::InvalidManifest => ("清单无效", tokens.err_bg, tokens.err_fg),
        PluginTrustState::BuiltIn => ("内置", tokens.chrome_bg, tokens.fg_secondary),
    };

    let version_text = if plugin.version.trim().is_empty() {
        "v0.0.0".to_owned()
    } else if plugin.version.starts_with('v') {
        plugin.version.clone()
    } else {
        format!("v{}", plugin.version)
    };

    let title_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .items_center()
        .child(
            text(plugin.name.clone())
                .font(TextStyle::new(12.0, 600.0))
                .color(tokens.terminal_fg)
                .truncate()
                .shrink(),
        )
        .child(
            el().px(5.0)
                .py(1.5)
                .radius(4.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text(version_text)
                        .font(TextStyle::new(9.5, 500.0).mono())
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
        )
        .child(
            el().px(5.0)
                .py(1.5)
                .radius(4.0)
                .fill(tokens.chrome_bg)
                .child(
                    text(format!("P{}", plugin.priority))
                        .font(TextStyle::new(9.5, 600.0).mono())
                        .color(tokens.fg_muted)
                        .single_line(),
                ),
        )
        .child(
            el().px(6.0).py(1.5).radius(4.0).fill(status_bg).child(
                text(status_label)
                    .font(TextStyle::new(9.5, 600.0))
                    .color(status_fg)
                    .single_line(),
            ),
        );

    let mut header_row = row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .items_center()
        .child(col().w(0.0).grow(1.0).min_w(0.0).gap(3.0).child(title_row));

    if plugin.trust_state == PluginTrustState::Trusted {
        let plugin_id_for_toggle = plugin.id.clone();
        let next_enabled = !plugin.enabled;
        header_row = header_row.child(
            app_kit::square_switch(plugin.enabled, tokens)
                .key(settings_ext_plugin_toggle_key(&plugin.id))
                .label(format!("切换插件 {}", plugin.name))
                .hide_label()
                .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                    (callbacks.on_command)(
                        app,
                        AppCommand::SetExternalPluginEnabled {
                            plugin_id: plugin_id_for_toggle.clone(),
                            enabled: next_enabled,
                        },
                        tx,
                    );
                })
                .build(&tokens.kit),
        );
    }

    let short_sha = plugin
        .sha256
        .as_deref()
        .map(|h| {
            let prefix: String = h.chars().take(12).collect();
            format!("SHA-256: {prefix}…")
        })
        .unwrap_or_else(|| "SHA-256: 未校验".to_owned());

    let mut card = col()
        .key(settings_ext_plugin_card_key(&plugin.id))
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(7.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(header_row)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .items_center()
                .child(
                    text(plugin.id.clone())
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.fg_secondary)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text("·")
                        .font(TextStyle::new(10.5, 400.0))
                        .color(tokens.fg_muted),
                )
                .child(
                    text(short_sha)
                        .font(TextStyle::new(10.0, 400.0).mono())
                        .color(tokens.fg_muted)
                        .truncate()
                        .shrink(),
                ),
        );

    if !plugin.description.trim().is_empty() {
        card = card.child(
            text(plugin.description.clone())
                .font(TextStyle::new(11.0, 400.0).lh(15.5))
                .color(tokens.fg_muted)
                .w_full()
                .wrap(),
        );
    }

    if !plugin.capabilities.is_empty() {
        let mut cap_row = row()
            .key(format!("settings-ext-plugin-caps-{}", plugin.id))
            .w_full()
            .min_w(0.0)
            .gap(5.0)
            .items_center();
        for cap in &plugin.capabilities {
            cap_row = cap_row.child(
                el().key(format!(
                    "settings-ext-plugin-cap-{}-{}",
                    plugin.id,
                    cap.as_str()
                ))
                .px(6.0)
                .py(2.0)
                .radius(4.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text(cap.label_zh())
                        .font(TextStyle::new(10.0, 500.0))
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
            );
        }
        card = card.child(cap_row);
    }

    // Inline diagnostic / error banner when manifest error, runtime error, or host-provider status exists.
    if let Some(err) = plugin.error.as_deref() {
        let localized = crate::plugin_installer::format_plugin_error_zh(err);
        card = card.child(
            el().key(settings_ext_plugin_diag_key(&plugin.id))
                .w_full()
                .px(9.0)
                .py(6.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(format!("清单校验异常：{localized}"))
                        .font(TextStyle::new(10.5, 500.0).lh(15.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    } else {
        let mut diag_key_used = false;
        if let Some(rt_err) = plugin.runtime_error.as_deref() {
            let localized = crate::plugin_installer::format_plugin_error_zh(rt_err);
            diag_key_used = true;
            card = card.child(
                el().key(settings_ext_plugin_diag_key(&plugin.id))
                    .w_full()
                    .px(9.0)
                    .py(6.0)
                    .radius(6.0)
                    .fill(tokens.err_bg)
                    .child(
                        text(format!("运行异常（已隔离，不影响其他插件）：{localized}"))
                            .font(TextStyle::new(10.5, 500.0).lh(15.0))
                            .color(tokens.err_fg)
                            .w_full()
                            .wrap(),
                    ),
            );
        }
        if let Some(hp) = provider_status {
            let hp_key = if diag_key_used {
                format!("{}-provider", settings_ext_plugin_diag_key(&plugin.id))
            } else {
                settings_ext_plugin_diag_key(&plugin.id)
            };
            if let Some(hp_err) = hp.last_error.as_deref() {
                let localized = crate::plugin_installer::format_plugin_error_zh(hp_err);
                card = card.child(
                    el().key(hp_key)
                        .w_full()
                        .px(9.0)
                        .py(6.0)
                        .radius(6.0)
                        .fill(tokens.err_bg)
                        .child(
                            text(format!("只读主机清单异常：{localized}"))
                                .font(TextStyle::new(10.5, 500.0).lh(15.0))
                                .color(tokens.err_fg)
                                .w_full()
                                .wrap(),
                        ),
                );
            } else {
                let hp_text = if hp.refreshing {
                    "正在后台刷新主机清单...".to_owned()
                } else if let Some(ts) = hp.last_refreshed_epoch_secs {
                    format!(
                        "只读主机清单：已同步 {} 台只读主机 · 最近刷新 {}",
                        hp.host_count,
                        format_utc_hms(ts)
                    )
                } else {
                    format!("只读主机清单：已就绪（{} 台只读主机）", hp.host_count)
                };
                card = card.child(
                    el().key(hp_key)
                        .w_full()
                        .px(9.0)
                        .py(5.0)
                        .radius(6.0)
                        .fill(tokens.chrome_bg)
                        .child(
                            text(hp_text)
                                .font(TextStyle::new(10.5, 400.0).mono())
                                .color(tokens.fg_secondary)
                                .w_full()
                                .wrap(),
                        ),
                );
            }
        }
    }

    // Action footer row inside the external plugin card.
    let mut actions_row = row()
        .key(format!("settings-ext-plugin-actions-{}", plugin.id))
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .items_center();

    if matches!(
        plugin.trust_state,
        PluginTrustState::PendingTrust | PluginTrustState::ModifiedNeedsReapproval
    ) && let Some(dialog_state) =
        PluginTrustDialogState::from_summary(plugin, previous_approved_sha256)
    {
        let label = if plugin.trust_state == PluginTrustState::ModifiedNeedsReapproval {
            "重新授权"
        } else {
            "审核并信任"
        };
        actions_row = actions_row.child(
            el().key(settings_ext_plugin_trust_btn_key(&plugin.id))
                .role("button")
                .label(format!("{label} {}", plugin.name))
                .h(24.0)
                .px(10.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(tokens.btn_primary_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    (callbacks.on_open_trust_dialog)(app, dialog_state.clone(), tx);
                })
                .child(
                    text(label)
                        .font(TextStyle::new(10.5, 600.0))
                        .color(tokens.btn_primary_fg)
                        .single_line(),
                ),
        );
    } else if plugin.trust_state == PluginTrustState::Trusted {
        let plugin_id_for_revoke = plugin.id.clone();
        actions_row = actions_row.child(
            el().key(settings_ext_plugin_revoke_btn_key(&plugin.id))
                .role("button")
                .label(format!("撤销信任 {}", plugin.name))
                .h(24.0)
                .px(9.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    (callbacks.on_command)(
                        app,
                        AppCommand::RevokePluginTrust {
                            plugin_id: plugin_id_for_revoke.clone(),
                        },
                        tx,
                    );
                })
                .child(
                    text("撤销信任")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
        );
    }

    actions_row = actions_row.child(spacer());

    if can_uninstall {
        let uninstall_id = plugin.id.clone();
        let uninstall_name = plugin.name.clone();
        let uninstall_dir = plugin.root_dir.display().to_string();
        actions_row = actions_row.child(
            el().key(settings_ext_plugin_uninstall_btn_key(&plugin.id))
                .role("button")
                .label(format!("卸载插件 {}", plugin.name))
                .disabled(busy)
                .h(24.0)
                .px(9.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .hover_fill(tokens.err_bg)
                .opacity(if busy { 0.45 } else { 1.0 })
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    (callbacks.on_request_uninstall)(
                        app,
                        uninstall_id.clone(),
                        uninstall_name.clone(),
                        uninstall_dir.clone(),
                        tx,
                    );
                })
                .child(
                    text("卸载")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.err_fg)
                        .single_line(),
                ),
        );
    }

    card.child(actions_row)
}

/// Builds the Capability & SHA-256 Fingerprint Trust Approval Dialog
/// (`click_outside = false`, `.clip_soft(12.0)`, `16px` margin + scrollable body, `Escape`
/// cancels, `Enter` NEVER auto-trusts).
pub fn build_plugin_trust_dialog(
    spec: &PluginTrustDialogState,
    tokens: &EnvironmentTokens,
    on_cancel: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_approve: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let (badge_label, badge_bg, badge_fg, title_text) = if spec.is_reapproval {
        (
            "文件已变更 · 重新授权",
            tokens.warn_bg,
            tokens.warn_fg,
            format!("重新审核并信任插件「{}」？", spec.plugin_name),
        )
    } else {
        (
            "首次信任确认",
            tokens.warn_bg,
            tokens.warn_fg,
            format!("审核权限并信任插件「{}」？", spec.plugin_name),
        )
    };
    let version_text = if spec.version.trim().is_empty() {
        "v0.0.0".to_owned()
    } else if spec.version.starts_with('v') {
        spec.version.clone()
    } else {
        format!("v{}", spec.version)
    };

    let header = col()
        .w_full()
        .min_w(0.0)
        .px(20.0)
        .pt(16.0)
        .pb(12.0)
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .items_center()
                .child(
                    el().px(6.0).py(2.0).radius(4.0).fill(badge_bg).child(
                        text(badge_label)
                            .font(TextStyle::new(9.5, 600.0))
                            .color(badge_fg)
                            .single_line(),
                    ),
                )
                .child(
                    el().px(6.0)
                        .py(2.0)
                        .radius(4.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text(version_text)
                                .font(TextStyle::new(9.5, 600.0).mono())
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                )
                .child(spacer())
                .child(
                    el().role("button")
                        .label("关闭信任确认弹窗")
                        .size(24.0, 24.0)
                        .radius(4.0)
                        .items_center()
                        .justify_center()
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_cancel(app, tx);
                        })
                        .child(icon(&icons::CLOSE, 12.0).color(tokens.fg_muted)),
                ),
        )
        .child(
            text(title_text)
                .font(TextStyle::new(14.0, 600.0))
                .color(tokens.terminal_fg)
                .w_full()
                .wrap(),
        )
        .child(
            text(if spec.description.trim().is_empty() {
                format!("插件标识：{}", spec.plugin_id)
            } else {
                format!("{} · {}", spec.plugin_id, spec.description)
            })
            .font(TextStyle::new(11.0, 400.0).lh(16.0))
            .color(tokens.fg_secondary)
            .w_full()
            .wrap(),
        );

    let mut body_content = col().w_full().min_w(0.0).px(20.0).py(12.0).gap(10.0);

    if spec.is_reapproval {
        let prev_hint = spec
            .previous_approved_sha256
            .as_deref()
            .map(|h| {
                let short: String = h.chars().take(12).collect();
                format!("上次信任指纹：{short}…。")
            })
            .unwrap_or_default();
        body_content = body_content.child(
            el().key("vard-plugin-trust-reapproval-warning")
                .w_full()
                .px(11.0)
                .py(8.0)
                .radius(8.0)
                .fill(tokens.warn_bg)
                .child(
                    text(format!(
                        "检测到插件清单、申请权限或脚本内容已发生变化，当前已隔离暂停运行。{prev_hint}请核对下方新指纹与权限后再决定是否重新授权。"
                    ))
                    .font(TextStyle::new(11.0, 500.0).lh(16.0))
                    .color(tokens.warn_fg)
                    .w_full()
                    .wrap(),
                ),
        );
    }

    // Entry path & full SHA-256 fingerprint box.
    let meta_box = col()
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("入口脚本路径")
                        .font(TextStyle::new(10.0, 600.0))
                        .color(tokens.fg_muted),
                )
                .child(
                    text(spec.entry_display.clone())
                        .font(TextStyle::new(11.0, 400.0).mono().lh(16.0))
                        .color(tokens.terminal_fg)
                        .w_full()
                        .wrap(),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text("SHA-256 完整性指纹")
                        .font(TextStyle::new(10.0, 600.0))
                        .color(tokens.fg_muted),
                )
                .child(
                    el().key(PLUGIN_TRUST_SHA256_KEY)
                        .w_full()
                        .px(8.0)
                        .py(6.0)
                        .radius(5.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text(spec.sha256.clone())
                                .font(TextStyle::new(10.5, 500.0).mono().lh(15.5))
                                .color(tokens.terminal_fg)
                                .w_full()
                                .wrap(),
                        ),
                ),
        );
    body_content = body_content.child(meta_box);

    // Requested capabilities list with plain Simplified Chinese explanations.
    let mut caps_box = col()
        .key("vard-plugin-trust-capabilities")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            text(format!("申请的权限（{} 项）", spec.capabilities.len()))
                .font(TextStyle::new(11.0, 600.0))
                .color(tokens.terminal_fg),
        );
    for cap in &spec.capabilities {
        caps_box = caps_box.child(
            row()
                .key(format!("vard-plugin-trust-cap-{}", cap.as_str()))
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .items_start()
                .child(
                    el().px(6.0)
                        .py(2.0)
                        .radius(4.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text(cap.label_zh())
                                .font(TextStyle::new(10.0, 600.0))
                                .color(tokens.terminal_fg)
                                .single_line(),
                        ),
                )
                .child(
                    col().w(0.0).grow(1.0).min_w(0.0).child(
                        text(cap.permission_desc_zh())
                            .font(TextStyle::new(11.0, 400.0).lh(16.0))
                            .color(tokens.fg_secondary)
                            .w_full()
                            .wrap(),
                    ),
                ),
        );
    }
    body_content = body_content.child(caps_box);

    // Concise sandbox boundary note.
    body_content = body_content.child(
        row()
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(7.0)
            .gap(7.0)
            .radius(6.0)
            .items_center()
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .child(icon(&icons::SHIELD, 12.0).color(tokens.fg_secondary))
            .child(
                col().w(0.0).grow(1.0).min_w(0.0).child(
                    text("外部插件运行在受限沙箱中，无法读取凭据库密码或私钥，也无法绕过内置高危确认保护。")
                        .font(TextStyle::new(10.5, 400.0).lh(15.0))
                        .color(tokens.fg_muted)
                        .w_full()
                        .wrap(),
                ),
            ),
    );

    let body_scroll = col()
        .key(PLUGIN_TRUST_BODY_SCROLL_KEY)
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body_content);

    let card = col()
        .key(PLUGIN_TRUST_MODAL_KEY)
        .w_full()
        .max_w(500.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(header)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(body_scroll)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .px(20.0)
                .py(12.0)
                .gap(8.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(spacer())
                .child(
                    el().key(PLUGIN_TRUST_CANCEL_BTN_KEY)
                        .role("button")
                        .label("取消")
                        .h(30.0)
                        .px(14.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.hover_bg)
                        .border(1.0, tokens.border_hairline)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_cancel(app, tx);
                        })
                        .child(
                            text("取消")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                )
                .child(
                    el().key(PLUGIN_TRUST_APPROVE_BTN_KEY)
                        .role("button")
                        .label("信任并启用")
                        .h(30.0)
                        .px(14.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.btn_primary_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_approve(app, tx);
                        })
                        .child(
                            text("信任并启用")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.btn_primary_fg)
                                .single_line(),
                        ),
                ),
        );

    push_centered_modal_opts(
        "vard-plugin-trust",
        card,
        tokens,
        false,
        on_cancel,
        overlays,
    );
}

fn build_keybinds_settings_tab(
    overrides: &KeybindOverrides,
    ui: &KeybindsSettingsUiState,
    tokens: &EnvironmentTokens,
    on_command: impl Fn(&mut DesktopApp, AppCommand, &mut Tx) + Copy + 'static,
) -> El {
    let mut tab_col = col()
        .key("settings-tab-body-binds")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            col()
                .key("settings-binds-notice")
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(9.0)
                .radius(6.0)
                .fill(tokens.ok_bg)
                .child(
                    text("终端聚焦时，Ctrl+C / R / Z / L 等按键始终 100% 透传远端 PTY；点击任意快捷键即可录制新组合（Esc 取消）。")
                        .key("settings-binds-notice-text")
                        .font(TextStyle::new(11.0, 400.0).lh(17.0))
                        .color(tokens.ok_fg)
                        .w_full()
                        .wrap(),
                ),
        );

    if let Some(err) = ui.error.as_deref() {
        tab_col = tab_col.child(
            el().key(SETTINGS_BINDS_ERROR_KEY)
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.err_bg)
                .child(
                    text(err)
                        .font(TextStyle::new(11.0, 500.0).lh(16.0))
                        .color(tokens.err_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    } else if let Some(notice) = ui.notice.as_deref() {
        tab_col = tab_col.child(
            el().key(SETTINGS_BINDS_NOTICE_KEY)
                .w_full()
                .px(10.0)
                .py(7.0)
                .radius(6.0)
                .fill(tokens.ok_bg)
                .child(
                    text(notice)
                        .font(TextStyle::new(11.0, 500.0).lh(16.0))
                        .color(tokens.ok_fg)
                        .w_full()
                        .wrap(),
                ),
        );
    }

    let mut header_bar = row()
        .key("settings-binds-toolbar")
        .w_full()
        .items_center()
        .gap(8.0)
        .child(
            text(if overrides.is_empty() {
                "当前全部使用默认快捷键".to_owned()
            } else {
                format!("已自定义 {} 项快捷键", overrides.len())
            })
            .font(TextStyle::new(11.0, 500.0))
            .color(tokens.fg_secondary),
        )
        .child(spacer());

    if ui.confirm_reset_all {
        header_bar = header_bar
            .child(
                text("确认恢复全部默认？")
                    .font(TextStyle::new(11.0, 600.0))
                    .color(tokens.warn_fg),
            )
            .child(
                el().key(SETTINGS_BINDS_RESET_ALL_CONFIRM_BTN_KEY)
                    .role("button")
                    .label("确认恢复全部默认")
                    .h(24.0)
                    .px(9.0)
                    .radius(5.0)
                    .items_center()
                    .justify_center()
                    .fill(Color::srgb(0xEF4444).alpha(0.18))
                    .border(1.0, Color::srgb(0xEF4444).alpha(0.45))
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        app.app_state.shell_ui.keybinds_ui.clear_transient();
                        app.app_state.shell_ui.keybinds_ui.notice =
                            Some("已恢复全部默认快捷键。".to_owned());
                        on_command(app, AppCommand::ResetAllKeybindOverrides, tx);
                        tx.instant();
                    })
                    .child(
                        text("确认恢复")
                            .font(TextStyle::new(10.5, 600.0))
                            .color(tokens.err_fg)
                            .single_line(),
                    ),
            )
            .child(
                el().key(SETTINGS_BINDS_RESET_ALL_CANCEL_BTN_KEY)
                    .role("button")
                    .label("取消恢复全部默认")
                    .h(24.0)
                    .px(8.0)
                    .radius(5.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_strong)
                    .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                        app.app_state.shell_ui.keybinds_ui.confirm_reset_all = false;
                        tx.instant();
                    })
                    .child(
                        text("取消")
                            .font(TextStyle::new(10.5, 500.0))
                            .color(tokens.terminal_fg)
                            .single_line(),
                    ),
            );
    } else if !overrides.is_empty() {
        header_bar = header_bar.child(
            el().key(SETTINGS_BINDS_RESET_ALL_BTN_KEY)
                .role("button")
                .label("恢复全部默认")
                .h(24.0)
                .px(9.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .hover_fill(tokens.hover_bg)
                .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state.shell_ui.keybinds_ui.recording_action = None;
                    app.app_state.shell_ui.keybinds_ui.error = None;
                    app.app_state.shell_ui.keybinds_ui.confirm_reset_all = true;
                    tx.instant();
                })
                .child(
                    text("恢复全部默认")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        );
    }
    tab_col = tab_col.child(header_bar);

    let mut table = col()
        .key("settings-binds-table")
        .w_full()
        .min_w(0.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline);

    for (idx, &action) in BindAction::ALL_CUSTOMIZABLE.iter().enumerate() {
        if idx > 0 {
            table = table.child(
                el().key(format!("settings-bind-div-{idx}"))
                    .w_full()
                    .h(1.0)
                    .fill(tokens.border_hairline),
            );
        }
        let is_recording = ui.recording_action == Some(action);
        let override_chord = overrides.get(&action).copied();
        let display_chord = override_chord
            .unwrap_or_else(|| action.default_primary_chord())
            .display_label();
        let pill_label = if is_recording {
            "按下新快捷键，Esc 取消".to_owned()
        } else {
            display_chord
        };

        let mut row_el = row()
            .key(format!("settings-bind-row-{action:?}"))
            .w_full()
            .px(12.0)
            .py(8.0)
            .gap(8.0)
            .items_center()
            .child(
                text(action.display_label())
                    .font(TextStyle::new(11.5, 400.0))
                    .color(tokens.terminal_fg),
            )
            .child(spacer())
            .child(
                el().key(settings_bind_record_btn_key(action))
                    .role("button")
                    .label(format!("修改快捷键：{}", action.display_label()))
                    .h(24.0)
                    .px(8.0)
                    .radius(5.0)
                    .items_center()
                    .justify_center()
                    .fill(if is_recording {
                        tokens.switch_on_bg.alpha(0.22)
                    } else if override_chord.is_some() {
                        tokens.active_bg
                    } else {
                        tokens.chrome_bg
                    })
                    .border(
                        1.0,
                        if is_recording {
                            tokens.switch_on_bg
                        } else {
                            tokens.border_strong
                        },
                    )
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        let kb_ui = &mut app.app_state.shell_ui.keybinds_ui;
                        kb_ui.error = None;
                        kb_ui.notice = None;
                        kb_ui.confirm_reset_all = false;
                        if kb_ui.recording_action == Some(action) {
                            kb_ui.recording_action = None;
                        } else {
                            kb_ui.recording_action = Some(action);
                        }
                        tx.instant();
                    })
                    .child(
                        text(pill_label)
                            .font(
                                TextStyle::new(10.5, if is_recording { 600.0 } else { 500.0 })
                                    .mono(),
                            )
                            .color(if is_recording {
                                tokens.switch_on_bg
                            } else {
                                tokens.terminal_fg
                            })
                            .single_line(),
                    ),
            );

        if override_chord.is_some() {
            row_el = row_el.child(
                el().key(settings_bind_reset_btn_key(action))
                    .role("button")
                    .label(format!("重置快捷键：{}", action.display_label()))
                    .h(24.0)
                    .px(7.0)
                    .radius(5.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        let kb_ui = &mut app.app_state.shell_ui.keybinds_ui;
                        kb_ui.recording_action = None;
                        kb_ui.error = None;
                        kb_ui.confirm_reset_all = false;
                        kb_ui.notice = Some(format!(
                            "已将「{}」恢复为默认快捷键。",
                            action.display_label()
                        ));
                        on_command(app, AppCommand::ResetKeybindOverride { action }, tx);
                        tx.instant();
                    })
                    .child(
                        text("重置")
                            .font(TextStyle::new(10.0, 500.0))
                            .color(tokens.fg_secondary)
                            .single_line(),
                    ),
            );
        }

        table = table.child(row_el);
    }

    table = table
        .child(
            el().key("settings-bind-div-pty-guard")
                .w_full()
                .h(1.0)
                .fill(tokens.border_hairline),
        )
        .child(bind_row(
            "Ctrl+C / Ctrl+R / Ctrl+L / Vim",
            "100% 透传 PTY（不可覆盖）",
            tokens,
        ));

    tab_col.child(table)
}

fn format_utc_hms(unix_secs: u64) -> String {
    let day_secs = unix_secs % 86_400;
    let h = day_secs / 3_600;
    let m = (day_secs % 3_600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02} UTC")
}

struct PluginCardSpec<'a> {
    name: &'a str,
    desc: &'a str,
    toggle_key: &'static str,
    toggle_label: &'static str,
    kind: PluginKind,
    enabled: bool,
}

fn plugin_card_header(
    spec: PluginCardSpec<'_>,
    tokens: &EnvironmentTokens,
    on_plugin_command: impl Fn(&mut DesktopApp, AppCommand, &mut Tx) + Copy + 'static,
) -> El {
    let PluginCardSpec {
        name,
        desc,
        toggle_key,
        toggle_label,
        kind,
        enabled,
    } = spec;
    row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .items_center()
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .items_center()
                        .child(
                            text(name)
                                .font(TextStyle::new(12.0, 500.0).mono())
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            el().px(5.0)
                                .py(1.5)
                                .radius(4.0)
                                .fill(if enabled {
                                    tokens.ok_bg
                                } else {
                                    tokens.chrome_bg
                                })
                                .child(
                                    text(if enabled { "已启用" } else { "已停用" })
                                        .font(TextStyle::new(9.5, 600.0))
                                        .color(if enabled {
                                            tokens.ok_fg
                                        } else {
                                            tokens.fg_muted
                                        }),
                                ),
                        ),
                )
                .child(
                    text(desc)
                        .font(TextStyle::new(11.0, 400.0).lh(16.0))
                        .color(tokens.fg_muted)
                        .w_full()
                        .wrap(),
                ),
        )
        .child(
            app_kit::square_switch(enabled, tokens)
                .key(toggle_key)
                .label(toggle_label)
                .hide_label()
                .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                    on_plugin_command(
                        app,
                        AppCommand::SetPluginEnabled {
                            plugin: kind,
                            enabled: !enabled,
                        },
                        tx,
                    );
                })
                .build(&tokens.kit),
        )
}

fn collapsible_rules_toggle(
    key: &'static str,
    label: &str,
    expanded: bool,
    tokens: &EnvironmentTokens,
    on_toggle: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
) -> El {
    let chevron = if expanded {
        &icons::CHEVRON_DOWN
    } else {
        &icons::CHEVRON_RIGHT
    };
    row()
        .key(key)
        .role("button")
        .label(label.to_owned())
        .w_full()
        .min_w(0.0)
        .h(24.0)
        .px(6.0)
        .gap(6.0)
        .radius(5.0)
        .items_center()
        .hover_fill(tokens.hover_bg)
        .on_press(on_toggle)
        .child(icon(chevron, 12.0).color(tokens.fg_secondary))
        .child(
            text(label.to_owned())
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.fg_secondary),
        )
}

fn built_in_rules_list(
    prefix: &str,
    rules: &[BuiltInRuleSummary],
    tokens: &EnvironmentTokens,
) -> El {
    let mut list = col()
        .key(format!("settings-plugin-{prefix}-builtin-list"))
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .child(
            text("内置规则")
                .font(TextStyle::new(10.5, 600.0))
                .color(tokens.fg_secondary),
        );
    for rule in rules {
        list = list.child(
            row()
                .key(format!("settings-plugin-{prefix}-builtin-{}", rule.id))
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(5.0)
                .gap(8.0)
                .radius(5.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text(rule.label)
                                .font(TextStyle::new(11.0, 500.0))
                                .color(tokens.terminal_fg)
                                .w_full()
                                .wrap(),
                        )
                        .child(
                            text(rule.pattern_hint)
                                .font(TextStyle::new(10.0, 400.0).mono())
                                .color(tokens.fg_muted)
                                .truncate(),
                        ),
                )
                .child(
                    el().px(5.0)
                        .py(1.5)
                        .radius(3.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, tokens.border_hairline)
                        .child(
                            text(rule.badge)
                                .font(TextStyle::new(9.0, 600.0).mono())
                                .color(tokens.fg_secondary),
                        ),
                ),
        );
    }
    list
}

fn severity_chip(
    severity: DangerSeverity,
    label: &'static str,
    active: bool,
    tokens: &EnvironmentTokens,
) -> El {
    el().key(format!("settings-plugin-danger-sev-{}", severity.as_str()))
        .role("button")
        .label(format!("风险级别 {label}"))
        .h(22.0)
        .px(7.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .fill(if active {
            tokens.active_bg
        } else {
            tokens.surface_bg
        })
        .border(
            1.0,
            if active {
                tokens.btn_primary_bg
            } else {
                tokens.border_hairline
            },
        )
        .on_press(move |app: &mut DesktopApp, _tx: &mut Tx| {
            app.app_state.shell_ui.plugin_settings_ui.danger_severity = severity;
        })
        .child(
            text(label)
                .font(TextStyle::new(10.0, if active { 600.0 } else { 400.0 }))
                .color(if active {
                    tokens.terminal_fg
                } else {
                    tokens.fg_secondary
                })
                .single_line(),
        )
}

fn build_command_alert_threshold_card(
    threshold_secs: u64,
    desktop_notify_on_command_finish: bool,
    tokens: &EnvironmentTokens,
    on_set_command_alert_threshold: fn(&mut DesktopApp, u64, &mut Tx),
    on_toggle_desktop_notify: fn(&mut DesktopApp, bool, &mut Tx),
) -> El {
    let presets: [(u64, &str); 4] = [(5, "5 秒"), (10, "10 秒"), (30, "30 秒"), (60, "60 秒")];
    let mut seg_row = row()
        .key(SETTINGS_CMD_ALERT_THRESHOLD_SEGMENT_KEY)
        .h(28.0)
        .px(2.0)
        .py(2.0)
        .gap(2.0)
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline);
    for (secs, label) in presets {
        let active = threshold_secs == secs;
        let btn = el()
            .key(settings_cmd_alert_threshold_btn_key(secs))
            .role("button")
            .label(format!("长耗时命令提醒阈值：{label}"))
            .px(10.0)
            .h(22.0)
            .radius(4.0)
            .items_center()
            .justify_center()
            .fill(if active {
                tokens.active_bg
            } else {
                Color::TRANSPARENT
            })
            .hover_fill(tokens.hover_bg)
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                on_set_command_alert_threshold(app, secs, tx);
            })
            .child(
                text(label)
                    .font(TextStyle::new(11.0, if active { 600.0 } else { 400.0 }))
                    .color(if active {
                        tokens.terminal_fg
                    } else {
                        tokens.fg_secondary
                    }),
            );
        seg_row = seg_row.child(btn);
    }
    col()
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(11.0)
        .gap(10.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(3.0)
                        .child(
                            text("后台长耗时命令完成提醒")
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("后台标签页命令耗时达到阈值或非零退出时，在标签栏显示完成/错误状态提示。")
                                .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(seg_row),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("后台完成时发送桌面系统通知")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("命令耗时达到阈值，且窗口未聚焦或标签页在后台时发送桌面通知。")
                                .font(TextStyle::new(10.5, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(desktop_notify_on_command_finish, tokens)
                        .key(SETTINGS_DESKTOP_NOTIFY_SWITCH_KEY)
                        .label("后台完成时发送桌面系统通知")
                        .hide_label()
                        .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_toggle_desktop_notify(app, !desktop_notify_on_command_finish, tx);
                        })
                        .build(&tokens.kit),
                ),
        )
}

fn build_osc52_clipboard_policy_card(
    policy: Osc52ClipboardPolicy,
    tokens: &EnvironmentTokens,
    on_set_osc52_policy: fn(&mut DesktopApp, Osc52ClipboardPolicy, &mut Tx),
) -> El {
    let allow_read_non_prod = matches!(policy.read_policy_non_prod, Osc52ReadMode::Allow);
    let allow_read_prod = matches!(policy.read_policy_prod, Osc52ReadMode::Allow);

    col()
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(11.0)
        .gap(10.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("远程剪贴板策略 (OSC 52)")
                        .font(TextStyle::new(12.0, 500.0))
                        .color(tokens.terminal_fg),
                )
                .child(
                    text("按环境控制远程终端程序（如 tmux / Neovim）写入或读取本地剪贴板的权限。")
                        .font(TextStyle::new(11.0, 400.0).lh(16.0))
                        .color(tokens.fg_muted)
                        .w_full()
                        .wrap(),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("允许远程写入本地剪贴板")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("开启后，tmux / Neovim 等远程复制请求会同步到本地剪贴板并显示轻提示。")
                                .font(TextStyle::new(10.5, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(policy.write_enabled, tokens)
                        .key(SETTINGS_OSC52_WRITE_SWITCH_KEY)
                        .label("允许远程写入本地剪贴板")
                        .hide_label()
                        .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let mut next = policy;
                            next.write_enabled = !policy.write_enabled;
                            on_set_osc52_policy(app, next, tx);
                        })
                        .build(&tokens.kit),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("允许非生产主机读取本地剪贴板")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("默认关闭。开启后，每次读取都需要你点击“允许一次”。")
                                .font(TextStyle::new(10.5, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(allow_read_non_prod, tokens)
                        .key(SETTINGS_OSC52_READ_NON_PROD_SWITCH_KEY)
                        .label("允许非生产主机读取本地剪贴板")
                        .hide_label()
                        .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let mut next = policy;
                            next.read_policy_non_prod = if allow_read_non_prod {
                                Osc52ReadMode::Deny
                            } else {
                                Osc52ReadMode::Allow
                            };
                            on_set_osc52_policy(app, next, tx);
                        })
                        .build(&tokens.kit),
                ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("允许生产主机读取本地剪贴板（高风险）")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.err_fg),
                        )
                        .child(
                            text("建议保持关闭。开启后，每次读取都需要你点击“允许一次”。")
                                .font(TextStyle::new(10.5, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(allow_read_prod, tokens)
                        .key(SETTINGS_OSC52_READ_PROD_SWITCH_KEY)
                        .label("允许生产主机读取本地剪贴板")
                        .hide_label()
                        .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let mut next = policy;
                            next.read_policy_prod = if allow_read_prod {
                                Osc52ReadMode::Deny
                            } else {
                                Osc52ReadMode::Allow
                            };
                            on_set_osc52_policy(app, next, tx);
                        })
                        .build(&tokens.kit),
                ),
        )
}

fn build_terminal_font_card(
    appearance: &TerminalAppearanceSettings,
    font_family_edit: &TextEdit,
    tokens: &EnvironmentTokens,
    on_set: fn(&mut DesktopApp, TerminalAppearanceSettings, &mut Tx),
) -> El {
    let font_input = TextInput::new(font_family_edit)
        .label("终端字体")
        .placeholder("默认等宽（如 JetBrains Mono / Cascadia Mono / Consolas）")
        .width(None)
        .height(28.0)
        .text_style(TextStyle::new(11.5, 400.0).mono().lh(17.0))
        .on_edit(|app: &mut DesktopApp| &mut app.app_state.shell_ui.terminal_font_family_edit)
        .on_change(move |app: &mut DesktopApp, tx: &mut Tx| {
            let mut next = app.app_state.terminal_appearance.clone();
            next.font_family = app
                .app_state
                .shell_ui
                .terminal_font_family_edit
                .text
                .clone();
            on_set(app, next, tx);
        })
        .on_submit(move |app: &mut DesktopApp, tx: &mut Tx| {
            let mut next = app.app_state.terminal_appearance.clone();
            next.font_family = app
                .app_state
                .shell_ui
                .terminal_font_family_edit
                .text
                .clone();
            on_set(app, next, tx);
        })
        .build(&tokens.kit);

    let font_presets: [(&'static str, &'static str, &'static str); 4] = [
        ("settings-term-font-preset-default", "默认等宽", ""),
        (
            "settings-term-font-preset-cascadia",
            "Cascadia Mono",
            "Cascadia Mono",
        ),
        (
            "settings-term-font-preset-jetbrains",
            "JetBrains Mono",
            "JetBrains Mono",
        ),
        ("settings-term-font-preset-consolas", "Consolas", "Consolas"),
    ];
    let current_family = appearance.font_family.trim();
    let mut presets_row = row().key("settings-term-font-presets").w_full().gap(6.0);
    for (key, label, value) in font_presets {
        let active = current_family.eq_ignore_ascii_case(value);
        presets_row = presets_row.child(
            el().key(key)
                .role("button")
                .label(label)
                .h(22.0)
                .px(8.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(if active {
                    tokens.active_bg
                } else {
                    tokens.chrome_bg
                })
                .border(
                    1.0,
                    if active {
                        tokens.border_strong
                    } else {
                        tokens.border_hairline
                    },
                )
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    app.app_state
                        .shell_ui
                        .terminal_font_family_edit
                        .replace_text(value);
                    let mut next = app.app_state.terminal_appearance.clone();
                    next.font_family = value.to_owned();
                    on_set(app, next, tx);
                })
                .child(
                    text(label)
                        .font(TextStyle::new(10.5, if active { 600.0 } else { 400.0 }).mono())
                        .color(if active {
                            tokens.terminal_fg
                        } else {
                            tokens.fg_secondary
                        })
                        .single_line(),
                ),
        );
    }

    let font_size = appearance.font_size;
    let can_dec_size = font_size > MIN_TERMINAL_FONT_SIZE;
    let can_inc_size = font_size < MAX_TERMINAL_FONT_SIZE;
    let mut size_stepper = row()
        .key("settings-term-font-size-stepper")
        .gap(4.0)
        .items_center()
        .child(stepper_btn(
            SETTINGS_TERM_FONT_SIZE_DEC_KEY,
            "缩小字号",
            "-",
            can_dec_size,
            tokens,
            move |app, tx| {
                let next = app.app_state.terminal_appearance.zoom_out();
                on_set(app, next, tx);
            },
        ))
        .child(
            el().key(SETTINGS_TERM_FONT_SIZE_VAL_KEY)
                .w(50.0)
                .h(24.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text(format!("{font_size} px"))
                        .font(TextStyle::new(11.0, 500.0).mono())
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        )
        .child(stepper_btn(
            SETTINGS_TERM_FONT_SIZE_INC_KEY,
            "放大字号",
            "+",
            can_inc_size,
            tokens,
            move |app, tx| {
                let next = app.app_state.terminal_appearance.zoom_in();
                on_set(app, next, tx);
            },
        ));
    if font_size != DEFAULT_TERMINAL_FONT_SIZE {
        size_stepper = size_stepper.child(
            el().key(SETTINGS_TERM_FONT_SIZE_RESET_KEY)
                .role("button")
                .label("重置字号")
                .h(24.0)
                .px(7.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    let next = app.app_state.terminal_appearance.zoom_reset();
                    on_set(app, next, tx);
                })
                .child(
                    text("重置")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
        );
    }

    let line_height_pct = appearance.line_height_pct;
    let can_dec_lh = line_height_pct > MIN_TERMINAL_LINE_HEIGHT_PCT;
    let can_inc_lh = line_height_pct < MAX_TERMINAL_LINE_HEIGHT_PCT;
    let mut lh_stepper = row()
        .key("settings-term-line-height-stepper")
        .gap(4.0)
        .items_center()
        .child(stepper_btn(
            SETTINGS_TERM_LINE_HEIGHT_DEC_KEY,
            "减小行高",
            "-",
            can_dec_lh,
            tokens,
            move |app, tx| {
                let mut next = app.app_state.terminal_appearance.clone();
                next.line_height_pct = next
                    .line_height_pct
                    .saturating_sub(5)
                    .clamp(MIN_TERMINAL_LINE_HEIGHT_PCT, MAX_TERMINAL_LINE_HEIGHT_PCT);
                on_set(app, next, tx);
            },
        ))
        .child(
            el().key(SETTINGS_TERM_LINE_HEIGHT_VAL_KEY)
                .w(50.0)
                .h(24.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    text(format!("{line_height_pct}%"))
                        .font(TextStyle::new(11.0, 500.0).mono())
                        .color(tokens.terminal_fg)
                        .single_line(),
                ),
        )
        .child(stepper_btn(
            SETTINGS_TERM_LINE_HEIGHT_INC_KEY,
            "增大行高",
            "+",
            can_inc_lh,
            tokens,
            move |app, tx| {
                let mut next = app.app_state.terminal_appearance.clone();
                next.line_height_pct = next
                    .line_height_pct
                    .saturating_add(5)
                    .clamp(MIN_TERMINAL_LINE_HEIGHT_PCT, MAX_TERMINAL_LINE_HEIGHT_PCT);
                on_set(app, next, tx);
            },
        ));
    if line_height_pct != DEFAULT_TERMINAL_LINE_HEIGHT_PCT {
        lh_stepper = lh_stepper.child(
            el().key(SETTINGS_TERM_LINE_HEIGHT_RESET_KEY)
                .role("button")
                .label("重置行高")
                .h(24.0)
                .px(7.0)
                .radius(4.0)
                .items_center()
                .justify_center()
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_hairline)
                .hover_fill(tokens.hover_bg)
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    let mut next = app.app_state.terminal_appearance.clone();
                    next.line_height_pct = DEFAULT_TERMINAL_LINE_HEIGHT_PCT;
                    on_set(app, next, tx);
                })
                .child(
                    text("重置")
                        .font(TextStyle::new(10.5, 500.0))
                        .color(tokens.fg_secondary)
                        .single_line(),
                ),
        );
    }

    col()
        .key("settings-term-font-card")
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(12.0)
        .gap(10.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(
                    text("终端字体")
                        .font(TextStyle::new(12.0, 500.0))
                        .color(tokens.terminal_fg),
                )
                .child(
                    el().key(SETTINGS_TERM_FONT_FAMILY_INPUT_KEY)
                        .w_full()
                        .min_w(0.0)
                        .child(font_input),
                )
                .child(presets_row),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("字体大小")
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("支持在终端中按 Ctrl / ⌘ + = / - / 0 实时缩放（10–24 px）")
                                .font(TextStyle::new(11.0, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(size_stepper),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("行高比例")
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("控制终端单元格行距（110%–170%，默认 138%）")
                                .font(TextStyle::new(11.0, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(lh_stepper),
        )
}

fn stepper_btn(
    key: &'static str,
    label: &'static str,
    symbol: &'static str,
    enabled: bool,
    tokens: &EnvironmentTokens,
    on_click: impl Fn(&mut DesktopApp, &mut Tx) + 'static,
) -> El {
    let mut btn = el()
        .key(key)
        .role("button")
        .label(label)
        .size(24.0, 24.0)
        .radius(4.0)
        .items_center()
        .justify_center()
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .opacity(if enabled { 1.0 } else { 0.45 })
        .child(
            text(symbol)
                .font(TextStyle::new(12.5, 600.0).mono())
                .color(tokens.terminal_fg)
                .single_line(),
        );
    if enabled {
        btn = btn.hover_fill(tokens.hover_bg).on_press(on_click);
    }
    btn
}

fn build_terminal_cursor_card(
    appearance: &TerminalAppearanceSettings,
    tokens: &EnvironmentTokens,
    on_set: fn(&mut DesktopApp, TerminalAppearanceSettings, &mut Tx),
) -> El {
    let cursor_idx = match appearance.cursor_style {
        TerminalCursorStyle::Block => 0usize,
        TerminalCursorStyle::Bar => 1usize,
        TerminalCursorStyle::Underline => 2usize,
    };
    let indicator = el()
        .key(SETTINGS_TERM_CURSOR_STYLE_INDICATOR_KEY)
        .h(22.0)
        .radius(5.0)
        .fill(tokens.active_bg)
        .motion(tokens.kit.motion.control)
        .a11y_hidden()
        .grid_cell(cursor_idx);

    let mut seg = row()
        .key(SETTINGS_TERM_CURSOR_STYLE_SEGMENT_KEY)
        .h(28.0)
        .px(2.0)
        .py(2.0)
        .gap(2.0)
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .items_center()
        .equal_columns(3)
        .child(indicator);

    for (idx, &style) in TerminalCursorStyle::ALL.iter().enumerate() {
        let active = appearance.cursor_style == style;
        seg = seg.child(
            el().key(settings_cursor_style_btn_key(style))
                .role("tab")
                .label(style.label())
                .h(22.0)
                .px(10.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(Color::TRANSPARENT)
                .hover_fill(if active {
                    Color::TRANSPARENT
                } else {
                    tokens.hover_bg
                })
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    let mut next = app.app_state.terminal_appearance.clone();
                    next.cursor_style = style;
                    on_set(app, next, tx);
                })
                .grid_cell(idx)
                .child(
                    text(style.label())
                        .font(TextStyle::new(11.0, if active { 600.0 } else { 400.0 }))
                        .color(if active {
                            tokens.terminal_fg
                        } else {
                            tokens.fg_secondary
                        })
                        .single_line(),
                ),
        );
    }

    let cursor_blink = appearance.cursor_blink;
    col()
        .key("settings-term-cursor-card")
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(12.0)
        .gap(10.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("光标样式")
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("立即应用到所有打开的终端窗格")
                                .font(TextStyle::new(11.0, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(seg),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("光标闪烁")
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("控制默认光标是否开启闪烁状态")
                                .font(TextStyle::new(11.0, 400.0).lh(15.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(cursor_blink, tokens)
                        .key(SETTINGS_TERM_CURSOR_BLINK_TOGGLE_KEY)
                        .label("光标闪烁")
                        .hide_label()
                        .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                            let mut next = app.app_state.terminal_appearance.clone();
                            next.cursor_blink = !cursor_blink;
                            on_set(app, next, tx);
                        })
                        .build(&tokens.kit),
                ),
        )
}

fn build_terminal_color_scheme_card(
    appearance: &TerminalAppearanceSettings,
    tokens: &EnvironmentTokens,
    on_set: fn(&mut DesktopApp, TerminalAppearanceSettings, &mut Tx),
) -> El {
    let mut list = col().key("settings-term-scheme-list").w_full().gap(6.0);
    for &scheme in TerminalColorScheme::ALL {
        let active = appearance.color_scheme == scheme;
        let pal = scheme.palette();
        let swatch_bg = Color::srgb_u8(pal.bg.r, pal.bg.g, pal.bg.b);
        let swatch_fg = Color::srgb_u8(pal.fg.r, pal.fg.g, pal.fg.b);
        let dot = |idx: usize, key_suffix: &str| {
            let c = pal.ansi[idx];
            el().key(format!(
                "settings-term-swatch-dot-{}-{key_suffix}",
                scheme.id()
            ))
            .size(5.0, 5.0)
            .radius(2.5)
            .fill(Color::srgb_u8(c.r, c.g, c.b))
        };
        let swatch = row()
            .key(format!("settings-term-scheme-swatch-{}", scheme.id()))
            .h(24.0)
            .px(7.0)
            .gap(4.0)
            .radius(4.0)
            .items_center()
            .fill(swatch_bg)
            .border(1.0, tokens.border_strong)
            .child(
                text("Aa")
                    .font(TextStyle::new(10.5, 600.0).mono())
                    .color(swatch_fg)
                    .single_line(),
            )
            .child(dot(1, "r"))
            .child(dot(2, "g"))
            .child(dot(3, "y"))
            .child(dot(4, "b"));

        let mut item = row()
            .key(settings_color_scheme_btn_key(scheme))
            .role("button")
            .label(scheme.label())
            .w_full()
            .px(10.0)
            .py(7.0)
            .gap(10.0)
            .radius(6.0)
            .items_center()
            .fill(if active {
                tokens.active_bg
            } else {
                tokens.chrome_bg
            })
            .border(
                1.0,
                if active {
                    tokens.switch_on_bg
                } else {
                    tokens.border_hairline
                },
            )
            .hover_fill(if active {
                tokens.active_bg
            } else {
                tokens.hover_bg
            })
            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                let mut next = app.app_state.terminal_appearance.clone();
                next.color_scheme = scheme;
                on_set(app, next, tx);
            })
            .child(swatch)
            .child(
                text(scheme.label())
                    .font(TextStyle::new(11.5, if active { 600.0 } else { 400.0 }))
                    .color(tokens.terminal_fg)
                    .grow(1.0)
                    .shrink()
                    .truncate(),
            );
        if active {
            item = item.child(
                el().key(format!("settings-term-scheme-active-{}", scheme.id()))
                    .px(6.0)
                    .py(1.5)
                    .radius(4.0)
                    .fill(tokens.ok_bg)
                    .child(
                        text("当前")
                            .font(TextStyle::new(10.0, 600.0))
                            .color(tokens.ok_fg)
                            .single_line(),
                    ),
            );
        }
        list = list.child(item);
    }

    col()
        .key("settings-term-scheme-card")
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("终端配色方案")
                        .font(TextStyle::new(12.0, 500.0))
                        .color(tokens.terminal_fg),
                )
                .child(
                    text(
                        "切换终端前景、背景与 ANSI 配色；生产与预发布环境的隔离警示边框保持不变。",
                    )
                    .font(TextStyle::new(11.0, 400.0).lh(15.0))
                    .color(tokens.fg_muted)
                    .w_full()
                    .wrap(),
                ),
        )
        .child(list)
}

fn bind_row(action: &str, key: &str, tokens: &EnvironmentTokens) -> El {
    row()
        .w_full()
        .px(12.0)
        .py(7.0)
        .items_center()
        .child(
            text(action)
                .font(TextStyle::new(11.5, 400.0))
                .color(tokens.terminal_fg),
        )
        .child(spacer())
        .child(
            el().px(6.0)
                .py(2.0)
                .radius(4.0)
                .fill(tokens.chrome_bg)
                .border(1.0, tokens.border_strong)
                .child(
                    text(key)
                        .font(TextStyle::new(10.5, 500.0).mono())
                        .color(tokens.fg_secondary),
                ),
        )
}

/// Builds the global pointer-anchored right-click Context Menu clamped safely inside the window.
pub fn build_context_menu_overlay(
    menu: &ContextMenuState,
    window_size: [f32; 2],
    tokens: &EnvironmentTokens,
    on_action: impl Fn(&mut DesktopApp, ContextMenuAction, &mut Tx) + Copy + 'static,
    on_close: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let est_w = menu
        .items
        .iter()
        .filter_map(|item| match item {
            ContextMenuEntry::Action { label, kbd, .. } => {
                let label_w: f32 = label
                    .chars()
                    .map(|ch| if ch.is_ascii() { 7.0 } else { 12.0 })
                    .sum();
                let kbd_w: f32 = kbd
                    .as_deref()
                    .map(|k| {
                        k.chars()
                            .map(|ch| if ch.is_ascii() { 6.5 } else { 10.5 })
                            .sum::<f32>()
                            + 24.0
                    })
                    .unwrap_or(0.0);
                Some(label_w + kbd_w + 32.0)
            }
            ContextMenuEntry::Divider => None,
        })
        .fold(112.0_f32, f32::max)
        .clamp(112.0, 260.0);
    let items_h: f32 = menu
        .items
        .iter()
        .map(|item| match item {
            ContextMenuEntry::Action { .. } => 30.0,
            ContextMenuEntry::Divider => 7.0,
        })
        .sum();
    let gaps_h = menu.items.len().saturating_sub(1) as f32 * app_kit::CONTEXT_MENU_ITEM_GAP;
    let est_h = (items_h + gaps_h + 12.0).max(52.0);
    let left = menu.x.clamp(8.0, (window_size[0] - est_w - 8.0).max(8.0));
    let top = menu.y.clamp(8.0, (window_size[1] - est_h - 8.0).max(8.0));

    let mut box_col = col()
        .key(CONTEXT_MENU_KEY)
        .role("menu")
        .absolute(left, top)
        .min_w(112.0)
        .max_w(260.0)
        .px(4.0)
        .py(4.0)
        .gap(app_kit::CONTEXT_MENU_ITEM_GAP)
        .radius(8.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong);

    for (idx, item) in menu.items.iter().enumerate() {
        match item {
            ContextMenuEntry::Divider => {
                box_col = box_col.child(
                    el().w_full()
                        .py(3.0)
                        .child(el().w_full().h(1.0).fill(tokens.border_hairline)),
                );
            }
            ContextMenuEntry::Action {
                label,
                kbd,
                danger,
                disabled,
                action,
            } => {
                let fg = if *disabled {
                    tokens.fg_muted
                } else if *danger {
                    tokens.err_fg
                } else {
                    tokens.terminal_fg
                };
                let hover = if *disabled {
                    Color::TRANSPARENT
                } else if *danger {
                    tokens.err_bg
                } else {
                    tokens.hover_bg
                };
                let mut item_row = row()
                    .key(format!("ctx-menu-item-{idx}"))
                    .role("button")
                    .label(label.clone())
                    .w_full()
                    .px(10.0)
                    .py(6.0)
                    .gap(12.0)
                    .items_center()
                    .radius(5.0)
                    .hover_fill(hover)
                    .child(
                        text(label.clone())
                            .font(TextStyle::new(11.5, 400.0))
                            .color(fg)
                            .single_line(),
                    );
                if let Some(k) = kbd {
                    item_row = item_row.child(spacer()).child(
                        el().px(4.5)
                            .py(1.5)
                            .radius(3.0)
                            .fill(tokens.chrome_bg)
                            .border(1.0, tokens.border_hairline)
                            .child(
                                text(k.clone())
                                    .font(TextStyle::new(9.5, 500.0).mono())
                                    .color(tokens.fg_muted),
                            ),
                    );
                }
                if !*disabled {
                    let act = action.clone();
                    item_row = item_row.on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_action(app, act.clone(), tx);
                    });
                }
                box_col = box_col.child(item_row);
            }
        }
    }

    let overlay_motion = tokens.kit.motion.overlay;
    let box_col = box_col
        .transition(Transition::scale_anchor(0.96, Vec2::new(0.0, 0.0)))
        .motion(overlay_motion)
        .modal_tx(true, move |app: &mut DesktopApp, tx: &mut Tx| {
            on_close(app, tx);
        });

    overlays.push(
        el().key("vard-context-menu-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .child(box_col),
    );
}

/// Builds the secondary delete confirmation modal state for an SFTP file or directory entry.
pub fn sftp_delete_confirm_state(
    host_id: HostId,
    path: String,
    is_dir: bool,
    host_label: String,
    env: Environment,
) -> DeleteConfirmState {
    let badge = if env == Environment::Prod {
        "远端删除 · 生产环境"
    } else {
        "远端删除"
    }
    .to_owned();
    let (title, desc) = if is_dir {
        (
            "确认递归删除远端目录？".to_owned(),
            "将递归删除该目录及其包含的所有子目录和文件（软链接仅移除链接本身，不删除指向目标），此操作无法撤销。".to_owned(),
        )
    } else {
        (
            "确认永久删除远端文件？".to_owned(),
            "将直接删除远端文件，无法撤销。".to_owned(),
        )
    };
    DeleteConfirmState {
        badge,
        env: Some(env),
        host_name: Some(host_label),
        title,
        desc,
        target_text: path.clone(),
        target: PendingDeleteTarget::SftpEntry {
            host_id,
            path,
            is_dir,
        },
    }
}

/// Builds the Universal Secondary Delete Confirmation Modal (2px red top bar, Host/Env pill,
/// safe default `Cancel (Esc)` primary button; `Enter` NEVER triggers delete).
pub fn build_delete_confirm_overlay(
    spec: &DeleteConfirmState,
    tokens: &EnvironmentTokens,
    on_cancel: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_confirm: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let prod_b = EnvironmentTokens::badge_for(Environment::Prod, tokens.dark);
    let mut badges_row = row().gap(6.0).items_center().child(
        el().px(6.0).py(2.0).radius(4.0).fill(prod_b.bg).child(
            text(spec.badge.clone())
                .font(TextStyle::new(9.5, 600.0).mono())
                .color(prod_b.fg),
        ),
    );
    if let Some(env) = spec.env {
        let eb = EnvironmentTokens::badge_for(env, tokens.dark);
        let lbl = match &spec.host_name {
            Some(hn) => format!("{} · {hn}", eb.label),
            None => eb.label.to_owned(),
        };
        badges_row = badges_row.child(
            el().px(6.0).py(2.0).radius(4.0).fill(eb.bg).child(
                text(lbl)
                    .font(TextStyle::new(9.5, 600.0).mono())
                    .color(eb.fg),
            ),
        );
    }

    let confirm_body = col()
        .key("vard-confirm-delete-body-scroll")
        .w_full()
        .shrink()
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            col()
                .w_full()
                .px(20.0)
                .pt(18.0)
                .pb(14.0)
                .gap(14.0)
                .child(
                    col()
                        .w_full()
                        .gap(6.0)
                        .child(badges_row)
                        .child(
                            text(spec.title.clone())
                                .font(TextStyle::new(14.0, 600.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text(spec.desc.clone())
                                .font(TextStyle::new(12.0, 400.0).lh(18.0))
                                .color(tokens.fg_secondary)
                                .wrap(),
                        ),
                )
                .child(
                    el().w_full()
                        .px(12.0)
                        .py(9.0)
                        .radius(8.0)
                        .fill(tokens.surface_bg)
                        .border(1.0, prod_b.dot.alpha(0.32))
                        .child(
                            text(spec.target_text.clone())
                                .font(TextStyle::new(11.5, 500.0).mono())
                                .color(tokens.err_fg)
                                .wrap(),
                        ),
                ),
        );

    let card = col()
        .key(CONFIRM_DELETE_MODAL_KEY)
        .w_full()
        .max_w(440.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(confirm_body)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .px(20.0)
                .py(12.0)
                .gap(8.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(spacer())
                .child(
                    el().key("vard-confirm-delete-cancel")
                        .role("button")
                        .label("取消删除")
                        .px(13.0)
                        .py(6.5)
                        .radius(6.0)
                        .fill(tokens.btn_primary_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_cancel(app, tx);
                        })
                        .child(
                            text("取消 (Esc)")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.btn_primary_fg),
                        ),
                )
                .child(
                    el().key("vard-confirm-delete-ok")
                        .role("button")
                        .label("确认删除")
                        .px(13.0)
                        .py(6.5)
                        .radius(6.0)
                        .fill(Color::srgb(0xEF4444).alpha(0.18))
                        .border(1.0, Color::srgb(0xEF4444).alpha(0.45))
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_confirm(app, tx);
                        })
                        .child(
                            text("确认删除")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.err_fg),
                        ),
                ),
        );

    push_centered_modal_opts(
        "vard-confirm-delete",
        card,
        tokens,
        false,
        on_cancel,
        overlays,
    );
}

const DEFAULT_RELEASES_DOWNLOAD_URL: &str = "https://github.com/xiaojun48264/Vard/releases/latest";

/// Formats a UTC Unix timestamp (seconds) as `YYYY-MM-DD HH:MM UTC` using pure integer arithmetic.
pub fn format_unix_epoch_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02} UTC")
}

/// Formats byte counts cleanly for update download progress (`B` / `KB` / `MB` / `GB`).
pub fn format_update_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn format_version_display(ver: &str) -> String {
    let trimmed = ver.trim();
    if trimmed.is_empty() {
        format!("v{}", env!("CARGO_PKG_VERSION"))
    } else if trimmed.starts_with('v') || trimmed.starts_with('V') {
        trimmed.to_owned()
    } else {
        format!("v{trimmed}")
    }
}

fn build_release_notes_lines(notes_md: &str, tokens: &EnvironmentTokens) -> El {
    let mut list = col().w_full().min_w(0.0).gap(5.0);
    for (idx, raw_line) in notes_md.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            list = list.child(el().key(format!("update-note-gap-{idx}")).h(4.0));
            continue;
        }
        if let Some(heading) = trimmed
            .strip_prefix("### ")
            .or_else(|| trimmed.strip_prefix("## "))
            .or_else(|| trimmed.strip_prefix("# "))
        {
            list = list.child(
                col()
                    .key(format!("update-note-h-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .pt(if idx == 0 { 0.0 } else { 4.0 })
                    .child(
                        text(heading.trim().to_owned())
                            .font(TextStyle::new(11.5, 600.0).lh(16.0))
                            .color(tokens.terminal_fg)
                            .w_full()
                            .wrap(),
                    ),
            );
        } else if let Some(item) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .or_else(|| trimmed.strip_prefix("• "))
        {
            list = list.child(
                row()
                    .key(format!("update-note-li-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .items_start()
                    .child(
                        text("•")
                            .font(TextStyle::new(11.0, 600.0).lh(16.0))
                            .color(tokens.fg_muted),
                    )
                    .child(
                        col().w(0.0).grow(1.0).min_w(0.0).child(
                            text(item.trim().to_owned())
                                .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                .color(tokens.fg_secondary)
                                .w_full()
                                .wrap(),
                        ),
                    ),
            );
        } else {
            list = list.child(
                col()
                    .key(format!("update-note-p-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .child(
                        text(trimmed.to_owned())
                            .font(TextStyle::new(11.0, 400.0).lh(16.0))
                            .color(tokens.fg_secondary)
                            .w_full()
                            .wrap(),
                    ),
            );
        }
    }
    list
}

fn build_about_update_settings_tab(
    update_settings: &UpdateSettings,
    update_status: &UpdateStatusProjection,
    tokens: &EnvironmentTokens,
    on_update_command: fn(&mut DesktopApp, AppCommand, &mut Tx),
) -> El {
    let current_ver = format_version_display(&update_status.current_version);
    let launcher_ver = update_status
        .launcher_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(format_version_display);
    let last_checked_text = match (
        update_status.last_checked_epoch_secs,
        launcher_ver.as_deref(),
    ) {
        (Some(ts), Some(lv)) if lv != current_ver => {
            format!("启动器 {lv} · 上次检查：{}", format_unix_epoch_utc(ts))
        }
        (Some(ts), _) => format!("上次检查：{}", format_unix_epoch_utc(ts)),
        (None, Some(lv)) if lv != current_ver => format!("启动器 {lv} · 尚未检查更新"),
        (None, _) => "尚未检查更新".to_owned(),
    };

    let requires_installer = update_status.phase == UpdatePhase::InstallerRequired
        || (update_status.phase == UpdatePhase::Available
            && update_status.update_kind == Some(UpdateKind::Installer));
    let is_busy = matches!(
        update_status.phase,
        UpdatePhase::Checking | UpdatePhase::Downloading | UpdatePhase::Verifying
    );

    let (badge_label, badge_bg, badge_fg) = match update_status.phase {
        UpdatePhase::Idle => ("未检查".to_owned(), tokens.chrome_bg, tokens.fg_muted),
        UpdatePhase::Checking => ("检查中…".to_owned(), tokens.chrome_bg, tokens.fg_secondary),
        UpdatePhase::UpToDate => ("已是最新版本".to_owned(), tokens.ok_bg, tokens.ok_fg),
        UpdatePhase::Available if requires_installer => {
            ("需安装包升级".to_owned(), tokens.warn_bg, tokens.warn_fg)
        }
        UpdatePhase::Available => {
            let lbl = match update_status.available_version.as_deref() {
                Some(v) => format!("新版本 {}", format_version_display(v)),
                None => "发现新版本".to_owned(),
            };
            (lbl, tokens.switch_on_bg.alpha(0.16), tokens.switch_on_bg)
        }
        UpdatePhase::Downloading => (
            "正在下载".to_owned(),
            tokens.switch_on_bg.alpha(0.16),
            tokens.switch_on_bg,
        ),
        UpdatePhase::Verifying => ("正在校验".to_owned(), tokens.warn_bg, tokens.warn_fg),
        UpdatePhase::ReadyToRestart => ("已就绪 · 待重启".to_owned(), tokens.ok_bg, tokens.ok_fg),
        UpdatePhase::InstallerRequired => {
            ("需安装包升级".to_owned(), tokens.warn_bg, tokens.warn_fg)
        }
        UpdatePhase::Error => ("更新异常".to_owned(), tokens.err_bg, tokens.err_fg),
    };

    let mut action_row = row().w_full().gap(8.0).items_center();
    match update_status.phase {
        UpdatePhase::Checking => {
            action_row = action_row.child(
                row()
                    .key(SETTINGS_UPDATE_CHECK_BTN_KEY)
                    .h(28.0)
                    .px(12.0)
                    .gap(6.0)
                    .radius(6.0)
                    .items_center()
                    .fill(tokens.hover_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        Spinner::new()
                            .size(12.0)
                            .color(tokens.fg_secondary)
                            .build(&tokens.kit),
                    )
                    .child(
                        text("正在检查更新…")
                            .font(TextStyle::new(11.5, 500.0))
                            .color(tokens.fg_secondary)
                            .single_line(),
                    ),
            );
        }
        UpdatePhase::Downloading | UpdatePhase::Verifying => {
            let busy_text = if update_status.phase == UpdatePhase::Verifying {
                "正在校验签名与完整性…"
            } else {
                "正在后台下载更新…"
            };
            action_row = action_row.child(
                row()
                    .key(SETTINGS_UPDATE_CHECK_BTN_KEY)
                    .h(28.0)
                    .px(12.0)
                    .gap(6.0)
                    .radius(6.0)
                    .items_center()
                    .fill(tokens.hover_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        Spinner::new()
                            .size(12.0)
                            .color(tokens.switch_on_bg)
                            .build(&tokens.kit),
                    )
                    .child(
                        text(busy_text)
                            .font(TextStyle::new(11.5, 500.0))
                            .color(tokens.fg_secondary)
                            .single_line(),
                    ),
            );
        }
        UpdatePhase::ReadyToRestart => {
            action_row = action_row
                .child(
                    el().key(SETTINGS_UPDATE_RESTART_BTN_KEY)
                        .role("button")
                        .label("立即重启并更新")
                        .h(28.0)
                        .px(13.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.btn_primary_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_update_command(app, AppCommand::ApplyStagedUpdateAndRestart, tx);
                        })
                        .child(
                            text("立即重启并更新")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.btn_primary_fg)
                                .single_line(),
                        ),
                )
                .child(
                    el().key(SETTINGS_UPDATE_CHECK_BTN_KEY)
                        .role("button")
                        .label("检查更新")
                        .h(28.0)
                        .px(11.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_update_command(app, AppCommand::CheckForUpdates, tx);
                        })
                        .child(
                            text("检查更新")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                );
        }
        UpdatePhase::Available if !requires_installer => {
            action_row = action_row.child(
                el().key(SETTINGS_UPDATE_DOWNLOAD_BTN_KEY)
                    .role("button")
                    .label("下载更新")
                    .h(28.0)
                    .px(13.0)
                    .radius(6.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.btn_primary_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_update_command(app, AppCommand::DownloadAvailableUpdate, tx);
                    })
                    .child(
                        text("下载更新")
                            .font(TextStyle::new(11.5, 600.0))
                            .color(tokens.btn_primary_fg)
                            .single_line(),
                    ),
            );
            if let Some(ver) = update_status.available_version.clone() {
                action_row = action_row.child(
                    el().key(SETTINGS_UPDATE_SKIP_BTN_KEY)
                        .role("button")
                        .label("跳过此版本")
                        .h(28.0)
                        .px(11.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_update_command(
                                app,
                                AppCommand::SkipUpdateVersion {
                                    version: ver.clone(),
                                },
                                tx,
                            );
                        })
                        .child(
                            text("跳过此版本")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                );
            }
            action_row = action_row.child(
                el().key(SETTINGS_UPDATE_CHECK_BTN_KEY)
                    .role("button")
                    .label("检查更新")
                    .h(28.0)
                    .px(10.0)
                    .radius(6.0)
                    .items_center()
                    .justify_center()
                    .fill(Color::TRANSPARENT)
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_update_command(app, AppCommand::CheckForUpdates, tx);
                    })
                    .child(
                        text("检查更新")
                            .font(TextStyle::new(11.0, 500.0))
                            .color(tokens.fg_muted)
                            .single_line(),
                    ),
            );
        }
        UpdatePhase::InstallerRequired | UpdatePhase::Available => {
            let download_url = update_status
                .installer_url
                .as_deref()
                .map(str::trim)
                .filter(|u| app_kernel::is_valid_https_url(u))
                .unwrap_or(DEFAULT_RELEASES_DOWNLOAD_URL)
                .to_owned();
            action_row = action_row.child(
                el().key(SETTINGS_UPDATE_INSTALLER_BTN_KEY)
                    .role("button")
                    .label("前往下载安装包")
                    .h(28.0)
                    .px(13.0)
                    .radius(6.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.btn_primary_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_update_command(
                            app,
                            AppCommand::OpenExternalUrl {
                                url: download_url.clone(),
                            },
                            tx,
                        );
                    })
                    .child(
                        text("前往下载安装包")
                            .font(TextStyle::new(11.5, 600.0))
                            .color(tokens.btn_primary_fg)
                            .single_line(),
                    ),
            );
            if let Some(ver) = update_status.available_version.clone() {
                action_row = action_row.child(
                    el().key(SETTINGS_UPDATE_SKIP_BTN_KEY)
                        .role("button")
                        .label("跳过此版本")
                        .h(28.0)
                        .px(11.0)
                        .radius(6.0)
                        .items_center()
                        .justify_center()
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .hover_fill(tokens.hover_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_update_command(
                                app,
                                AppCommand::SkipUpdateVersion {
                                    version: ver.clone(),
                                },
                                tx,
                            );
                        })
                        .child(
                            text("跳过此版本")
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                );
            }
            action_row = action_row.child(
                el().key(SETTINGS_UPDATE_CHECK_BTN_KEY)
                    .role("button")
                    .label("检查更新")
                    .h(28.0)
                    .px(10.0)
                    .radius(6.0)
                    .items_center()
                    .justify_center()
                    .fill(Color::TRANSPARENT)
                    .hover_fill(tokens.hover_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_update_command(app, AppCommand::CheckForUpdates, tx);
                    })
                    .child(
                        text("检查更新")
                            .font(TextStyle::new(11.0, 500.0))
                            .color(tokens.fg_muted)
                            .single_line(),
                    ),
            );
        }
        UpdatePhase::Idle | UpdatePhase::UpToDate | UpdatePhase::Error => {
            action_row = action_row.child(
                el().key(SETTINGS_UPDATE_CHECK_BTN_KEY)
                    .role("button")
                    .label("检查更新")
                    .h(28.0)
                    .px(13.0)
                    .radius(6.0)
                    .items_center()
                    .justify_center()
                    .fill(tokens.btn_primary_bg)
                    .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                        on_update_command(app, AppCommand::CheckForUpdates, tx);
                    })
                    .child(
                        text("检查更新")
                            .font(TextStyle::new(11.5, 600.0))
                            .color(tokens.btn_primary_fg)
                            .single_line(),
                    ),
            );
        }
    }

    let summary_card = col()
        .key("settings-update-overview-card")
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(12.0)
        .gap(10.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .items_center()
                .child(
                    el().size(32.0, 32.0)
                        .radius(7.0)
                        .fill(Color::srgb(0x131317))
                        .border(1.0, Color::srgb(0x3F3F46))
                        .items_center()
                        .justify_center()
                        .child(icon(&icons::BRAND_MARK, 18.0).color(Color::srgb(0xF4F4F5))),
                )
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            row()
                                .gap(6.0)
                                .items_center()
                                .child(
                                    text("Vard")
                                        .font(TextStyle::new(13.0, 600.0))
                                        .color(tokens.terminal_fg)
                                        .single_line(),
                                )
                                .child(
                                    text(current_ver)
                                        .key(SETTINGS_UPDATE_VERSION_KEY)
                                        .font(TextStyle::new(11.5, 500.0).mono())
                                        .color(tokens.fg_secondary)
                                        .single_line(),
                                ),
                        )
                        .child(
                            text(last_checked_text)
                                .key(SETTINGS_UPDATE_LAST_CHECKED_KEY)
                                .font(TextStyle::new(10.5, 400.0).mono())
                                .color(tokens.fg_muted)
                                .truncate(),
                        ),
                )
                .child(
                    el().key(SETTINGS_UPDATE_STATUS_BADGE_KEY)
                        .px(7.0)
                        .py(3.0)
                        .radius(4.0)
                        .fill(badge_bg)
                        .child(
                            text(badge_label)
                                .font(TextStyle::new(10.0, 600.0).mono())
                                .color(badge_fg)
                                .single_line(),
                        ),
                ),
        )
        .child(action_row);

    let mut body = col()
        .key("settings-tab-body-about-update")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(summary_card);

    // Rollback notice banner when thin-launcher recovered from a failed staged boot.
    if let Some(failed_ver) = update_status.rolled_back_from_version.as_deref()
        && !failed_ver.trim().is_empty()
    {
        body = body.child(
            row()
                .key(SETTINGS_UPDATE_ROLLBACK_BANNER_KEY)
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(9.0)
                .gap(8.0)
                .radius(8.0)
                .items_start()
                .fill(tokens.warn_bg)
                .border(1.0, tokens.warn_fg.alpha(0.35))
                .child(
                    col().w(0.0).grow(1.0).min_w(0.0).child(
                        text(format!(
                            "检测到版本 {} 启动异常，已自动回滚至当前稳定版本。",
                            format_version_display(failed_ver)
                        ))
                        .font(TextStyle::new(11.0, 500.0).lh(16.0))
                        .color(tokens.warn_fg)
                        .w_full()
                        .wrap(),
                    ),
                ),
        );
    }

    // Actionable Simplified Chinese error notice banner.
    if let Some(err_msg) = update_status.last_error.as_deref()
        && !err_msg.trim().is_empty()
    {
        body = body.child(
            row()
                .key(SETTINGS_UPDATE_ERROR_BANNER_KEY)
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(9.0)
                .gap(8.0)
                .radius(8.0)
                .items_start()
                .fill(tokens.err_bg)
                .border(1.0, tokens.err_fg.alpha(0.35))
                .child(
                    col().w(0.0).grow(1.0).min_w(0.0).child(
                        text(err_msg.to_owned())
                            .font(TextStyle::new(11.0, 400.0).lh(16.0))
                            .color(tokens.err_fg)
                            .w_full()
                            .wrap(),
                    ),
                ),
        );
    }

    // Determinate progress bar during Downloading / Verifying.
    if matches!(
        update_status.phase,
        UpdatePhase::Downloading | UpdatePhase::Verifying
    ) {
        let target_ver = update_status
            .available_version
            .as_deref()
            .map(format_version_display)
            .unwrap_or_else(|| "新版本".to_owned());
        let (frac, left_lbl, right_lbl, bar_color) =
            if update_status.phase == UpdatePhase::Verifying {
                (
                    1.0_f32,
                    format!("正在校验 {target_ver} 签名与文件完整性…"),
                    "100%".to_owned(),
                    tokens.warn_fg,
                )
            } else {
                let total = update_status.total_bytes.unwrap_or(0);
                let frac = if total > 0 {
                    (update_status.downloaded_bytes as f64 / total as f64).clamp(0.0, 1.0) as f32
                } else {
                    0.08
                };
                let pct = (frac * 100.0).round() as u32;
                let detail = if total > 0 {
                    format!(
                        "{} / {} · {pct}%",
                        format_update_bytes(update_status.downloaded_bytes),
                        format_update_bytes(total)
                    )
                } else {
                    format_update_bytes(update_status.downloaded_bytes)
                };
                (
                    frac,
                    format!("正在下载 {target_ver}"),
                    detail,
                    tokens.switch_on_bg,
                )
            };

        let bar_track = row()
            .key(SETTINGS_UPDATE_PROGRESS_BAR_KEY)
            .w_full()
            .h(6.0)
            .radius(3.0)
            .fill(tokens.hover_bg)
            .clip_soft(3.0)
            .child(el().w(0.0).grow(frac.max(0.02)).h_full().fill(bar_color))
            .child(el().w(0.0).grow((1.0 - frac).max(0.0)).h_full());

        body = body.child(
            col()
                .key(SETTINGS_UPDATE_PROGRESS_CARD_KEY)
                .w_full()
                .min_w(0.0)
                .px(14.0)
                .py(11.0)
                .gap(7.0)
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .items_center()
                        .child(
                            text(left_lbl)
                                .font(TextStyle::new(11.5, 500.0))
                                .color(tokens.terminal_fg)
                                .truncate()
                                .grow(1.0)
                                .shrink(),
                        )
                        .child(
                            text(right_lbl)
                                .font(TextStyle::new(10.5, 500.0).mono())
                                .color(tokens.fg_secondary)
                                .single_line(),
                        ),
                )
                .child(bar_track),
        );
    }

    // Release notes card when an update or staged release has release notes.
    if matches!(
        update_status.phase,
        UpdatePhase::Available
            | UpdatePhase::Downloading
            | UpdatePhase::Verifying
            | UpdatePhase::ReadyToRestart
            | UpdatePhase::InstallerRequired
    ) && let Some(notes_md) = update_status
        .release_notes_md
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let notes_ver = update_status
            .staged_version
            .as_deref()
            .or(update_status.available_version.as_deref())
            .map(format_version_display)
            .unwrap_or_default();
        let published_date = update_status
            .published_at
            .as_deref()
            .and_then(|s| s.split('T').next())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);

        let mut notes_header = row().w_full().gap(6.0).items_center().child(
            text("更新说明")
                .font(TextStyle::new(12.0, 600.0))
                .color(tokens.terminal_fg)
                .single_line(),
        );
        if !notes_ver.is_empty() {
            notes_header = notes_header.child(
                el().px(5.0)
                    .py(1.5)
                    .radius(4.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(
                        text(notes_ver)
                            .font(TextStyle::new(10.0, 500.0).mono())
                            .color(tokens.fg_secondary)
                            .single_line(),
                    ),
            );
        }
        if let Some(date_str) = published_date {
            notes_header = notes_header.child(spacer()).child(
                text(date_str)
                    .font(TextStyle::new(10.0, 400.0).mono())
                    .color(tokens.fg_muted)
                    .single_line(),
            );
        }

        let notes_scroll = col()
            .key(SETTINGS_UPDATE_NOTES_SCROLL_KEY)
            .w_full()
            .min_w(0.0)
            .max_h(140.0)
            .min_h(0.0)
            .px(10.0)
            .py(8.0)
            .radius(6.0)
            .fill(tokens.chrome_bg)
            .border(1.0, tokens.border_hairline)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(build_release_notes_lines(notes_md, tokens));

        body = body.child(
            col()
                .key(SETTINGS_UPDATE_NOTES_CARD_KEY)
                .w_full()
                .min_w(0.0)
                .px(14.0)
                .py(12.0)
                .gap(8.0)
                .radius(8.0)
                .fill(tokens.surface_bg)
                .border(1.0, tokens.border_hairline)
                .child(notes_header)
                .child(notes_scroll),
        );
    }

    // Update preferences card: Channel segmented control + Auto-check square switch.
    let channel_idx = match update_settings.channel {
        UpdateChannel::Stable => 0usize,
        UpdateChannel::Beta => 1usize,
    };
    let channel_indicator = el()
        .key(SETTINGS_UPDATE_CHANNEL_INDICATOR_KEY)
        .h(22.0)
        .radius(5.0)
        .fill(tokens.active_bg)
        .motion(tokens.kit.motion.control)
        .a11y_hidden()
        .grid_cell(channel_idx);

    let channel_options: [(usize, UpdateChannel, &'static str); 2] = [
        (
            0,
            UpdateChannel::Stable,
            SETTINGS_UPDATE_CHANNEL_STABLE_BTN_KEY,
        ),
        (1, UpdateChannel::Beta, SETTINGS_UPDATE_CHANNEL_BETA_BTN_KEY),
    ];
    let mut channel_segment = row()
        .key(SETTINGS_UPDATE_CHANNEL_SEGMENT_KEY)
        .h(28.0)
        .px(2.0)
        .py(2.0)
        .gap(2.0)
        .radius(6.0)
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_hairline)
        .items_center()
        .equal_columns(2)
        .child(channel_indicator);

    for (idx, chan, key) in channel_options {
        let active = update_settings.channel == chan;
        let label = chan.label_zh();
        let next_settings = UpdateSettings {
            channel: chan,
            ..update_settings.clone()
        };
        channel_segment = channel_segment.child(
            el().key(key)
                .role("tab")
                .label(label)
                .h(22.0)
                .px(10.0)
                .radius(5.0)
                .items_center()
                .justify_center()
                .fill(Color::TRANSPARENT)
                .hover_fill(if active || is_busy {
                    Color::TRANSPARENT
                } else {
                    tokens.hover_bg
                })
                .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                    if !active && !is_busy {
                        on_update_command(
                            app,
                            AppCommand::UpdateSettingsChanged(next_settings.clone()),
                            tx,
                        );
                    }
                })
                .grid_cell(idx)
                .child(
                    text(label)
                        .font(TextStyle::new(11.0, if active { 600.0 } else { 400.0 }))
                        .color(if active {
                            tokens.terminal_fg
                        } else {
                            tokens.fg_secondary
                        })
                        .single_line(),
                ),
        );
    }

    let auto_check_enabled = update_settings.auto_check_enabled;
    let toggled_auto_settings = UpdateSettings {
        auto_check_enabled: !auto_check_enabled,
        ..update_settings.clone()
    };

    let mut prefs_card = col()
        .key("settings-update-prefs-card")
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(12.0)
        .gap(12.0)
        .radius(8.0)
        .fill(tokens.surface_bg)
        .border(1.0, tokens.border_hairline)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(3.0)
                        .child(
                            text("更新通道")
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("稳定版仅接收正式发布版本；测试版可提前体验预发布更新。")
                                .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(channel_segment),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(3.0)
                        .child(
                            text("自动检查更新")
                                .font(TextStyle::new(12.0, 500.0))
                                .color(tokens.terminal_fg),
                        )
                        .child(
                            text("启动后定期在后台检查新版本，不打断当前终端输入。")
                                .font(TextStyle::new(11.0, 400.0).lh(16.0))
                                .color(tokens.fg_muted)
                                .w_full()
                                .wrap(),
                        ),
                )
                .child(
                    app_kit::square_switch(auto_check_enabled, tokens)
                        .key(SETTINGS_UPDATE_AUTO_CHECK_TOGGLE_KEY)
                        .label("自动检查更新")
                        .hide_label()
                        .on_toggle_tx(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_update_command(
                                app,
                                AppCommand::UpdateSettingsChanged(toggled_auto_settings.clone()),
                                tx,
                            );
                        })
                        .build(&tokens.kit),
                ),
        );

    if let Some(skipped) = update_settings
        .skipped_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let cleared_settings = UpdateSettings {
            skipped_version: None,
            ..update_settings.clone()
        };
        prefs_card = prefs_card
            .child(el().w_full().h(1.0).fill(tokens.border_hairline))
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .items_center()
                    .child(
                        text(format!("已跳过版本：{}", format_version_display(skipped)))
                            .font(TextStyle::new(11.0, 400.0).mono())
                            .color(tokens.fg_muted)
                            .truncate()
                            .grow(1.0)
                            .shrink(),
                    )
                    .child(
                        el().key(SETTINGS_UPDATE_CLEAR_SKIPPED_BTN_KEY)
                            .role("button")
                            .label("恢复提示")
                            .px(8.0)
                            .py(4.0)
                            .radius(5.0)
                            .fill(tokens.chrome_bg)
                            .border(1.0, tokens.border_hairline)
                            .hover_fill(tokens.hover_bg)
                            .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                                on_update_command(
                                    app,
                                    AppCommand::UpdateSettingsChanged(cleared_settings.clone()),
                                    tx,
                                );
                            })
                            .child(
                                text("恢复提示")
                                    .font(TextStyle::new(10.5, 500.0))
                                    .color(tokens.fg_secondary)
                                    .single_line(),
                            ),
                    ),
            );
    }

    body.child(prefs_card)
}

/// Builds the Safe Restart Confirmation Modal (`click_outside = false`, `.clip_soft(12.0)`,
/// `Enter` NEVER auto-confirms) shown before restarting into a staged update while active
/// production **Panes** or in-flight SFTP transfers exist.
pub fn build_update_restart_confirm_overlay(
    spec: &UpdateRestartConfirmState,
    tokens: &EnvironmentTokens,
    on_cancel: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    on_confirm: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let prod_b = EnvironmentTokens::badge_for(Environment::Prod, tokens.dark);
    let warn_b = EnvironmentTokens::badge_for(Environment::Staging, tokens.dark);
    let target_ver = format_version_display(&spec.staged_version);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .px(20.0)
        .pt(18.0)
        .pb(14.0)
        .gap(12.0)
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(
                    row()
                        .gap(6.0)
                        .items_center()
                        .child(
                            el().px(6.0)
                                .py(2.0)
                                .radius(4.0)
                                .fill(warn_b.bg)
                                .child(
                                    text("重启更新确认")
                                        .font(TextStyle::new(9.5, 600.0).mono())
                                        .color(warn_b.fg),
                                ),
                        )
                        .child(
                            el().px(6.0)
                                .py(2.0)
                                .radius(4.0)
                                .fill(tokens.chrome_bg)
                                .border(1.0, tokens.border_hairline)
                                .child(
                                    text(target_ver.clone())
                                        .font(TextStyle::new(9.5, 600.0).mono())
                                        .color(tokens.fg_secondary),
                                ),
                        ),
                )
                .child(
                    text(format!("确认立即重启并升级至 {target_ver}？"))
                        .font(TextStyle::new(14.0, 600.0))
                        .color(tokens.terminal_fg)
                        .w_full()
                        .wrap(),
                )
                .child(
                    text("重启前将自动保存所有未落盘的凭据与工作区布局，但当前活动会话与文件传输将被中断。")
                        .font(TextStyle::new(11.5, 400.0).lh(17.0))
                        .color(tokens.fg_secondary)
                        .w_full()
                        .wrap(),
                ),
        );

    if !spec.active_prod_panes.is_empty() {
        let mut prod_box = col()
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(9.0)
            .gap(6.0)
            .radius(8.0)
            .fill(tokens.surface_bg)
            .border(1.0, prod_b.dot.alpha(0.35))
            .child(
                row()
                    .gap(6.0)
                    .items_center()
                    .child(
                        el().px(5.0).py(1.5).radius(3.0).fill(prod_b.bg).child(
                            text(prod_b.label)
                                .font(TextStyle::new(9.5, 600.0).mono())
                                .color(prod_b.fg),
                        ),
                    )
                    .child(
                        text(format!(
                            "活动生产环境窗格（{}）",
                            spec.active_prod_panes.len()
                        ))
                        .font(TextStyle::new(11.0, 600.0))
                        .color(tokens.terminal_fg),
                    ),
            );
        for (idx, label) in spec.active_prod_panes.iter().enumerate() {
            prod_box = prod_box.child(
                row()
                    .key(format!("update-restart-prod-pane-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .items_center()
                    .child(el().size(5.0, 5.0).radius(2.5).fill(prod_b.dot))
                    .child(
                        text(label.clone())
                            .font(TextStyle::new(11.0, 500.0).mono())
                            .color(tokens.terminal_fg)
                            .truncate()
                            .grow(1.0)
                            .shrink(),
                    ),
            );
        }
        content = content.child(prod_box);
    }

    if !spec.active_sftp_transfers.is_empty() {
        let mut sftp_box = col()
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(9.0)
            .gap(6.0)
            .radius(8.0)
            .fill(tokens.surface_bg)
            .border(1.0, warn_b.dot.alpha(0.35))
            .child(
                text(format!(
                    "进行中的 SFTP 传输（{}）",
                    spec.active_sftp_transfers.len()
                ))
                .font(TextStyle::new(11.0, 600.0))
                .color(tokens.warn_fg),
            );
        for (idx, item) in spec.active_sftp_transfers.iter().enumerate() {
            sftp_box = sftp_box.child(
                text(item.clone())
                    .key(format!("update-restart-sftp-{idx}"))
                    .font(TextStyle::new(11.0, 400.0).mono())
                    .color(tokens.fg_secondary)
                    .w_full()
                    .truncate(),
            );
        }
        content = content.child(sftp_box);
    }

    let confirm_body = col()
        .key("vard-update-restart-confirm-body-scroll")
        .w_full()
        .min_w(0.0)
        .max_h(320.0)
        .shrink()
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content);

    let card = col()
        .key(UPDATE_RESTART_CONFIRM_MODAL_KEY)
        .w_full()
        .max_w(460.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(confirm_body)
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .px(20.0)
                .py(12.0)
                .gap(8.0)
                .items_center()
                .fill(tokens.chrome_bg)
                .child(spacer())
                .child(
                    el().key(UPDATE_RESTART_CONFIRM_CANCEL_BTN_KEY)
                        .role("button")
                        .label("取消重启")
                        .px(13.0)
                        .py(6.5)
                        .radius(6.0)
                        .fill(tokens.btn_primary_bg)
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_cancel(app, tx);
                        })
                        .child(
                            text("取消 (Esc)")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.btn_primary_fg)
                                .single_line(),
                        ),
                )
                .child(
                    el().key(UPDATE_RESTART_CONFIRM_OK_BTN_KEY)
                        .role("button")
                        .label("确认重启并更新")
                        .px(13.0)
                        .py(6.5)
                        .radius(6.0)
                        .fill(Color::srgb(0xEF4444).alpha(0.18))
                        .border(1.0, Color::srgb(0xEF4444).alpha(0.45))
                        .on_press(move |app: &mut DesktopApp, tx: &mut Tx| {
                            on_confirm(app, tx);
                        })
                        .child(
                            text("确认重启并更新")
                                .font(TextStyle::new(11.5, 600.0))
                                .color(tokens.err_fg)
                                .single_line(),
                        ),
                ),
        );

    push_centered_modal_opts(
        "vard-update-restart-confirm",
        card,
        tokens,
        false,
        on_cancel,
        overlays,
    );
}

fn push_centered_modal(
    card: El,
    tokens: &EnvironmentTokens,
    on_dismiss: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    push_centered_modal_opts(
        "vard-centered-modal",
        card,
        tokens,
        true,
        on_dismiss,
        overlays,
    );
}

pub(crate) fn push_centered_modal_opts(
    key_prefix: &'static str,
    card: El,
    tokens: &EnvironmentTokens,
    click_outside: bool,
    on_dismiss: impl Fn(&mut DesktopApp, &mut Tx) + Copy + 'static,
    overlays: &mut Vec<El>,
) {
    let overlay_motion = tokens.kit.motion.overlay;
    let scrim = el()
        .key(format!("{key_prefix}-scrim"))
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(Color::srgb(0x000000).alpha(if tokens.dark { 0.62 } else { 0.38 }))
        .transition(Transition::opacity())
        .motion(overlay_motion)
        .a11y_hidden();

    let modal_card = card
        .transition(Transition::scale(0.96))
        .motion(overlay_motion)
        .modal_tx(click_outside, move |app: &mut DesktopApp, tx: &mut Tx| {
            on_dismiss(app, tx);
        });

    let layer_box = col()
        .key(format!("{key_prefix}-layer"))
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .items_center()
        .justify_center()
        .py(16.0)
        .px(16.0)
        .child(modal_card);

    overlays.push(scrim);
    overlays.push(layer_box);
}

/// Modal state for saving the active **Tab** layout as a named Vault workspace preset.
#[derive(Clone, Debug, Default)]
pub struct WorkspacePresetModalState {
    pub name_edit: TextEdit,
    pub selected_tunnels: Vec<app_kernel::TunnelId>,
    pub validation_error: Option<String>,
}

impl WorkspacePresetModalState {
    pub fn open_for(default_name: String, default_tunnels: Vec<app_kernel::TunnelId>) -> Self {
        let mut name_edit = TextEdit::default();
        name_edit.replace_text(&default_name);
        Self {
            name_edit,
            selected_tunnels: default_tunnels,
            validation_error: None,
        }
    }
}

pub fn build_workspace_preset_modal(
    modal: &WorkspacePresetModalState,
    tunnels: &[app_kernel::TunnelSpec],
    tokens: &EnvironmentTokens,
    overlays: &mut Vec<El>,
) {
    let name_input = TextInput::new(&modal.name_edit)
        .label("预设名称")
        .placeholder("例如：生产巡检三联屏")
        .plain()
        .width(None)
        .height(24.0)
        .text_style(TextStyle::new(12.0, 400.0).lh(18.0))
        .on_edit(|app: &mut DesktopApp| {
            &mut app
                .app_state
                .shell_ui
                .workspace_preset_modal
                .as_mut()
                .expect("workspace preset modal open")
                .name_edit
        })
        .on_change(|app: &mut DesktopApp, _tx: &mut Tx| {
            if let Some(m) = app.app_state.shell_ui.workspace_preset_modal.as_mut() {
                m.validation_error = None;
            }
        })
        .on_submit(|app: &mut DesktopApp, tx: &mut Tx| {
            if let Some(m) = app.app_state.shell_ui.workspace_preset_modal.as_ref() {
                let name = m.name_edit.text.trim().to_owned();
                let tunnel_ids = m.selected_tunnels.clone();
                app.dispatch_input(
                    crate::TickInput::Command(AppCommand::SaveCurrentTabAsWorkspacePreset {
                        name,
                        tunnel_ids,
                    }),
                    tx,
                );
            }
        })
        .build(&tokens.kit);

    let mut body = col()
        .w_full()
        .gap(10.0)
        .child(
            text("将当前标签页的精确分屏拓扑、已分配主机及关联隧道保存到凭据库，支持从侧边栏或 Cmd+K 一键启动。")
                .font(TextStyle::new(11.5, 400.0))
                .color(tokens.fg_muted)
                .w_full()
                .wrap(),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(
                    text("预设名称")
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.fg_secondary),
                )
                .child(
                    el().key(WORKSPACE_PRESET_NAME_INPUT_KEY)
                        .w_full()
                        .h(30.0)
                        .px(8.0)
                        .radius(5.0)
                        .fill(tokens.chrome_bg)
                        .border(1.0, tokens.border_strong)
                        .child(name_input),
                ),
        );

    if !tunnels.is_empty() {
        let mut tunnel_list = col().w_full().gap(6.0);
        for spec in tunnels.iter().take(8) {
            let tid = spec.id;
            let checked = modal.selected_tunnels.contains(&tid);
            let sw = app_kit::square_switch(checked, tokens)
                .key(workspace_preset_tunnel_switch_key(tid))
                .label(format!("关联隧道 {}", spec.name))
                .hide_label()
                .on_toggle_tx(move |app: &mut DesktopApp, _tx: &mut Tx| {
                    if let Some(m) = app.app_state.shell_ui.workspace_preset_modal.as_mut() {
                        if let Some(pos) = m.selected_tunnels.iter().position(|&id| id == tid) {
                            m.selected_tunnels.remove(pos);
                        } else {
                            m.selected_tunnels.push(tid);
                        }
                    }
                })
                .build(&tokens.kit);
            tunnel_list = tunnel_list.child(
                row()
                    .w_full()
                    .h(26.0)
                    .px(8.0)
                    .gap(8.0)
                    .items_center()
                    .radius(5.0)
                    .fill(tokens.chrome_bg)
                    .border(1.0, tokens.border_hairline)
                    .child(sw)
                    .child(
                        text(spec.name.clone())
                            .font(TextStyle::new(11.5, 500.0))
                            .color(tokens.terminal_fg)
                            .truncate()
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            );
        }
        body = body.child(
            col()
                .w_full()
                .gap(5.0)
                .child(
                    text("启动时自动开启的关联隧道")
                        .font(TextStyle::new(11.0, 500.0))
                        .color(tokens.fg_secondary),
                )
                .child(tunnel_list),
        );
    }

    if let Some(err) = &modal.validation_error {
        body = body.child(
            text(err.clone())
                .font(TextStyle::new(11.0, 500.0))
                .color(tokens.err_fg)
                .w_full()
                .wrap(),
        );
    }

    let cancel_btn = el()
        .key(WORKSPACE_PRESET_CANCEL_BTN_KEY)
        .role("button")
        .label("取消")
        .h(28.0)
        .px(12.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.chrome_bg)
        .border(1.0, tokens.border_strong)
        .hover_fill(tokens.hover_bg)
        .on_press(|app: &mut DesktopApp, _tx: &mut Tx| {
            app.app_state.shell_ui.workspace_preset_modal = None;
        })
        .child(
            text("取消")
                .font(TextStyle::new(11.5, 500.0))
                .color(tokens.terminal_fg),
        );

    let confirm_btn = el()
        .key(WORKSPACE_PRESET_CONFIRM_BTN_KEY)
        .role("button")
        .label("保存预设")
        .h(28.0)
        .px(14.0)
        .radius(6.0)
        .items_center()
        .justify_center()
        .fill(tokens.btn_primary_bg)
        .on_press(|app: &mut DesktopApp, tx: &mut Tx| {
            if let Some(m) = app.app_state.shell_ui.workspace_preset_modal.as_ref() {
                let name = m.name_edit.text.trim().to_owned();
                let tunnel_ids = m.selected_tunnels.clone();
                app.dispatch_input(
                    crate::TickInput::Command(AppCommand::SaveCurrentTabAsWorkspacePreset {
                        name,
                        tunnel_ids,
                    }),
                    tx,
                );
            }
        })
        .child(
            text("保存预设")
                .font(TextStyle::new(11.5, 600.0))
                .color(tokens.btn_primary_fg),
        );

    let card = col()
        .key(WORKSPACE_PRESET_MODAL_KEY)
        .w(440.0)
        .max_h(520.0)
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .fill(tokens.elevated_bg)
        .border(1.0, tokens.border_strong)
        .clip_soft(12.0)
        .child(
            row().w_full().h(44.0).px(16.0).items_center().child(
                text("保存当前布局为预设")
                    .font(TextStyle::new(13.5, 600.0))
                    .color(tokens.terminal_fg)
                    .grow(1.0),
            ),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            el().w_full()
                .shrink()
                .min_h(0.0)
                .px(16.0)
                .py(12.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
        .child(el().w_full().h(1.0).fill(tokens.border_hairline))
        .child(
            row()
                .w_full()
                .h(46.0)
                .px(16.0)
                .gap(8.0)
                .items_center()
                .justify_end()
                .child(cancel_btn)
                .child(confirm_btn),
        );

    push_centered_modal_opts(
        WORKSPACE_PRESET_MODAL_KEY,
        card,
        tokens,
        false,
        |app, _tx| {
            app.app_state.shell_ui.workspace_preset_modal = None;
        },
        overlays,
    );
}
