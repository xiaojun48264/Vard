//! Crisp 16×16 stroke/fill SVG vector icons ported directly from Vard's finalized OpenCode-style
//! design specification (`vard_design_final.html`).
//!
//! Rendered natively on GPU via `rune::icon(&ICON, size).color(color)`.

use rune::Icon;

/// Vard primary brand emblem (Style A — Carbon Swiss Geometric interlocking `V` + emerald cursor).
///
/// Uses `currentColor` for the geometric `V` strokes so it adapts seamlessly to dark (`#F4F4F5`)
/// and light (`#111114`) surfaces while preserving the `#34D399` emerald-mint terminal cursor bar.
pub static BRAND_MARK: Icon = Icon {
    name: "vard-brand-mark",
    view: 24.0,
    body: r##"<path d="M1.44 3.6L10.77 3.6L13.71 8.5L12 11.34L9.11 6.53L6.49 6.53L12.01 15.74L15.27 15.74L12 21.2Z" fill="currentColor"/><path d="M13.23 3.6L22.56 3.6L17.84 11.46L14.56 11.46L17.51 6.53L14.99 6.53Z" fill="currentColor"/><path d="M13.76 12.99L16.93 12.99L16.19 14.22L13.02 14.22Z" fill="#34D399"/>"##,
};

/// Vard monochrome brand emblem (pure `currentColor` silhouette for trays, menus, and muted badges).
pub static BRAND_MARK_MONO: Icon = Icon {
    name: "vard-brand-mark-mono",
    view: 24.0,
    body: r#"<path d="M1.44 3.6L10.77 3.6L13.71 8.5L12 11.34L9.11 6.53L6.49 6.53L12.01 15.74L15.27 15.74L12 21.2Z" fill="currentColor"/><path d="M13.23 3.6L22.56 3.6L17.84 11.46L14.56 11.46L17.51 6.53L14.99 6.53Z" fill="currentColor"/><path d="M13.76 12.99L16.93 12.99L16.19 14.22L13.02 14.22Z" fill="currentColor"/>"#,
};

/// Vard full Carbon squircle app icon badge (matte carbon tile + subtle rim + platinum `V` + emerald cursor).
pub static BRAND_APP_ICON: Icon = Icon {
    name: "vard-brand-app-icon",
    view: 24.0,
    body: r##"<rect x="1.5" y="1.5" width="21" height="21" rx="4.8" fill="#131317" stroke="#45454E" stroke-width="0.8"/><path d="M5.4 6.96L11.23 6.96L13.07 10.02L12 11.8L10.19 8.79L8.56 8.79L12.01 14.55L14.04 14.55L12 17.96Z" fill="#F4F4F5"/><path d="M12.77 6.96L18.6 6.96L15.65 11.87L13.6 11.87L15.44 8.79L13.87 8.79Z" fill="#F4F4F5"/><path d="M13.1 12.83L15.08 12.83L14.62 13.6L12.64 13.6Z" fill="#34D399"/>"##,
};

/// Left sidebar collapse/expand toggle.
pub static SIDEBAR_TOGGLE: Icon = Icon {
    name: "vard-sidebar-toggle",
    view: 16.0,
    body: r#"<rect x="2" y="2.5" width="12" height="11" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M5.8 2.5v11" fill="none" stroke="currentColor" stroke-width="1.35"/>"#,
};

/// Plus icon (`+` new tab / new host).
pub static PLUS: Icon = Icon {
    name: "vard-plus",
    view: 16.0,
    body: r#"<path d="M8 3.5v9M3.5 8h9" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

/// Search / magnifying glass (`⌘K`, sidebar search, terminal find).
pub static SEARCH: Icon = Icon {
    name: "vard-search",
    view: 16.0,
    body: r#"<circle cx="7" cy="7" r="4.2" fill="none" stroke="currentColor" stroke-width="1.45"/><path d="M10.2 10.2L13.2 13.2" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round"/>"#,
};

/// 3-pane nested split layout icon.
pub static SPLIT_GRID: Icon = Icon {
    name: "vard-split-grid",
    view: 16.0,
    body: r#"<rect x="2" y="2.5" width="12" height="11" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M8 2.5v11M8 8h6" fill="none" stroke="currentColor" stroke-width="1.35"/>"#,
};

/// Horizontal split icon (`|`).
pub static SPLIT_HORIZONTAL: Icon = Icon {
    name: "vard-split-h",
    view: 16.0,
    body: r#"<rect x="2" y="2.5" width="12" height="11" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M8 2.5v11" fill="none" stroke="currentColor" stroke-width="1.35"/>"#,
};

/// Folder icon (SFTP topbar trigger, SFTP directory row & collapsed Host group).
pub static FOLDER: Icon = Icon {
    name: "vard-folder",
    view: 16.0,
    body: r#"<path d="M2 4.5A1.5 1.5 0 0 1 3.5 3h3l1.2 1.5h4.8A1.5 1.5 0 0 1 14 6v6a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 12V4.5Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/>"#,
};

/// Open folder icon (expanded Host group in Host Explorer sidebar).
pub static FOLDER_OPEN: Icon = Icon {
    name: "vard-folder-open",
    view: 16.0,
    body: r#"<path d="M2 12V4.5A1.5 1.5 0 0 1 3.5 3h2.7l1.2 1.5h4.6A1.5 1.5 0 0 1 13.5 6v1.2" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/><path d="M2 12.2l1.2-4.1A1.2 1.2 0 0 1 4.35 7.2h9.1a.9.9 0 0 1 .86 1.16l-1.1 3.84A1.5 1.5 0 0 1 11.77 13.3H3.2A1.2 1.2 0 0 1 2 12.2Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/>"#,
};

/// Folder with plus icon (new group / mkdir).
pub static FOLDER_PLUS: Icon = Icon {
    name: "vard-folder-plus",
    view: 16.0,
    body: r#"<path d="M2 4.5A1.5 1.5 0 0 1 3.5 3h2.8l1.2 1.5h5A1.5 1.5 0 0 1 14 6v6a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 12V4.5Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/><path d="M8 7v3.5M6.25 8.75h3.5" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/>"#,
};

/// Parent folder up icon (`..`).
pub static FOLDER_UP: Icon = Icon {
    name: "vard-folder-up",
    view: 16.0,
    body: r#"<path d="M2 4.5A1.2 1.2 0 0 1 3.2 3.3h2.8l1.2 1.3h5.6A1.2 1.2 0 0 1 14 5.8v6A1.2 1.2 0 0 1 12.8 13H3.2A1.2 1.2 0 0 1 2 11.8V4.5Z" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 10.5V7M6.3 8.6L8 7L9.7 8.6" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Bidirectional tunnel arrows (Tunnels topbar trigger).
pub static TUNNELS: Icon = Icon {
    name: "vard-tunnels",
    view: 16.0,
    body: r#"<path d="M3 5.5h10M10.5 3L13 5.5L10.5 8M13 10.5H3M5.5 8L3 10.5L5.5 13" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Code brackets icon (`</>` Snippets topbar trigger).
pub static CODE: Icon = Icon {
    name: "vard-code",
    view: 16.0,
    body: r#"<path d="M5.5 4.5L2 8L5.5 11.5M10.5 4.5L14 8L10.5 11.5M9 3L7 13" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Vault padlock icon (unlocked/locked).
pub static LOCK: Icon = Icon {
    name: "vard-lock",
    view: 16.0,
    body: r#"<rect x="3" y="7" width="10" height="6.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/>"#,
};

/// Unlocked vault padlock icon.
pub static LOCK_OPEN: Icon = Icon {
    name: "vard-lock-open",
    view: 16.0,
    body: r#"<rect x="3" y="7" width="10" height="6.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/>"#,
};

/// Settings gear icon (classic 6-tooth cogwheel with center axle).
pub static SETTINGS: Icon = Icon {
    name: "vard-settings",
    view: 24.0,
    body: r#"<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="12" r="3" fill="none" stroke="currentColor" stroke-width="2"/>"#,
};

/// Danger Guard shield icon (footer).
pub static SHIELD: Icon = Icon {
    name: "vard-shield",
    view: 16.0,
    body: r#"<path d="M8 2L3 4.2v3.6c0 3.1 2.1 5.5 5 6.2 2.9-.7 5-3.1 5-6.2V4.2L8 2Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/>"#,
};

/// Trash / clear output icon.
pub static TRASH: Icon = Icon {
    name: "vard-trash",
    view: 16.0,
    body: r#"<path d="M3 4.5h10M5.5 4.5V3h5v1.5M4.5 4.5l.7 8.5h5.6l.7-8.5" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Maximize / zoom pane corners icon.
pub static MAXIMIZE: Icon = Icon {
    name: "vard-maximize",
    view: 16.0,
    body: r#"<path d="M3 6V3h3M13 6V3h-3M3 10v3h3M13 10v3h-3" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Close `×` icon.
pub static CLOSE: Icon = Icon {
    name: "vard-close",
    view: 16.0,
    body: r#"<path d="M4.5 4.5L11.5 11.5M11.5 4.5L4.5 11.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

/// Edit / pencil icon.
pub static EDIT: Icon = Icon {
    name: "vard-edit",
    view: 16.0,
    body: r#"<path d="M11.2 2.8a1.4 1.4 0 0 1 2 2L6 12l-3 .8.8-3 7.4-7Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Upward chevron icon (previous search match).
pub static CHEVRON_UP: Icon = Icon {
    name: "vard-chevron-up",
    view: 16.0,
    body: r#"<path d="M4 10L8 6L12 10" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Downward chevron icon (next search match / expanded disclosure).
pub static CHEVRON_DOWN: Icon = Icon {
    name: "vard-chevron-down",
    view: 16.0,
    body: r#"<path d="M4 6L8 10L12 6" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Right-pointing chevron icon (collapsed disclosure).
pub static CHEVRON_RIGHT: Icon = Icon {
    name: "vard-chevron-right",
    view: 16.0,
    body: r#"<path d="M6 4L10 8L6 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Upload arrow icon.
pub static UPLOAD: Icon = Icon {
    name: "vard-upload",
    view: 16.0,
    body: r#"<path d="M8 11V3.5M5 6L8 3L11 6M3 12.5h10" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Refresh arrow icon.
pub static REFRESH: Icon = Icon {
    name: "vard-refresh",
    view: 16.0,
    body: r#"<path d="M13 8a5 5 0 1 1-1.3-3.4M13 3v2.5h-2.5" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// SFTP key/certificate file icon (`.pem`, `.key`, `.crt`, `.pub`).
pub static FILE_KEY: Icon = Icon {
    name: "vard-file-key",
    view: 16.0,
    body: r#"<circle cx="5.5" cy="8" r="2.7" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M8.2 8h5.8M11.8 8v2.2M13.8 8v1.6" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/>"#,
};

/// SFTP config/code file icon (`.conf`, `.yaml`, `.json`, `.toml`).
pub static FILE_CONFIG: Icon = Icon {
    name: "vard-file-config",
    view: 16.0,
    body: r#"<path d="M4 2.2h5.2L12.5 5.5v8.3H4V2.2Z" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/><path d="M9 2.2v3.5h3.5M6.2 9l1.2 1.2-1.2 1.2M9.8 9l-1.2 1.2 1.2 1.2" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// SFTP hidden dotfile icon (`.*`).
pub static FILE_HIDDEN: Icon = Icon {
    name: "vard-file-hidden",
    view: 16.0,
    body: r#"<rect x="3.5" y="7" width="9" height="6" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M5.7 7V5.3a2.3 2.3 0 0 1 4.6 0V7" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>"#,
};

/// SFTP archive/backup file icon (`.gz`, `.tar`, `.zip`, `.bak`).
pub static FILE_ARCHIVE: Icon = Icon {
    name: "vard-file-archive",
    view: 16.0,
    body: r#"<rect x="2.5" y="3" width="11" height="10" rx="1.3" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M2.5 6.2h11M6.5 9h3" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>"#,
};

/// SFTP generic text/file icon.
pub static FILE_TEXT: Icon = Icon {
    name: "vard-file-text",
    view: 16.0,
    body: r#"<path d="M4 2.2h5.2L12.5 5.5v8.3H4V2.2Z" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/><path d="M9 2.2v3.5h3.5M6 8.5h4M6 10.8h3" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>"#,
};

/// Connecting spinner arc icon.
pub static SPINNER: Icon = Icon {
    name: "vard-spinner",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" stroke-opacity="0.25" stroke-width="1.6"/><path d="M8 2.5a5.5 5.5 0 0 1 5.5 5.5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>"#,
};

/// System appearance theme icon (monitor).
pub static THEME_SYSTEM: Icon = Icon {
    name: "vard-theme-system",
    view: 16.0,
    body: r#"<rect x="2" y="2.75" width="12" height="8.25" rx="1.4" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M5.5 13.5h5M8 11v2.5" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/>"#,
};

/// Dark appearance theme icon (crescent moon).
pub static THEME_DARK: Icon = Icon {
    name: "vard-theme-dark",
    view: 16.0,
    body: r#"<path d="M12.7 9.6A5 5 0 0 1 6.4 3.3a5.1 5.1 0 1 0 6.3 6.3Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Light appearance theme icon (sun).
pub static THEME_LIGHT: Icon = Icon {
    name: "vard-theme-light",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="2.8" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M8 2v1.4M8 12.6V14M2 8h1.4M12.6 8H14M3.76 3.76l1 1M11.24 11.24l1 1M12.24 3.76l-1 1M4.76 11.24l-1 1" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/>"#,
};

/// Crisp checkmark icon (checkbox selected state).
pub static CHECK: Icon = Icon {
    name: "vard-check",
    view: 16.0,
    body: r#"<path d="M3.5 8.2L6.6 11.3L12.6 4.8" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// SFTP symbolic link icon.
pub static FILE_SYMLINK: Icon = Icon {
    name: "vard-file-symlink",
    view: 16.0,
    body: r#"<path d="M6.8 9.2L9.2 6.8M5.8 6.4L4.3 7.9a2.3 2.3 0 0 0 3.25 3.25l1.5-1.5M10.2 9.6l1.5-1.5A2.3 2.3 0 0 0 8.45 4.85l-1.5 1.5" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Audit log & session replay history icon.
pub static AUDIT_LOG: Icon = Icon {
    name: "vard-audit-log",
    view: 16.0,
    body: r#"<path d="M3.5 2.5h9a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1h-9a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/><path d="M5.5 6h5M5.5 8.5h5M5.5 11h3" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>"#,
};

/// Play triangle icon (`.cast` session replay).
pub static PLAY: Icon = Icon {
    name: "vard-play",
    view: 16.0,
    body: r#"<path d="M5 3.4L12.6 8L5 12.6V3.4Z" fill="currentColor" stroke="currentColor" stroke-width="1.1" stroke-linejoin="round"/>"#,
};

/// Pause bars icon (`.cast` session replay).
pub static PAUSE: Icon = Icon {
    name: "vard-pause",
    view: 16.0,
    body: r#"<rect x="4.2" y="3.5" width="2.6" height="9" rx="0.6" fill="currentColor"/><rect x="9.2" y="3.5" width="2.6" height="9" rx="0.6" fill="currentColor"/>"#,
};

/// Jump to previous marker icon.
pub static SKIP_BACK: Icon = Icon {
    name: "vard-skip-back",
    view: 16.0,
    body: r#"<path d="M4 3.8v8.4M12 4L6.8 8L12 12V4Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Jump to next marker icon.
pub static SKIP_FORWARD: Icon = Icon {
    name: "vard-skip-forward",
    view: 16.0,
    body: r#"<path d="M12 3.8v8.4M4 4L9.2 8L4 12V4Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Download / export icon.
pub static DOWNLOAD: Icon = Icon {
    name: "vard-download",
    view: 16.0,
    body: r#"<path d="M8 3v7.5M5 8L8 11L11 8M3 12.8h10" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// AI assistant sparkle / terminal chip icon (right drawer `AI 助手` tab + topbar trigger).
pub static AI_ASSISTANT: Icon = Icon {
    name: "vard-ai-assistant",
    view: 16.0,
    body: r#"<path d="M8 2.2l1.35 3.45L12.8 7l-3.45 1.35L8 11.8 6.65 8.35 3.2 7l3.45-1.35L8 2.2Z" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/><path d="M12.2 10.4l.6 1.5 1.5.6-1.5.6-.6 1.5-.6-1.5-1.5-.6 1.5-.6.6-1.5Z" fill="currentColor"/>"#,
};

/// Copy-to-clipboard icon (two overlapping sheets).
pub static COPY: Icon = Icon {
    name: "vard-copy",
    view: 16.0,
    body: r#"<rect x="5.5" y="5.5" width="8" height="8" rx="1.4" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M10.5 5.5V3.9A1.4 1.4 0 0 0 9.1 2.5H3.9A1.4 1.4 0 0 0 2.5 3.9v5.2a1.4 1.4 0 0 0 1.4 1.4h1.6" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/>"#,
};

/// Terminal prompt icon (`>_` for switching terminal CWD to current SFTP directory).
pub static TERMINAL: Icon = Icon {
    name: "vard-terminal",
    view: 16.0,
    body: r#"<rect x="2" y="2.5" width="12" height="11" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M4.8 6.2L7.3 8.2L4.8 10.2M8.4 10.4h2.8" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Bidirectional file transfer icon (up/down arrows for bottom SFTP transfer popover).
pub static TRANSFER: Icon = Icon {
    name: "vard-transfer",
    view: 16.0,
    body: r#"<path d="M5.2 13V3.2M5.2 3.2L2.8 5.6M5.2 3.2L7.6 5.6M10.8 3v9.8M10.8 12.8L8.4 10.4M10.8 12.8l2.4-2.4" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Success status icon (circle with checkmark for Toast notifications).
pub static CHECK_CIRCLE: Icon = Icon {
    name: "vard-check-circle",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M5.3 8.1L7.2 10L10.9 6.2" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

/// Error / failure status icon (circle with cross for Toast notifications).
pub static ERROR_CIRCLE: Icon = Icon {
    name: "vard-error-circle",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M5.7 5.7L10.3 10.3M10.3 5.7L5.7 10.3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
};

/// Warning status icon (triangle with exclamation mark for Toast notifications).
pub static ALERT_TRIANGLE: Icon = Icon {
    name: "vard-alert-triangle",
    view: 16.0,
    body: r#"<path d="M7.15 2.7a1 1 0 0 1 1.7 0l5.1 8.8a1 1 0 0 1-.85 1.5H2.9a1 1 0 0 1-.85-1.5l5.1-8.8Z" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/><path d="M8 6.2v3.1" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round"/><circle cx="8" cy="11.1" r="0.8" fill="currentColor"/>"#,
};

/// Info status icon (circle with `i` for Toast notifications).
pub static INFO_CIRCLE: Icon = Icon {
    name: "vard-info-circle",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 7.3v3.5" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round"/><circle cx="8" cy="5.1" r="0.8" fill="currentColor"/>"#,
};
