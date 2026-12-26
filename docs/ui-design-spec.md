# Vard UI and brand design specification

Reference specification for Vard Desktop visual design, brand identity, layout geometry, interaction contracts, and user-facing copy. Apply these rules whenever you add or change views in `apps/desktop`, `crates/app-kit`, or `features/*`.

Architecture boundaries live in [architecture.md](architecture.md). Domain vocabulary lives in [GLOSSARY.md](../GLOSSARY.md).

## Brand identity and iconography

- **Mark**: Style A (Carbon Swiss Geometric). Sharp geometric "V" with a `#34D399` emerald terminal cursor bar (`_`).
- **Asset root**: `assets/brand/` holds source SVGs (`vard-app-icon.svg`, `vard-mark*.svg`, `vard-lockup-*.svg`), multi-resolution PNGs (`16` to `1024`), Windows `vard.ico`, macOS `vard.icns`, and `vard.rc`.
- **Runtime icons**: Define all UI icons as SVG constants in `crates/app-kit/src/icons.rs` (`BRAND_MARK`, `BRAND_MARK_MONO`, `BRAND_APP_ICON`, 6-tooth gear `SETTINGS`, closed `FOLDER`, open `FOLDER_OPEN`, and 6 semantic SFTP file/directory icons). Do not use text arrows (`▸`/`▾`) or raw characters for icons.
- **Windows subsystem**: `apps/desktop/src/main.rs` and `apps/desktop-thin/src/main.rs` link with `#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]` so double-clicking the executable never opens a console window.

## Visual tokens and theming

Visual tokens live in `crates/app-kit/src/lib.rs`.

| Token | Dark mode (Carbon) | Light mode (Crisp) | Role |
| :--- | :--- | :--- | :--- |
| `surface_bg` | `#09090B` | `#FFFFFF` | Terminal canvas and deepest container |
| `chrome_bg` | `#101012` | `#F6F6F7` | Top bar, sidebar, right drawer, status bar, Pane micro-header |
| `elevated_bg` | `#151518` | `#FFFFFF` | Modals, `Cmd+K` palette, HoverCard, popovers, context menus |
| `hover_bg` / `active_bg` | `#1B1B1F` / `#222227` | `#ECECEF` / `#E4E4E8` | Interactive hover and selected rows |
| `border_hairline` / `strong` | `white/7.2%` / `white/14.5%` | `black/8%` / `black/16%` | Flush dividers and overlay borders |
| `fg_primary` / `secondary` / `muted` | `#EDEDEF` / `#9D9DA6` / `#5E5E66` | `#18181B` / `#52525B` / `#8C8C96` | Text contrast hierarchy |
| `env_dev` / `staging` / `prod` | `#60A5FA` / `#F59E0B` / `#EF4444` | `#2563EB` / `#B45309` / `#DC2626` | Environment dot, badge, top stripe, focused-Pane border |
| `switch_on_bg` / `knob_on` | `#3B82F6` / `#FFFFFF` | `#2563EB` / `#FFFFFF` | Square switch active state |
| `btn_primary_bg` / `fg` | `#F4F4F5` / `#09090B` | `#18181B` / `#FFFFFF` | Primary CTA contrast pair |

- **Theme mode**: `ThemeMode::System` is the default. Listen to `cx.system_dark()` so OS light/dark changes apply on the first frame without flicker.
- **Theme picker**: Display icons with hover tooltips inside the Settings appearance tab instead of text labels, paired with a 3-segment sliding background indicator.
- **Environment isolation**: Derive active warning tokens from the currently focused **Pane** (not the whole **Tab**). Render the `2.0px`–`2.5px` environment stripe at `y = 0`, focused-Pane inner border, and `25px` caution bar when `staging` or `prod` is focused.

## Window chrome and layout geometry

- **Default viewport**: `1140×740` (aspect ratio `1.54`).
- **Custom titlebar**: `36px` custom frame (`Titlebar::new(36.0).controls(true).own_frame(true)`). Mark empty titlebar regions `.window_drag()`, mark interactive controls `.no_window_drag()`, respect `cx.chrome_insets()`, and tint caption buttons via `cx.caption_color(tokens.fg_secondary)`.
- **Flush workspace regions**: Zero outer margins separated by `1px` hairlines.
  - Top bar: `36px` (sidebar toggle, flat `TabStrip`, `Cmd+K` trigger, split control, ghost drawer triggers for SFTP/Tunnels/Snippets, Vault popover trigger, Settings gear).
  - Left sidebar: `232px` collapsible **Host** tree.
  - Center workspace: Launch canvas when zero **Tabs** are open, or single/nested `SplitView` terminal **Panes** with `27px` micro-headers.
  - Right tool drawer: `372px` unified drawer routing `SFTP`, `Tunnels`, and `Snippets` in `apps/desktop` (preserves Tier-2 zero horizontal dependencies).
  - Bottom status bar: `26px` (environment badge, clickable `N 通道` transport inspector popover, CWD, compact agentless metrics strip, Danger Guard status).
- **Empty startup state**: Launch with zero **Tabs** into the clean launch canvas. Do not auto-open a `local-dev` loopback tab. Closing the last **Tab** returns to the launch canvas.
- **No persistent export banner**: Do not show a top banner when managed `vard.conf` export is enabled. Keep `Include` guidance inside the `~/.ssh/config` diagnostics modal.

## Workspace interaction contracts

### Sidebar Host tree and opening Tabs

- **Ungrouped Hosts**: Render ungrouped **Vault** **Hosts** flat at the top of the tree above user groups. Do not wrap them in a default "Vault 主机" header.
- **Read-only SSH config**: Keep `~/.ssh/config (只读)` in its own collapsible section.
- **Group icons**: Show closed `FOLDER` when collapsed and open `FOLDER_OPEN` when expanded.
- **Inline filter**: Provide a real `rune_kit::TextInput` directly in the sidebar header for live case-insensitive filtering (alias, hostname, port, user, tags, jump chain, environment, group path).
- **Click semantics**:
  - Single-click on a **Host**: selects the row, and if one or more **Tabs**/**Panes** for that **Host** are open, switches focus to them (cycling across multiple open **Tabs** on repeated clicks and leaving the launch canvas).
  - Double-click on a **Host**: opens a new **Tab** for that **Host** (reusing its `SessionPool` **Transport Session**).
  - `Cmd/Ctrl+K` Quick Connect: `Enter` opens a new **Tab**; `Shift+Enter` opens in a split **Pane**.

### Right tool drawer

- **Per-Tab memory (default)**: Each **Tab** tracks its own open/closed state and active tool tab (`SFTP` / `Tunnels` / `Snippets`). New **Tabs** open with the drawer collapsed.
- **Cross-Tab sync (optional)**: Settings → Appearance exposes a persisted `VaultSettings` toggle (`右侧面板跨标签同步`) to share one drawer state across all **Tabs**.

### Context-menu-first actions

Prefer pointer-anchored right-click context menus over inline hover action buttons (`✎`/`✕`/`↓`) to keep lists uncluttered.

- **Menu geometry**: Adaptive width `.min_w(112.0).max_w(260.0)` with `.single_line()` labels and viewport edge clamping. Omit shortcut badges from Host and SFTP context menus. Add `4px` vertical spacing between options in `Combobox`, Quick Connect `PopupList`, and `ContextMenu`.
- **Tab context menu** (highlights target **Tab** while open):
  1. 复制标签（复用会话）
  2. 重新连接
  3. 拆分为独立窗口
  4. 关闭当前标签
  5. 关闭其他标签
  6. 关闭右侧标签
  7. 关闭全部标签
- **Host tree context menus**:
  - Host row: connect, open in split, edit (or create Vault `OVERRIDE` for read-only SSH config), duplicate, delete (with confirmation).
  - Group row: add Host in group, expand/collapse, delete empty group (with confirmation).
  - Blank area: add Host, create group.
- **SFTP context menus**:
  - Directory row: open, new subfolder, copy remote path, rename, delete (with confirmation).
  - File row: safe edit (Diff preview), download, copy remote path, rename, delete (with confirmation).
  - Blank area: new folder, upload local file, toggle hidden files (`.*`), copy current directory path.
- **Pane micro-header**: Supports terminal find (`Ctrl+Shift+F`), split/maximize toggle, clear buffer, transport diagnostics, and close Pane.

### Controls, switches, and segmented indicators

- **Boolean toggles**: Use `app_kit::square_switch` everywhere (`24×16` rounded-rectangle track, `12×12` square white knob, blue active background `#3B82F6`/`#2563EB`). Never use capsule or green switches.
- **Text inputs**: Use native `rune_kit::TextInput` / `TextArea` everywhere (blinking cursor, selection, IME, `.secure()` password masking). Never simulate inputs with clickable buttons.
- **Sliding indicators**: Use animated sliding background indicators on all segmented switches: Host Editor auth mode, Host Editor environment, Settings left sidebar menu, Appearance theme picker, and Vault unlock mode.
- **Animations**: Keep native `SplitView` collapse and overlay `Transition` spring motion enabled.

## Modals, dialogs, and scrim policy

- **Geometry and clipping**: Configure `kit.metrics.dialog` to `12px` radius, `1px border_strong`, and `elevated_bg`. Clip every custom modal card with `.clip_soft(12.0)`. Do not place flat colored bars across rounded top corners (such as red top bars on delete confirmation dialogs).
- **Centering and overflow**: Center all modals horizontally and vertically with a `16px` viewport safety margin. On short viewports, keep header and footer fixed and scroll the modal body inside `max_h`.
- **Scrim click-outside policy**:
  - **Blocked (`click_outside = false`)** to prevent data loss or accidental security dismissal: Host Editor, Group Editor, SSH Auth dialogs (TOFU, HostKeyMismatch, Passphrase, KeyboardInteractive, TOTP), Danger Guard, SFTP Diff preview (clean and conflict), and Delete confirmation.
  - **Allowed (`click_outside = true`)**: `Cmd+K` Quick Connect, Settings (`660×420`, `168px` left menu + right panel), `~/.ssh/config` diagnostics, popovers, and context menus.
- **Keyboard safety**: `Esc` cancels or closes safely. `Enter` never auto-confirms destructive deletions, `HostKeyMismatch`, or **Danger Guard** dialogs.

## Host editor and Vault security UI

- **Host editor**:
  - Group field: searchable `rune_kit::Combobox` with placeholder `选择分组（可选）` and explicit clear to ungrouped.
  - Auth modes (4): **密码** (default for new Hosts, masked, empty on edit keeps existing secret), **私钥** (read-only path + native file picker defaulting to `~/.ssh` and allowing extensionless keys + clear button + optional passphrase), **询问密码** (prompt on connect, nothing persisted), and **SSH Agent**.
  - Footer: clean action buttons only (no encryption metadata banner).
- **Vault lock and security**:
  - Mode-aware lock screen: OS Keyring mode shows a one-click unlock button without a password box; Argon2id mode shows a password input with `Enter` and button submission.
  - Async feedback: Submitting unlock or master-password changes triggers an immediate repaint (`tx.instant()`), shows a `rune_kit::Spinner` with Chinese status copy, and disables duplicate submissions until the background worker replies.
  - Lock controls: Support idle auto-lock in both Keyring and Argon2id modes, dynamic Vault status badge, and `Ctrl/Cmd+Shift+L` lock shortcut (terminal `Ctrl+L` passes through unmodified).
  - Settings → Vault & Security: In-app enable, change, and disable master password (`>= 6` chars + confirmation) and idle auto-lock timeout selector.

## Localization and copy standards

- **Language**: All user-facing UI labels, tooltips, empty states, status banners, and validation or runtime error messages default to Simplified Chinese (`zh-CN`). This includes user-visible errors originating in `vault-core`, `app-kernel`, and feature crates.
- **No internal jargon in UI**: Keep architecture and implementation names out of user-facing strings. Never display `ADR-000*`, `libghostty-vt`, `russh`, `Argon2id` (use `主密码`), `SessionPool`, `RenderSnapshot`, `takes_from_pane`, or `Carbon`.
- **Concise copy**: State the concrete action or status. Omit redundant labels (such as repeating `已锁定` next to a lock icon), marketing slogans, and instructional filler (such as `Enter 键默认不触发确认`).
