//! Semantic theme, Carbon surface ladder, SVG icon library, and environment visual isolation
//! tokens built on `rune-kit` (`vard_ui_design_spec.md` §2).
//!
//! Derives distinct visual tokens from the focused Pane's Host `Environment` (`Dev` / `Staging` /
//! `Prod`) over an OpenCode-inspired neutral Carbon ladder so terminal content stays primary while
//! production Hosts remain unmistakably isolated.

#![forbid(unsafe_code)]

pub mod icons;

use app_kernel::Environment;
use rune::Color;
use rune_kit::{Kit, PaletteSeed, Switch};

/// Builds a canonical Vard square (non-capsule) toggle switch with blue active track fill.
pub fn square_switch(checked: bool, tokens: &EnvironmentTokens) -> Switch {
    Switch::new(checked)
        .web()
        .track_on_color(tokens.switch_on_bg)
}

/// Canonical vertical spacing (in logical pixels) between adjacent rendered option pills across
/// dropdown `Combobox` popovers, Quick Connect `PopupList` results, and right-click Context Menus.
pub const POPUP_OPTION_VERTICAL_GAP: f32 = 4.0;

/// Canonical vertical spacing (in logical pixels) between consecutive entries in pointer-anchored
/// right-click Context Menus.
pub const CONTEXT_MENU_ITEM_GAP: f32 = POPUP_OPTION_VERTICAL_GAP;

/// Rendered pill height (in logical pixels) for a single `Combobox` dropdown option.
pub const COMBOBOX_OPTION_PILL_HEIGHT: f32 = 28.0;

/// Virtualized row slot height (pill height + vertical gap) for `Combobox` dropdown popovers.
pub const COMBOBOX_OPTION_SLOT_HEIGHT: f32 =
    COMBOBOX_OPTION_PILL_HEIGHT + POPUP_OPTION_VERTICAL_GAP;

/// Rendered pill height (in logical pixels) for a single Quick Connect `PopupList` option.
pub const QUICK_CONNECT_OPTION_PILL_HEIGHT: f32 = 32.0;

/// Virtualized row slot height (pill height + vertical gap) for Quick Connect `PopupList` results.
pub const QUICK_CONNECT_OPTION_SLOT_HEIGHT: f32 =
    QUICK_CONNECT_OPTION_PILL_HEIGHT + POPUP_OPTION_VERTICAL_GAP;

/// Canonical badge tokens for a single **Host** / **Pane** `Environment`.
///
/// Shared across `feature-terminal-surface` (per-Pane header badges), `feature-host-explorer`
/// (sidebar & Quick Connect pills), and `apps/desktop` warning banners so labels and colors never
/// drift between crates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EnvironmentBadgeTokens {
    pub environment: Environment,
    pub label: &'static str,
    pub bg: Color,
    pub fg: Color,
    pub border: Color,
    pub dot: Color,
}

/// Semantic `rune-kit` theme override bundle derived from the focused **Pane**'s `Environment`.
#[derive(Clone, Debug)]
pub struct EnvironmentThemeOverride {
    pub environment: Environment,
    pub dark: bool,
    pub kit: Kit,
    pub warning_stripe_color: Option<Color>,
    pub warning_stripe_height: f32,
    pub focused_pane_border: Color,
    pub focused_pane_border_width: f32,
    pub status_banner_text: Option<&'static str>,
    pub status_banner_bg: Color,
    pub status_banner_fg: Color,
    pub status_banner_border: Color,
}

/// Semantic visual tokens derived for the currently focused Pane's Host `Environment`.
///
/// Directly mirrors the Carbon four-step surface ladder from `vard_design_final.html`:
/// - Dark: `#09090B` (`surface_bg` / `terminal_bg`) → `#101012` (`chrome_bg` / `header_bg`) →
///   `#151518` (`elevated_bg`) → `#1B1B1F` (`hover_bg`) → `#222227` (`active_bg`).
/// - Light: `#FFFFFF` (`surface_bg` / `terminal_bg`) → `#F6F6F7` (`chrome_bg` / `header_bg`) →
///   `#FFFFFF` (`elevated_bg`) → `#ECECEF` (`hover_bg`) → `#E4E4E8` (`active_bg`).
#[derive(Clone, Debug)]
pub struct EnvironmentTokens {
    pub environment: Environment,
    pub dark: bool,
    pub kit: Kit,
    /// Deepest terminal canvas & primary background (`#09090B` / `#FFFFFF`).
    pub surface_bg: Color,
    /// Structural chrome surface: 36px top bar, 232px sidebar, 372px drawer, 26px footer, 27px pane header.
    pub chrome_bg: Color,
    /// Alias of `chrome_bg` retained for crate compatibility.
    pub header_bg: Color,
    /// Popovers, Command Palette, Modals, HoverCard, Context Menus (`#151518` / `#FFFFFF`).
    pub elevated_bg: Color,
    /// Subtle pointer hover surface (`#1B1B1F` / `#ECECEF`).
    pub hover_bg: Color,
    /// Selected tab / host / segmented control surface (`#222227` / `#E4E4E8`).
    pub active_bg: Color,
    /// 1px structural flush hairline divider (`white/7.2%` / `black/8%`).
    pub border_hairline: Color,
    /// Elevated overlay & focused input border (`white/14.5%` / `black/16%`).
    pub border_strong: Color,
    /// Terminal canvas fill (`#09090B` / `#FFFFFF`).
    pub terminal_bg: Color,
    /// Primary foreground ink (`#EDEDEF` / `#18181B`).
    pub terminal_fg: Color,
    /// Secondary foreground ink (`#9D9DA6` / `#52525B`).
    pub fg_secondary: Color,
    /// Muted metadata / kbd ink (`#5E5E66` / `#8C8C96`).
    pub fg_muted: Color,
    /// Alias of `fg_muted` / secondary status text retained for crate compatibility.
    pub status_fg: Color,
    /// Primary high-contrast CTA button fill (`#F4F4F5` / `#18181B`).
    pub btn_primary_bg: Color,
    /// Primary high-contrast CTA button ink (`#09090B` / `#FFFFFF`).
    pub btn_primary_fg: Color,
    /// Semantic status colors (OK / emerald, error soft, warning soft, diff add, switch on blue).
    pub ok_fg: Color,
    pub ok_bg: Color,
    pub err_fg: Color,
    pub err_bg: Color,
    pub warn_fg: Color,
    pub warn_bg: Color,
    pub diff_add_fg: Color,
    pub switch_on_bg: Color,
    /// Environment-scoped accents & isolation cues.
    pub accent_border: Color,
    pub badge_bg: Color,
    pub badge_fg: Color,
    pub badge_label: &'static str,
    pub cursor_color: Color,
    pub warning_stripe_color: Option<Color>,
    pub warning_stripe_height: f32,
    pub focused_pane_border: Color,
    pub focused_pane_border_width: f32,
    pub unfocused_pane_border: Color,
    pub warning_banner_bg: Color,
    pub warning_banner_border: Color,
    pub warning_banner_fg: Color,
    pub warning_banner_text: Option<&'static str>,
    pub status_prompt: &'static str,
}

impl EnvironmentTokens {
    /// Returns canonical badge styling for `environment` in dark or light mode.
    pub fn badge_for(environment: Environment, dark: bool) -> EnvironmentBadgeTokens {
        let (label, bg, fg, border, dot) = match (environment, dark) {
            (Environment::Dev, true) => (
                "DEV",
                Color::srgb(0x3B82F6).alpha(0.14),
                Color::srgb(0x60A5FA),
                Color::srgb(0x60A5FA).alpha(0.32),
                Color::srgb(0x60A5FA),
            ),
            (Environment::Dev, false) => (
                "DEV",
                Color::srgb(0x2563EB).alpha(0.10),
                Color::srgb(0x2563EB),
                Color::srgb(0x2563EB).alpha(0.28),
                Color::srgb(0x2563EB),
            ),
            (Environment::Staging, true) => (
                "STAGING",
                Color::srgb(0xF59E0B).alpha(0.14),
                Color::srgb(0xF59E0B),
                Color::srgb(0xF59E0B).alpha(0.35),
                Color::srgb(0xF59E0B),
            ),
            (Environment::Staging, false) => (
                "STAGING",
                Color::srgb(0xD97706).alpha(0.12),
                Color::srgb(0xB45309),
                Color::srgb(0xD97706).alpha(0.32),
                Color::srgb(0xB45309),
            ),
            (Environment::Prod, true) => (
                "PROD",
                Color::srgb(0xEF4444).alpha(0.16),
                Color::srgb(0xFCA5A5),
                Color::srgb(0xEF4444).alpha(0.40),
                Color::srgb(0xEF4444),
            ),
            (Environment::Prod, false) => (
                "PROD",
                Color::srgb(0xDC2626).alpha(0.10),
                Color::srgb(0xB91C1C),
                Color::srgb(0xDC2626).alpha(0.32),
                Color::srgb(0xDC2626),
            ),
        };
        EnvironmentBadgeTokens {
            environment,
            label,
            bg,
            fg,
            border,
            dot,
        }
    }

    /// Builds accessible semantic tokens for `environment` and `dark` mode via `rune_kit::Kit`.
    pub fn for_environment(environment: Environment, dark: bool) -> Self {
        let (
            surface_bg,
            chrome_bg,
            elevated_bg,
            hover_bg,
            active_bg,
            border_hairline,
            border_strong,
            fg_primary,
            fg_secondary,
            fg_muted,
            btn_primary_bg,
            btn_primary_fg,
            ok_fg,
            ok_bg,
            err_fg,
            err_bg,
            warn_fg,
            warn_bg,
            diff_add_fg,
        ) = if dark {
            (
                Color::srgb(0x09090B),
                Color::srgb(0x101012),
                Color::srgb(0x151518),
                Color::srgb(0x1B1B1F),
                Color::srgb(0x222227),
                Color::srgb(0xFFFFFF).alpha(0.072),
                Color::srgb(0xFFFFFF).alpha(0.145),
                Color::srgb(0xEDEDEF),
                Color::srgb(0x9D9DA6),
                Color::srgb(0x5E5E66),
                Color::srgb(0xF4F4F5),
                Color::srgb(0x09090B),
                Color::srgb(0x34D399),
                Color::srgb(0x34D399).alpha(0.13),
                Color::srgb(0xFCA5A5),
                Color::srgb(0xEF4444).alpha(0.14),
                Color::srgb(0xFCD34D),
                Color::srgb(0xF59E0B).alpha(0.14),
                Color::srgb(0x6EE7B7),
            )
        } else {
            (
                Color::srgb(0xFFFFFF),
                Color::srgb(0xF6F6F7),
                Color::srgb(0xFFFFFF),
                Color::srgb(0xECECEF),
                Color::srgb(0xE4E4E8),
                Color::srgb(0x000000).alpha(0.08),
                Color::srgb(0x000000).alpha(0.16),
                Color::srgb(0x18181B),
                Color::srgb(0x52525B),
                Color::srgb(0x8C8C96),
                Color::srgb(0x18181B),
                Color::srgb(0xFFFFFF),
                Color::srgb(0x047857),
                Color::srgb(0x059669).alpha(0.10),
                Color::srgb(0xB91C1C),
                Color::srgb(0xDC2626).alpha(0.10),
                Color::srgb(0x92400E),
                Color::srgb(0xD97706).alpha(0.12),
                Color::srgb(0x047857),
            )
        };

        let badge = Self::badge_for(environment, dark);

        let (
            accent_border,
            cursor_color,
            warning_stripe_color,
            warning_stripe_height,
            focused_pane_border,
            focused_pane_border_width,
            warning_banner_bg,
            warning_banner_border,
            warning_banner_fg,
            warning_banner_text,
            status_prompt,
        ) = match (environment, dark) {
            (Environment::Dev, true) => (
                Color::srgb(0x60A5FA),
                Color::srgb(0x60A5FA),
                None,
                0.0,
                border_strong,
                1.0,
                chrome_bg,
                border_hairline,
                fg_primary,
                None,
                "DEV",
            ),
            (Environment::Dev, false) => (
                Color::srgb(0x2563EB),
                Color::srgb(0x2563EB),
                None,
                0.0,
                border_strong,
                1.0,
                chrome_bg,
                border_hairline,
                fg_primary,
                None,
                "DEV",
            ),
            (Environment::Staging, true) => (
                Color::srgb(0xF59E0B),
                Color::srgb(0xF59E0B),
                Some(Color::srgb(0xF59E0B)),
                2.0,
                Color::srgb(0xF59E0B),
                1.5,
                Color::srgb(0x1C160A),
                Color::srgb(0xF59E0B).alpha(0.24),
                Color::srgb(0xF59E0B),
                Some("预发布环境聚焦中 — 修改配置前建议通过 SFTP Diff 核对远端哈希"),
                "STAGING · 预发布",
            ),
            (Environment::Staging, false) => (
                Color::srgb(0xB45309),
                Color::srgb(0xB45309),
                Some(Color::srgb(0xD97706)),
                2.0,
                Color::srgb(0xD97706),
                1.5,
                Color::srgb(0xFFFBEB),
                Color::srgb(0xD97706).alpha(0.24),
                Color::srgb(0xB45309),
                Some("预发布环境聚焦中 — 修改配置前建议通过 SFTP Diff 核对远端哈希"),
                "STAGING · 预发布",
            ),
            (Environment::Prod, true) => (
                Color::srgb(0xEF4444),
                Color::srgb(0xEF4444),
                Some(Color::srgb(0xEF4444)),
                2.5,
                Color::srgb(0xEF4444),
                2.0,
                Color::srgb(0x1F0A0B),
                Color::srgb(0xEF4444).alpha(0.28),
                Color::srgb(0xFCA5A5),
                Some("生产环境聚焦中 — 命令将直接影响线上服务 · Danger Guard 严格模式生效"),
                "PROD · 生产警示",
            ),
            (Environment::Prod, false) => (
                Color::srgb(0xDC2626),
                Color::srgb(0xDC2626),
                Some(Color::srgb(0xDC2626)),
                2.5,
                Color::srgb(0xDC2626),
                2.0,
                Color::srgb(0xFEF2F2),
                Color::srgb(0xDC2626).alpha(0.26),
                Color::srgb(0xB91C1C),
                Some("生产环境聚焦中 — 命令将直接影响线上服务 · Danger Guard 严格模式生效"),
                "PROD · 生产警示",
            ),
        };

        let mut kit = Kit::from_palette(PaletteSeed {
            bg: surface_bg,
            fg: fg_primary,
            accent: accent_border,
        });

        // Align every rune-kit surface, border, and text token with the exact Carbon ladder.
        kit.c.page = surface_bg;
        kit.c.bg_base = surface_bg;
        kit.c.bg_deep = chrome_bg;
        kit.c.layer_01 = chrome_bg;
        kit.c.layer_02 = elevated_bg;
        kit.c.layer_03 = hover_bg;
        kit.c.layer_04 = active_bg;
        kit.c.surface_base = chrome_bg;
        kit.c.surface_weak = surface_bg;
        kit.c.surface_hover = hover_bg;
        kit.c.surface_raised = elevated_bg;
        kit.c.surface_raised_base = elevated_bg;
        kit.c.surface_raised_hover = hover_bg;
        kit.c.surface_float = elevated_bg;
        kit.c.hover = hover_bg;
        kit.c.pressed = active_bg;
        kit.c.border_muted = border_hairline;
        kit.c.border_base = border_hairline;
        kit.c.border_weak = border_hairline;
        kit.c.border_strong = border_strong;
        kit.c.border_hover = border_strong;
        kit.c.border_focus = focused_pane_border;
        kit.c.border_active = focused_pane_border;
        kit.c.text_base = fg_primary;
        kit.c.text_strong = fg_primary;
        kit.c.text_muted = fg_secondary;
        kit.c.text_weak = fg_secondary;
        kit.c.text_faint = fg_muted;
        kit.c.icon_base = fg_primary;
        kit.c.icon_muted = fg_secondary;
        kit.c.icon_faint = fg_muted;
        kit.c.bg_contrast = btn_primary_bg;
        kit.c.text_contrast = btn_primary_fg;
        kit.c.knob = if dark {
            Color::srgb(0xD4D4D8)
        } else {
            Color::srgb(0xFFFFFF)
        };
        kit.c.knob_on = Color::srgb(0xFFFFFF);
        let switch_on_bg = if dark {
            Color::srgb(0x3B82F6)
        } else {
            Color::srgb(0x2563EB)
        };
        kit.c.scrim = Color::srgb(0x000000).alpha(if dark { 0.62 } else { 0.42 });
        kit.metrics.dialog = Some(rune_kit::DialogMetrics {
            radius: 12.0,
            fill: Some(elevated_bg),
            border_width: 1.0,
            border_color: Some(border_strong),
            ..rune_kit::DialogMetrics::kit(&kit)
        });

        Self {
            environment,
            dark,
            kit,
            surface_bg,
            chrome_bg,
            header_bg: chrome_bg,
            elevated_bg,
            hover_bg,
            active_bg,
            border_hairline,
            border_strong,
            terminal_bg: surface_bg,
            terminal_fg: fg_primary,
            fg_secondary,
            fg_muted,
            status_fg: fg_secondary,
            btn_primary_bg,
            btn_primary_fg,
            ok_fg,
            ok_bg,
            err_fg,
            err_bg,
            warn_fg,
            warn_bg,
            diff_add_fg,
            switch_on_bg,
            accent_border,
            badge_bg: badge.bg,
            badge_fg: badge.fg,
            badge_label: badge.label,
            cursor_color,
            warning_stripe_color,
            warning_stripe_height,
            focused_pane_border,
            focused_pane_border_width,
            unfocused_pane_border: border_hairline,
            warning_banner_bg,
            warning_banner_border,
            warning_banner_fg,
            warning_banner_text,
            status_prompt,
        }
    }

    /// Returns the canonical badge tokens for this token set's `Environment`.
    pub fn badge(&self) -> EnvironmentBadgeTokens {
        Self::badge_for(self.environment, self.dark)
    }

    /// Returns `true` when the focused **Pane** targets a warning **Environment** (`Prod` or
    /// `Staging`), requiring elevated visual cues.
    pub fn is_warning_environment(&self) -> bool {
        matches!(self.environment, Environment::Prod | Environment::Staging)
    }

    /// Returns `true` strictly when the focused **Pane** targets a `Prod` **Environment**.
    pub fn is_prod(&self) -> bool {
        self.environment == Environment::Prod
    }

    /// Returns the element key convention for the visible inner option pill rendered inside a
    /// spaced `Combobox` or `PopupList` virtualized row.
    ///
    /// Uses the `-pill-` infix (distinct from `rune-kit`'s `{list_key}-option-{id}` row keys) so
    /// prefix queries for `{list_key}-option-` continue to match outer option rows 1:1.
    pub fn popup_option_pill_key(list_key: &str, option_id: &str) -> String {
        format!("{list_key}-pill-{option_id}")
    }

    /// Clones this token set's `rune_kit::Kit` for a spaced popup list or `Combobox` popover:
    /// sets the uniform virtualized row slot height to `slot_height` and suppresses the outer
    /// full-bleed row hover fill so the transparent vertical gap between inner option pills stays
    /// crisp and un-painted.
    pub fn spaced_popup_kit(&self, slot_height: f32) -> Kit {
        let mut kit = self.kit.clone();
        kit.c.hover = Color::TRANSPARENT;
        kit.metrics.popup_row = Some(rune_kit::PopupRowMetrics {
            height: slot_height,
            ..rune_kit::PopupRowMetrics::kit(&kit)
        });
        kit
    }

    /// Builds a reusable spaced option pill for `Combobox` dropdown popovers (paired with
    /// [`Self::spaced_popup_kit`] using [`COMBOBOX_OPTION_SLOT_HEIGHT`] and `.show_check(false)`).
    pub fn combobox_option_pill(
        &self,
        list_key: &str,
        option_id: &str,
        label: &str,
        chosen: bool,
        active: bool,
    ) -> rune::El {
        rune::row()
            .key(Self::popup_option_pill_key(list_key, option_id))
            .w_full()
            .min_w(0.0)
            .h(COMBOBOX_OPTION_PILL_HEIGHT)
            .px(8.0)
            .gap(6.0)
            .items_center()
            .radius(self.kit.radius.sm)
            .fill(if active {
                self.hover_bg
            } else {
                Color::TRANSPARENT
            })
            .hover_fill(self.hover_bg)
            .child(
                rune::text(label)
                    .font(rune::TextStyle::new(
                        12.0,
                        if chosen { 500.0 } else { 400.0 },
                    ))
                    .color(self.terminal_fg)
                    .grow(1.0)
                    .shrink()
                    .truncate(),
            )
            .child(
                rune::icon(self.kit.glyph.check_small, self.kit.text_size(14.0))
                    .color(self.kit.c.icon_base)
                    .opacity(if chosen { 1.0 } else { 0.0 }),
            )
    }

    /// Builds a `rune-kit` semantic theme override snapshot for the focused **Pane**'s
    /// **Environment**.
    pub fn theme_override(&self) -> EnvironmentThemeOverride {
        EnvironmentThemeOverride {
            environment: self.environment,
            dark: self.dark,
            kit: self.kit.clone(),
            warning_stripe_color: self.warning_stripe_color,
            warning_stripe_height: self.warning_stripe_height,
            focused_pane_border: self.focused_pane_border,
            focused_pane_border_width: self.focused_pane_border_width,
            status_banner_text: self.warning_banner_text,
            status_banner_bg: self.warning_banner_bg,
            status_banner_fg: self.warning_banner_fg,
            status_banner_border: self.warning_banner_border,
        }
    }
}
