//! Semantic theme and environment visual isolation tokens built on `rune-kit`.
//!
//! Derives distinct visual tokens from the focused Pane's Host `Environment` (`Dev` / `Staging` /
//! `Prod`) so mixed-environment layouts always highlight production Hosts unmistakably.

#![forbid(unsafe_code)]

use app_kernel::Environment;
use rune::Color;
use rune_kit::{Kit, PaletteSeed};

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
#[derive(Clone, Debug)]
pub struct EnvironmentTokens {
    pub environment: Environment,
    pub dark: bool,
    pub kit: Kit,
    pub surface_bg: Color,
    pub header_bg: Color,
    pub terminal_bg: Color,
    pub terminal_fg: Color,
    pub accent_border: Color,
    pub badge_bg: Color,
    pub badge_fg: Color,
    pub badge_label: &'static str,
    pub status_fg: Color,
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
        let (label, bg, fg, border) = match (environment, dark) {
            (Environment::Dev, true) => (
                "DEV",
                Color::srgb(0x1E3A5F),
                Color::srgb(0x93C5FD),
                Color::srgb(0x3B82F6),
            ),
            (Environment::Dev, false) => (
                "DEV",
                Color::srgb(0xDBEAFE),
                Color::srgb(0x1D4ED8),
                Color::srgb(0x2563EB),
            ),
            (Environment::Staging, true) => (
                "STAGING",
                Color::srgb(0x5C3D0A),
                Color::srgb(0xFDE68A),
                Color::srgb(0xF59E0B),
            ),
            (Environment::Staging, false) => (
                "STAGING",
                Color::srgb(0xFEF3C7),
                Color::srgb(0x92400E),
                Color::srgb(0xD97706),
            ),
            (Environment::Prod, true) => (
                "PROD",
                Color::srgb(0x7F1D1D),
                Color::srgb(0xFECACA),
                Color::srgb(0xEF4444),
            ),
            (Environment::Prod, false) => (
                "PROD",
                Color::srgb(0xFEE2E2),
                Color::srgb(0x991B1B),
                Color::srgb(0xDC2626),
            ),
        };
        EnvironmentBadgeTokens {
            environment,
            label,
            bg,
            fg,
            border,
        }
    }

    /// Builds accessible semantic tokens for `environment` and `dark` mode via `rune_kit::Kit`.
    pub fn for_environment(environment: Environment, dark: bool) -> Self {
        let (surface_bg, header_bg, terminal_bg, terminal_fg, status_fg, unfocused_pane_border) =
            if dark {
                (
                    Color::srgb(0x0B0E14),
                    Color::srgb(0x111622),
                    Color::srgb(0x0D1117),
                    Color::srgb(0xE6EDF3),
                    Color::srgb(0x8B949E),
                    Color::srgb(0x2A3241),
                )
            } else {
                (
                    Color::srgb(0xF6F8FA),
                    Color::srgb(0xEAEFF5),
                    Color::srgb(0xFFFFFF),
                    Color::srgb(0x1F2328),
                    Color::srgb(0x57606A),
                    Color::srgb(0xCBD5E1),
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
                Color::srgb(0x3B82F6),
                Color::srgb(0x58A6FF),
                None,
                0.0,
                Color::srgb(0x3B82F6),
                1.5,
                header_bg,
                Color::srgb(0x3B82F6),
                terminal_fg,
                None,
                "DEV",
            ),
            (Environment::Dev, false) => (
                Color::srgb(0x2563EB),
                Color::srgb(0x1D4ED8),
                None,
                0.0,
                Color::srgb(0x2563EB),
                1.5,
                header_bg,
                Color::srgb(0x2563EB),
                terminal_fg,
                None,
                "DEV",
            ),
            (Environment::Staging, true) => (
                Color::srgb(0xF59E0B),
                Color::srgb(0xFBBF24),
                Some(Color::srgb(0xF59E0B)),
                2.0,
                Color::srgb(0xF59E0B),
                2.0,
                Color::srgb(0x3D2605),
                Color::srgb(0xF59E0B),
                Color::srgb(0xFDE68A),
                Some("STAGING ENVIRONMENT — PRE-PRODUCTION HOST"),
                "STAGING · PRE-PROD",
            ),
            (Environment::Staging, false) => (
                Color::srgb(0xD97706),
                Color::srgb(0xB45309),
                Some(Color::srgb(0xD97706)),
                2.0,
                Color::srgb(0xD97706),
                2.0,
                Color::srgb(0xFEF3C7),
                Color::srgb(0xD97706),
                Color::srgb(0x92400E),
                Some("STAGING ENVIRONMENT — PRE-PRODUCTION HOST"),
                "STAGING · PRE-PROD",
            ),
            (Environment::Prod, true) => (
                Color::srgb(0xEF4444),
                Color::srgb(0xF87171),
                Some(Color::srgb(0xEF4444)),
                4.0,
                Color::srgb(0xEF4444),
                2.5,
                Color::srgb(0x450A0A),
                Color::srgb(0xEF4444),
                Color::srgb(0xFECACA),
                Some("PRODUCTION ENVIRONMENT — CAUTION: COMMANDS AFFECT LIVE SYSTEMS"),
                "PROD · LIVE CAUTION",
            ),
            (Environment::Prod, false) => (
                Color::srgb(0xDC2626),
                Color::srgb(0xB91C1C),
                Some(Color::srgb(0xDC2626)),
                4.0,
                Color::srgb(0xDC2626),
                2.5,
                Color::srgb(0xFEE2E2),
                Color::srgb(0xDC2626),
                Color::srgb(0x991B1B),
                Some("PRODUCTION ENVIRONMENT — CAUTION: COMMANDS AFFECT LIVE SYSTEMS"),
                "PROD · LIVE CAUTION",
            ),
        };

        let mut kit = Kit::from_palette(PaletteSeed {
            bg: surface_bg,
            fg: terminal_fg,
            accent: accent_border,
        });
        kit.c.border_focus = focused_pane_border;
        kit.c.border_active = focused_pane_border;

        Self {
            environment,
            dark,
            kit,
            surface_bg,
            header_bg,
            terminal_bg,
            terminal_fg,
            accent_border,
            badge_bg: badge.bg,
            badge_fg: badge.fg,
            badge_label: badge.label,
            status_fg,
            cursor_color,
            warning_stripe_color,
            warning_stripe_height,
            focused_pane_border,
            focused_pane_border_width,
            unfocused_pane_border,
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
