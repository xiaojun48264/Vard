//! Semantic theme and environment visual isolation tokens built on `rune-kit`.
//!
//! Derives distinct visual tokens from the focused Pane's Host `Environment` (`Dev` / `Staging` /
//! `Prod`) so mixed-environment layouts always highlight production Hosts unmistakably.

use app_kernel::Environment;
use rune::Color;
use rune_kit::{Kit, PaletteSeed};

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
}

impl EnvironmentTokens {
    /// Builds accessible semantic tokens for `environment` and `dark` mode via `rune_kit::Kit`.
    pub fn for_environment(environment: Environment, dark: bool) -> Self {
        let (surface_bg, header_bg, terminal_bg, terminal_fg) = if dark {
            (
                Color::srgb(0x0B0E14),
                Color::srgb(0x111622),
                Color::srgb(0x0D1117),
                Color::srgb(0xE6EDF3),
            )
        } else {
            (
                Color::srgb(0xF6F8FA),
                Color::srgb(0xEAEFF5),
                Color::srgb(0xFFFFFF),
                Color::srgb(0x1F2328),
            )
        };

        let (accent_border, badge_bg, badge_fg, badge_label, cursor_color) = match environment {
            Environment::Dev => (
                Color::srgb(0x3B82F6),
                Color::srgb(0x1E3A5F),
                Color::srgb(0x93C5FD),
                "DEV",
                Color::srgb(0x58A6FF),
            ),
            Environment::Staging => (
                Color::srgb(0xF59E0B),
                Color::srgb(0x5C3D0A),
                Color::srgb(0xFDE68A),
                "STAGING",
                Color::srgb(0xFBBF24),
            ),
            Environment::Prod => (
                Color::srgb(0xEF4444),
                Color::srgb(0x7F1D1D),
                Color::srgb(0xFECACA),
                "PROD",
                Color::srgb(0xF87171),
            ),
        };

        let kit = Kit::from_palette(PaletteSeed {
            bg: surface_bg,
            fg: terminal_fg,
            accent: accent_border,
        });

        let status_fg = if dark {
            Color::srgb(0x8B949E)
        } else {
            Color::srgb(0x57606A)
        };

        Self {
            environment,
            dark,
            kit,
            surface_bg,
            header_bg,
            terminal_bg,
            terminal_fg,
            accent_border,
            badge_bg,
            badge_fg,
            badge_label,
            status_fg,
            cursor_color,
        }
    }
}
