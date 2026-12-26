//! Persisted terminal typography, cursor shape/blink, and curated color scheme presets
//! shared across `vault-core`, `feature-terminal-surface`, and `apps/desktop`.

use serde::{Deserialize, Serialize};
use vt_core::{CursorShape, Rgb};

pub const MIN_TERMINAL_FONT_SIZE: u16 = 10;
pub const MAX_TERMINAL_FONT_SIZE: u16 = 24;
pub const DEFAULT_TERMINAL_FONT_SIZE: u16 = 13;

pub const MIN_TERMINAL_LINE_HEIGHT_PCT: u16 = 110;
pub const MAX_TERMINAL_LINE_HEIGHT_PCT: u16 = 170;
pub const DEFAULT_TERMINAL_LINE_HEIGHT_PCT: u16 = 138;

/// Live terminal font zoom operation dispatched by `Ctrl/Cmd + = / - / 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TerminalZoomOp {
    In,
    Out,
    Reset,
}

/// Configurable default cursor shape for terminal **Panes**.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalCursorStyle {
    #[default]
    Block,
    Bar,
    Underline,
}

impl TerminalCursorStyle {
    pub const ALL: &'static [Self] = &[Self::Block, Self::Bar, Self::Underline];

    pub const fn to_vt_cursor_shape(self) -> CursorShape {
        match self {
            Self::Block => CursorShape::Block,
            Self::Bar => CursorShape::Bar,
            Self::Underline => CursorShape::Underline,
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Bar => "bar",
            Self::Underline => "underline",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Block => "块状",
            Self::Bar => "竖线",
            Self::Underline => "下划线",
        }
    }
}

/// Curated built-in terminal color presets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalColorScheme {
    #[default]
    DefaultDark,
    CleanLight,
    SolarizedDark,
    Nord,
    TokyoNight,
}

/// Resolved RGB palette for a [`TerminalColorScheme`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalColorPalette {
    pub fg: Rgb,
    pub bg: Rgb,
    pub cursor: Rgb,
    pub ansi: [Rgb; 16],
}

impl TerminalColorPalette {
    /// Expands this 16-color ANSI palette into a full 256-color xterm palette (preserving standard
    /// 6x6x6 color cube at `16..=231` and 24-step grayscale ramp at `232..=255`).
    pub fn to_256_palette(&self) -> [Rgb; 256] {
        let mut out = [Rgb::new(0, 0, 0); 256];
        out[..16].copy_from_slice(&self.ansi);

        const LEVELS: [u8; 6] = [0x00, 0x5F, 0x87, 0xAF, 0xD7, 0xFF];
        let mut idx = 16usize;
        for &r in &LEVELS {
            for &g in &LEVELS {
                for &b in &LEVELS {
                    out[idx] = Rgb::new(r, g, b);
                    idx += 1;
                }
            }
        }
        for step in 0..24u8 {
            let v = 8u8.saturating_add(step.saturating_mul(10));
            out[232 + usize::from(step)] = Rgb::new(v, v, v);
        }
        out
    }

    /// Returns `true` when this palette's terminal background has light relative luminance.
    pub fn is_light(&self) -> bool {
        is_light_rgb(self.bg)
    }
}

/// Returns `true` when `rgb` has perceived luminance >= 50% (suitable for deciding contrast of
/// highlight overlays on light vs dark terminal backgrounds).
pub fn is_light_rgb(rgb: Rgb) -> bool {
    let lum = 0.2126 * f32::from(rgb.r) + 0.7152 * f32::from(rgb.g) + 0.0722 * f32::from(rgb.b);
    lum >= 128.0
}

impl TerminalColorScheme {
    pub const ALL: &'static [Self] = &[
        Self::DefaultDark,
        Self::CleanLight,
        Self::SolarizedDark,
        Self::Nord,
        Self::TokyoNight,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::DefaultDark => "default-dark",
            Self::CleanLight => "clean-light",
            Self::SolarizedDark => "solarized-dark",
            Self::Nord => "nord",
            Self::TokyoNight => "tokyo-night",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::DefaultDark => "默认深色",
            Self::CleanLight => "简洁浅色",
            Self::SolarizedDark => "Solarized Dark",
            Self::Nord => "Nord",
            Self::TokyoNight => "Tokyo Night",
        }
    }

    pub const fn palette(self) -> TerminalColorPalette {
        match self {
            Self::DefaultDark => TerminalColorPalette {
                bg: Rgb::new(0x09, 0x09, 0x0B),
                fg: Rgb::new(0xED, 0xED, 0xEF),
                cursor: Rgb::new(0x60, 0xA5, 0xFA),
                ansi: [
                    Rgb::new(0x18, 0x18, 0x1B),
                    Rgb::new(0xEF, 0x44, 0x44),
                    Rgb::new(0x34, 0xD3, 0x99),
                    Rgb::new(0xF5, 0x9E, 0x0B),
                    Rgb::new(0x60, 0xA5, 0xFA),
                    Rgb::new(0xC0, 0x84, 0xFC),
                    Rgb::new(0x22, 0xD3, 0xEE),
                    Rgb::new(0xD4, 0xD4, 0xD8),
                    Rgb::new(0x52, 0x52, 0x5B),
                    Rgb::new(0xFC, 0xA5, 0xA5),
                    Rgb::new(0x6E, 0xE7, 0xB7),
                    Rgb::new(0xFC, 0xD3, 0x4D),
                    Rgb::new(0x93, 0xC5, 0xFD),
                    Rgb::new(0xD8, 0xB4, 0xFE),
                    Rgb::new(0x67, 0xE8, 0xF9),
                    Rgb::new(0xF4, 0xF4, 0xF5),
                ],
            },
            Self::CleanLight => TerminalColorPalette {
                bg: Rgb::new(0xFF, 0xFF, 0xFF),
                fg: Rgb::new(0x18, 0x18, 0x1B),
                cursor: Rgb::new(0x25, 0x63, 0xEB),
                ansi: [
                    Rgb::new(0x18, 0x18, 0x1B),
                    Rgb::new(0xDC, 0x26, 0x26),
                    Rgb::new(0x05, 0x96, 0x69),
                    Rgb::new(0xB4, 0x53, 0x09),
                    Rgb::new(0x25, 0x63, 0xEB),
                    Rgb::new(0x7C, 0x3A, 0xED),
                    Rgb::new(0x08, 0x91, 0xB2),
                    Rgb::new(0x52, 0x52, 0x5B),
                    Rgb::new(0x71, 0x71, 0x7A),
                    Rgb::new(0xEF, 0x44, 0x44),
                    Rgb::new(0x10, 0xB9, 0x81),
                    Rgb::new(0xD9, 0x77, 0x06),
                    Rgb::new(0x3B, 0x82, 0xF6),
                    Rgb::new(0x8B, 0x5C, 0xF6),
                    Rgb::new(0x06, 0xB6, 0xD4),
                    Rgb::new(0xA1, 0xA1, 0xAA),
                ],
            },
            Self::SolarizedDark => TerminalColorPalette {
                bg: Rgb::new(0x00, 0x2B, 0x36),
                fg: Rgb::new(0x83, 0x94, 0x96),
                cursor: Rgb::new(0x93, 0xA1, 0xA1),
                ansi: [
                    Rgb::new(0x07, 0x36, 0x42),
                    Rgb::new(0xDC, 0x32, 0x2F),
                    Rgb::new(0x85, 0x99, 0x00),
                    Rgb::new(0xB5, 0x89, 0x00),
                    Rgb::new(0x26, 0x8B, 0xD2),
                    Rgb::new(0xD3, 0x36, 0x82),
                    Rgb::new(0x2A, 0xA1, 0x98),
                    Rgb::new(0xEE, 0xE8, 0xD5),
                    Rgb::new(0x58, 0x6E, 0x75),
                    Rgb::new(0xCB, 0x4B, 0x16),
                    Rgb::new(0x58, 0x6E, 0x75),
                    Rgb::new(0x65, 0x7B, 0x83),
                    Rgb::new(0x83, 0x94, 0x96),
                    Rgb::new(0x6C, 0x71, 0xC4),
                    Rgb::new(0x93, 0xA1, 0xA1),
                    Rgb::new(0xFD, 0xF6, 0xE3),
                ],
            },
            Self::Nord => TerminalColorPalette {
                bg: Rgb::new(0x2E, 0x34, 0x40),
                fg: Rgb::new(0xD8, 0xDE, 0xE9),
                cursor: Rgb::new(0x88, 0xC0, 0xD0),
                ansi: [
                    Rgb::new(0x3B, 0x42, 0x52),
                    Rgb::new(0xBF, 0x61, 0x6A),
                    Rgb::new(0xA3, 0xBE, 0x8C),
                    Rgb::new(0xEB, 0xCB, 0x8B),
                    Rgb::new(0x81, 0xA1, 0xC1),
                    Rgb::new(0xB4, 0x8E, 0xAD),
                    Rgb::new(0x88, 0xC0, 0xD0),
                    Rgb::new(0xE5, 0xE9, 0xF0),
                    Rgb::new(0x4C, 0x56, 0x6A),
                    Rgb::new(0xBF, 0x61, 0x6A),
                    Rgb::new(0xA3, 0xBE, 0x8C),
                    Rgb::new(0xEB, 0xCB, 0x8B),
                    Rgb::new(0x81, 0xA1, 0xC1),
                    Rgb::new(0xB4, 0x8E, 0xAD),
                    Rgb::new(0x8F, 0xBC, 0xBB),
                    Rgb::new(0xEC, 0xEF, 0xF4),
                ],
            },
            Self::TokyoNight => TerminalColorPalette {
                bg: Rgb::new(0x1A, 0x1B, 0x26),
                fg: Rgb::new(0xC0, 0xCA, 0xF5),
                cursor: Rgb::new(0xC0, 0xCA, 0xF5),
                ansi: [
                    Rgb::new(0x15, 0x16, 0x1E),
                    Rgb::new(0xF7, 0x76, 0x8E),
                    Rgb::new(0x9E, 0xCE, 0x6A),
                    Rgb::new(0xE0, 0xAF, 0x68),
                    Rgb::new(0x7A, 0xA2, 0xF7),
                    Rgb::new(0xBB, 0x9A, 0xF7),
                    Rgb::new(0x7D, 0xCF, 0xFF),
                    Rgb::new(0xA9, 0xB1, 0xD6),
                    Rgb::new(0x41, 0x48, 0x68),
                    Rgb::new(0xF7, 0x76, 0x8E),
                    Rgb::new(0x9E, 0xCE, 0x6A),
                    Rgb::new(0xE0, 0xAF, 0x68),
                    Rgb::new(0x7A, 0xA2, 0xF7),
                    Rgb::new(0xBB, 0x9A, 0xF7),
                    Rgb::new(0x7D, 0xCF, 0xFF),
                    Rgb::new(0xC0, 0xCA, 0xF5),
                ],
            },
        }
    }
}

/// Persisted terminal typography, cursor, and color scheme settings stored in `VaultSettings`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalAppearanceSettings {
    /// Custom monospace font family name (empty uses built-in monospace default).
    #[serde(default)]
    pub font_family: String,
    /// Terminal font size in logical pixels, clamped to `10..=24` (default `13`).
    #[serde(default = "default_terminal_font_size")]
    pub font_size: u16,
    /// Line height percentage relative to `font_size`, clamped to `110..=170` (default `138`).
    #[serde(default = "default_terminal_line_height_pct")]
    pub line_height_pct: u16,
    /// Default terminal cursor shape (`Block` / `Bar` / `Underline`).
    #[serde(default)]
    pub cursor_style: TerminalCursorStyle,
    /// Whether the default terminal cursor blinks.
    #[serde(default)]
    pub cursor_blink: bool,
    /// Active built-in terminal color scheme preset.
    #[serde(default)]
    pub color_scheme: TerminalColorScheme,
}

impl Default for TerminalAppearanceSettings {
    fn default() -> Self {
        Self {
            font_family: String::new(),
            font_size: DEFAULT_TERMINAL_FONT_SIZE,
            line_height_pct: DEFAULT_TERMINAL_LINE_HEIGHT_PCT,
            cursor_style: TerminalCursorStyle::Block,
            cursor_blink: false,
            color_scheme: TerminalColorScheme::DefaultDark,
        }
    }
}

impl TerminalAppearanceSettings {
    /// Returns a normalized copy with trimmed `font_family` and clamped `font_size` / `line_height_pct`.
    pub fn normalized(mut self) -> Self {
        self.font_family = self.font_family.trim().to_owned();
        self.font_size = self
            .font_size
            .clamp(MIN_TERMINAL_FONT_SIZE, MAX_TERMINAL_FONT_SIZE);
        self.line_height_pct = self
            .line_height_pct
            .clamp(MIN_TERMINAL_LINE_HEIGHT_PCT, MAX_TERMINAL_LINE_HEIGHT_PCT);
        self
    }

    pub fn zoom_in(&self) -> Self {
        let mut next = self.clone().normalized();
        next.font_size = next
            .font_size
            .saturating_add(1)
            .clamp(MIN_TERMINAL_FONT_SIZE, MAX_TERMINAL_FONT_SIZE);
        next
    }

    pub fn zoom_out(&self) -> Self {
        let mut next = self.clone().normalized();
        next.font_size = next
            .font_size
            .saturating_sub(1)
            .clamp(MIN_TERMINAL_FONT_SIZE, MAX_TERMINAL_FONT_SIZE);
        next
    }

    pub fn zoom_reset(&self) -> Self {
        let mut next = self.clone().normalized();
        next.font_size = DEFAULT_TERMINAL_FONT_SIZE;
        next
    }

    pub fn apply_zoom(&self, op: TerminalZoomOp) -> Self {
        match op {
            TerminalZoomOp::In => self.zoom_in(),
            TerminalZoomOp::Out => self.zoom_out(),
            TerminalZoomOp::Reset => self.zoom_reset(),
        }
    }

    /// Computes the integer-rounded cell height in logical points from `font_size` and `line_height_pct`.
    ///
    /// At defaults (`13px`, `138%`), returns `18.0` pt.
    pub fn cell_height_pt(&self) -> f32 {
        let size = f32::from(
            self.font_size
                .clamp(MIN_TERMINAL_FONT_SIZE, MAX_TERMINAL_FONT_SIZE),
        );
        let pct = f32::from(
            self.line_height_pct
                .clamp(MIN_TERMINAL_LINE_HEIGHT_PCT, MAX_TERMINAL_LINE_HEIGHT_PCT),
        );
        (size * pct / 100.0).round().max(12.0)
    }
}

const fn default_terminal_font_size() -> u16 {
    DEFAULT_TERMINAL_FONT_SIZE
}

const fn default_terminal_line_height_pct() -> u16 {
    DEFAULT_TERMINAL_LINE_HEIGHT_PCT
}
