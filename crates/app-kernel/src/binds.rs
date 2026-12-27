//! Compile-time shortcut whitelist and 4-layer key router (`docs/architecture.md` §2 Red Line #5, §5).
//!
//! Routing order: `WindowAccelerator -> BeforePlugins -> (Plugins) -> AfterPlugins -> Global`.
//! While a terminal Pane has focus, ONLY bindings marked `takes_from_pane = true` may intercept;
//! all other keystrokes pass losslessly to the remote PTY.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use vt_core::{TerminalKey, TerminalModifiers};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum KeySpec {
    Char(char),
    PageUp,
    PageDown,
    Home,
    End,
    Up,
    Down,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyChord {
    pub key: KeySpec,
    pub mods: TerminalModifiers,
}

impl KeyChord {
    /// Normalizes ASCII character specs to lowercase for canonical matching and comparison.
    pub fn normalized(self) -> Self {
        let key = match self.key {
            KeySpec::Char(c) => KeySpec::Char(c.to_ascii_lowercase()),
            other => other,
        };
        Self {
            key,
            mods: self.mods,
        }
    }

    /// Converts a logical [`TerminalKey`] + [`TerminalModifiers`] event into a recordable
    /// [`KeyChord`], returning `None` for modifier-only or unsupported keys.
    pub fn from_terminal_key(key: &TerminalKey, mods: TerminalModifiers) -> Option<Self> {
        let spec = key_to_spec(key)?;
        Some(Self { key: spec, mods }.normalized())
    }

    /// Formats this chord into a concise, human-readable shortcut label (e.g. `Ctrl + Shift + D`).
    pub fn display_label(self) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(5);
        if self.mods.ctrl {
            parts.push("Ctrl".to_owned());
        }
        if self.mods.alt {
            parts.push("Alt".to_owned());
        }
        if self.mods.shift {
            parts.push("Shift".to_owned());
        }
        if self.mods.super_key {
            parts.push("⌘".to_owned());
        }
        let key_str = match self.key {
            KeySpec::Char(' ') => "Space".to_owned(),
            KeySpec::Char(c) => c.to_ascii_uppercase().to_string(),
            KeySpec::PageUp => "PageUp".to_owned(),
            KeySpec::PageDown => "PageDown".to_owned(),
            KeySpec::Home => "Home".to_owned(),
            KeySpec::End => "End".to_owned(),
            KeySpec::Up => "Up".to_owned(),
            KeySpec::Down => "Down".to_owned(),
        };
        parts.push(key_str);
        parts.join(" + ")
    }
}

#[derive(Serialize, Deserialize)]
struct KeyChordSerde {
    key: KeySpec,
    #[serde(default)]
    ctrl: bool,
    #[serde(default)]
    alt: bool,
    #[serde(default)]
    shift: bool,
    #[serde(default)]
    super_key: bool,
}

impl Serialize for KeyChord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let norm = self.normalized();
        KeyChordSerde {
            key: norm.key,
            ctrl: norm.mods.ctrl,
            alt: norm.mods.alt,
            shift: norm.mods.shift,
            super_key: norm.mods.super_key,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for KeyChord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = KeyChordSerde::deserialize(deserializer)?;
        Ok(Self {
            key: raw.key,
            mods: TerminalModifiers {
                ctrl: raw.ctrl,
                alt: raw.alt,
                shift: raw.shift,
                super_key: raw.super_key,
            },
        }
        .normalized())
    }
}

/// Persisted per-action user keybind overrides stored in `VaultSettings`.
pub type KeybindOverrides = BTreeMap<BindAction, KeyChord>;

/// Deterministic shortcut evaluation layer (`docs/architecture.md` §5 Phase 3 `React`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindLayer {
    WindowAccelerator,
    BeforePlugins,
    AfterPlugins,
    Global,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindAction {
    ScrollPageUp,
    ScrollPageDown,
    ScrollToTop,
    ScrollToBottom,
    CopySelection,
    PasteClipboard,
    QuickConnect,
    NewTab,
    ClosePane,
    SplitHorizontal,
    SplitVertical,
    FocusNextPane,
    FocusPrevPane,
    LockVault,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    JumpPrevPrompt,
    JumpNextPrompt,
    CopyLastCommandOutput,
}

impl BindAction {
    /// Ordered list of all customizable shortcut actions displayed in `Settings → 快捷键`.
    pub const ALL_CUSTOMIZABLE: &'static [Self] = &[
        Self::QuickConnect,
        Self::NewTab,
        Self::ClosePane,
        Self::SplitHorizontal,
        Self::SplitVertical,
        Self::FocusNextPane,
        Self::FocusPrevPane,
        Self::LockVault,
        Self::CopySelection,
        Self::PasteClipboard,
        Self::CopyLastCommandOutput,
        Self::JumpPrevPrompt,
        Self::JumpNextPrompt,
        Self::ZoomIn,
        Self::ZoomOut,
        Self::ZoomReset,
        Self::ScrollPageUp,
        Self::ScrollPageDown,
        Self::ScrollToTop,
        Self::ScrollToBottom,
    ];

    /// Human-readable Simplified Chinese label shown in `Settings → 快捷键`.
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::QuickConnect => "快捷连接 / 命令面板",
            Self::NewTab => "新建标签页",
            Self::ClosePane => "关闭当前窗格",
            Self::SplitHorizontal => "左右分屏",
            Self::SplitVertical => "上下分屏",
            Self::FocusNextPane => "聚焦下一个窗格",
            Self::FocusPrevPane => "聚焦上一个窗格",
            Self::LockVault => "锁定 Vault",
            Self::CopySelection => "复制选中终端文本",
            Self::PasteClipboard => "粘贴剪贴板内容",
            Self::CopyLastCommandOutput => "复制上一条命令输出",
            Self::JumpPrevPrompt => "跳到上一条命令",
            Self::JumpNextPrompt => "跳到下一条命令",
            Self::ZoomIn => "放大终端字号",
            Self::ZoomOut => "缩小终端字号",
            Self::ZoomReset => "重置终端字号",
            Self::ScrollPageUp => "向上翻页回滚",
            Self::ScrollPageDown => "向下翻页回滚",
            Self::ScrollToTop => "滚动至回滚顶部",
            Self::ScrollToBottom => "滚动至终端底部",
        }
    }

    /// Canonical [`BindLayer`] preserved when an action is overridden by user settings.
    pub const fn canonical_layer(self) -> BindLayer {
        match self {
            Self::ScrollPageUp
            | Self::ScrollPageDown
            | Self::ScrollToTop
            | Self::ScrollToBottom
            | Self::JumpPrevPrompt
            | Self::JumpNextPrompt => BindLayer::BeforePlugins,
            _ => BindLayer::WindowAccelerator,
        }
    }

    /// Primary default shortcut chord for display in `Settings → 快捷键`.
    pub fn default_primary_chord(self) -> KeyChord {
        DEFAULT_BINDS
            .iter()
            .find(|b| b.action == self)
            .map(|b| b.chord)
            .unwrap_or(KeyChord {
                key: KeySpec::Char('k'),
                mods: CTRL_SHIFT,
            })
    }
}

/// Compile-time shortcut binding entry.
///
/// While a terminal Pane has focus, ONLY bindings with `takes_from_pane = true` are intercepted;
/// every other keystroke (including `Ctrl+C` and `Ctrl+R`) passes losslessly to the remote PTY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bind {
    pub chord: KeyChord,
    pub action: BindAction,
    pub layer: BindLayer,
    pub takes_from_pane: bool,
}

/// Outcome of routing a key event through the 4-layer shortcut pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRouteOutcome {
    /// Matched a compile-time `Bind` in `layer`.
    Bound {
        layer: BindLayer,
        action: BindAction,
    },
    /// Consumed by a plugin hook evaluated between `BeforePlugins` and `AfterPlugins`.
    PluginConsumed,
    /// Pass losslessly to the focused terminal Pane's PTY encoder.
    PassToTerminal,
    /// Unhandled while no terminal Pane is focused.
    Unhandled,
}

const CTRL_SHIFT: TerminalModifiers = TerminalModifiers {
    ctrl: true,
    alt: false,
    shift: true,
    super_key: false,
};

const SUPER: TerminalModifiers = TerminalModifiers {
    ctrl: false,
    alt: false,
    shift: false,
    super_key: true,
};

const SUPER_SHIFT: TerminalModifiers = TerminalModifiers {
    ctrl: false,
    alt: false,
    shift: true,
    super_key: true,
};

pub const DEFAULT_BINDS: &[Bind] = &[
    // ---- WindowAccelerator (explicit terminal-safe clipboard & OS accelerators) ----
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('c'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::CopySelection,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('v'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::PasteClipboard,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('c'),
            mods: SUPER,
        },
        action: BindAction::CopySelection,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('v'),
            mods: SUPER,
        },
        action: BindAction::PasteClipboard,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('k'),
            mods: SUPER,
        },
        action: BindAction::QuickConnect,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('k'),
            mods: TerminalModifiers::CTRL,
        },
        action: BindAction::QuickConnect,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('l'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::LockVault,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('l'),
            mods: SUPER_SHIFT,
        },
        action: BindAction::LockVault,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    // Live terminal font zoom accelerators (Ctrl/Cmd + = / + / - / 0)
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('='),
            mods: TerminalModifiers::CTRL,
        },
        action: BindAction::ZoomIn,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('+'),
            mods: TerminalModifiers::CTRL,
        },
        action: BindAction::ZoomIn,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('='),
            mods: CTRL_SHIFT,
        },
        action: BindAction::ZoomIn,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('+'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::ZoomIn,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('='),
            mods: SUPER,
        },
        action: BindAction::ZoomIn,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('+'),
            mods: SUPER,
        },
        action: BindAction::ZoomIn,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('='),
            mods: SUPER_SHIFT,
        },
        action: BindAction::ZoomIn,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('+'),
            mods: SUPER_SHIFT,
        },
        action: BindAction::ZoomIn,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('-'),
            mods: TerminalModifiers::CTRL,
        },
        action: BindAction::ZoomOut,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('-'),
            mods: SUPER,
        },
        action: BindAction::ZoomOut,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('0'),
            mods: TerminalModifiers::CTRL,
        },
        action: BindAction::ZoomReset,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('0'),
            mods: SUPER,
        },
        action: BindAction::ZoomReset,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    // Workspace Tab & Split accelerators (never bind bare Ctrl+<letter> so terminal PTY stays lossless)
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('t'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::NewTab,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('t'),
            mods: SUPER,
        },
        action: BindAction::NewTab,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('w'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::ClosePane,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('w'),
            mods: SUPER,
        },
        action: BindAction::ClosePane,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('d'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::SplitHorizontal,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('d'),
            mods: SUPER,
        },
        action: BindAction::SplitHorizontal,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('e'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::SplitVertical,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('d'),
            mods: SUPER_SHIFT,
        },
        action: BindAction::SplitVertical,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char(']'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::FocusNextPane,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('['),
            mods: CTRL_SHIFT,
        },
        action: BindAction::FocusPrevPane,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char(']'),
            mods: SUPER,
        },
        action: BindAction::FocusNextPane,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('['),
            mods: SUPER,
        },
        action: BindAction::FocusPrevPane,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('o'),
            mods: CTRL_SHIFT,
        },
        action: BindAction::CopyLastCommandOutput,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Char('o'),
            mods: SUPER_SHIFT,
        },
        action: BindAction::CopyLastCommandOutput,
        layer: BindLayer::WindowAccelerator,
        takes_from_pane: true,
    },
    // ---- BeforePlugins (scrollback & OSC 133 prompt navigation whitelisted from focused Pane) ----
    Bind {
        chord: KeyChord {
            key: KeySpec::Up,
            mods: CTRL_SHIFT,
        },
        action: BindAction::JumpPrevPrompt,
        layer: BindLayer::BeforePlugins,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Up,
            mods: SUPER_SHIFT,
        },
        action: BindAction::JumpPrevPrompt,
        layer: BindLayer::BeforePlugins,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Down,
            mods: CTRL_SHIFT,
        },
        action: BindAction::JumpNextPrompt,
        layer: BindLayer::BeforePlugins,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Down,
            mods: SUPER_SHIFT,
        },
        action: BindAction::JumpNextPrompt,
        layer: BindLayer::BeforePlugins,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::PageUp,
            mods: TerminalModifiers::SHIFT,
        },
        action: BindAction::ScrollPageUp,
        layer: BindLayer::BeforePlugins,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::PageDown,
            mods: TerminalModifiers::SHIFT,
        },
        action: BindAction::ScrollPageDown,
        layer: BindLayer::BeforePlugins,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::Home,
            mods: TerminalModifiers::SHIFT,
        },
        action: BindAction::ScrollToTop,
        layer: BindLayer::BeforePlugins,
        takes_from_pane: true,
    },
    Bind {
        chord: KeyChord {
            key: KeySpec::End,
            mods: TerminalModifiers::SHIFT,
        },
        action: BindAction::ScrollToBottom,
        layer: BindLayer::BeforePlugins,
        takes_from_pane: true,
    },
];

fn key_to_spec(key: &TerminalKey) -> Option<KeySpec> {
    match key {
        TerminalKey::PageUp => Some(KeySpec::PageUp),
        TerminalKey::PageDown => Some(KeySpec::PageDown),
        TerminalKey::Home => Some(KeySpec::Home),
        TerminalKey::End => Some(KeySpec::End),
        TerminalKey::Up => Some(KeySpec::Up),
        TerminalKey::Down => Some(KeySpec::Down),
        TerminalKey::Text(s) => {
            let mut chars = s.chars();
            let ch = chars.next()?;
            if chars.next().is_some() {
                return None;
            }
            Some(KeySpec::Char(ch.to_ascii_lowercase()))
        }
        _ => None,
    }
}

fn find_in_layer(
    binds: &[Bind],
    layer: BindLayer,
    spec: KeySpec,
    mods: TerminalModifiers,
    terminal_focused: bool,
) -> Option<BindAction> {
    for bind in binds {
        if bind.layer != layer {
            continue;
        }
        if bind.chord.key == spec && bind.chord.mods == mods {
            if terminal_focused && !bind.takes_from_pane {
                continue;
            }
            return Some(bind.action);
        }
    }
    None
}

/// Routes a key event strictly across `WindowAccelerator -> BeforePlugins -> (plugin_intercept)
/// -> AfterPlugins -> Global`, enforcing Red Line #5 lossless terminal input.
pub fn route_key_layered<F>(
    binds: &[Bind],
    key: &TerminalKey,
    mods: TerminalModifiers,
    terminal_focused: bool,
    mut plugin_intercept: F,
) -> KeyRouteOutcome
where
    F: FnMut(&TerminalKey, TerminalModifiers) -> bool,
{
    let spec = key_to_spec(key);

    if let Some(s) = spec {
        for layer in [BindLayer::WindowAccelerator, BindLayer::BeforePlugins] {
            if let Some(action) = find_in_layer(binds, layer, s, mods, terminal_focused) {
                return KeyRouteOutcome::Bound { layer, action };
            }
        }
    }

    if plugin_intercept(key, mods) {
        return KeyRouteOutcome::PluginConsumed;
    }

    if let Some(s) = spec {
        for layer in [BindLayer::AfterPlugins, BindLayer::Global] {
            if let Some(action) = find_in_layer(binds, layer, s, mods, terminal_focused) {
                return KeyRouteOutcome::Bound { layer, action };
            }
        }
    }

    if terminal_focused {
        KeyRouteOutcome::PassToTerminal
    } else {
        KeyRouteOutcome::Unhandled
    }
}

/// Builds the effective runtime bind table by overlaying persisted `overrides` onto
/// `DEFAULT_BINDS` while preserving each action's canonical [`BindLayer`] and
/// `takes_from_pane = true` semantics.
///
/// Any override that violates Red Line #5 (e.g. from a hand-edited backup) is skipped safely so
/// bare PTY signals remain lossless.
pub fn effective_binds(overrides: &KeybindOverrides) -> Vec<Bind> {
    if overrides.is_empty() {
        return DEFAULT_BINDS.to_vec();
    }
    let mut table: Vec<Bind> = DEFAULT_BINDS
        .iter()
        .copied()
        .filter(|b| !overrides.contains_key(&b.action))
        .collect();
    for (&action, &raw_chord) in overrides {
        let chord = raw_chord.normalized();
        if is_pty_safe_chord(action, chord).is_ok() {
            table.push(Bind {
                chord,
                action,
                layer: action.canonical_layer(),
                takes_from_pane: true,
            });
        } else {
            // Fall back to default binds for this action if a stored override is unsafe.
            table.extend(DEFAULT_BINDS.iter().copied().filter(|b| b.action == action));
        }
    }
    table
}

/// Validates whether `chord` is PTY-safe (Architecture Red Line #5) and collision-free before
/// binding it to `action`.
pub fn validate_keybind_override(
    action: BindAction,
    chord: KeyChord,
    current_overrides: &KeybindOverrides,
) -> Result<KeyChord, String> {
    let norm = chord.normalized();
    is_pty_safe_chord(action, norm)?;

    let effective = effective_binds(current_overrides);
    if let Some(conflict) = effective
        .iter()
        .find(|b| b.action != action && b.chord.normalized() == norm)
    {
        return Err(format!(
            "快捷键「{}」已被「{}」占用，请更换其他组合。",
            norm.display_label(),
            conflict.action.display_label(),
        ));
    }

    Ok(norm)
}

fn is_pty_safe_chord(action: BindAction, chord: KeyChord) -> Result<(), String> {
    let m = chord.mods;
    match chord.key {
        KeySpec::Char(c) => {
            if !m.ctrl && !m.alt && !m.super_key {
                return Err(
                    "不能将普通字符键或单独的 Shift+字符 设为快捷键，否则会影响终端正常输入。"
                        .to_owned(),
                );
            }
            let is_bare_ctrl = m.ctrl && !m.shift && !m.alt && !m.super_key;
            if is_bare_ctrl && c.is_ascii_alphabetic() {
                if action == BindAction::QuickConnect && c == 'k' {
                    return Ok(());
                }
                return Err(format!(
                    "禁止绑定单独的 Ctrl+{}：为保证终端控制信号（如 Ctrl+C / Ctrl+R / Ctrl+L）100% 透传，请改用 Ctrl+Shift、Alt 或 ⌘ 组合。",
                    c.to_ascii_uppercase()
                ));
            }
            Ok(())
        }
        KeySpec::PageUp
        | KeySpec::PageDown
        | KeySpec::Home
        | KeySpec::End
        | KeySpec::Up
        | KeySpec::Down => {
            if !m.ctrl && !m.alt && !m.shift && !m.super_key {
                return Err(
                    "不能绑定无修饰键的导航键（PageUp / PageDown / Home / End / 方向键），请搭配 Shift、Ctrl 或 ⌘ 使用。"
                        .to_owned(),
                );
            }
            Ok(())
        }
    }
}

/// Resolves a key press against an explicit `binds` table without plugins, enforcing Red Line #5
/// lossless terminal input.
pub fn resolve_bind_with(
    binds: &[Bind],
    key: &TerminalKey,
    mods: TerminalModifiers,
    terminal_focused: bool,
) -> Option<BindAction> {
    match route_key_layered(binds, key, mods, terminal_focused, |_, _| false) {
        KeyRouteOutcome::Bound { action, .. } => Some(action),
        _ => None,
    }
}

/// Resolves a key press against `DEFAULT_BINDS` without plugins, enforcing Red Line #5 lossless
/// terminal input.
pub fn resolve_bind(
    key: &TerminalKey,
    mods: TerminalModifiers,
    terminal_focused: bool,
) -> Option<BindAction> {
    resolve_bind_with(DEFAULT_BINDS, key, mods, terminal_focused)
}
