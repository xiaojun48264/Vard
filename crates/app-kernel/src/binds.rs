//! Compile-time shortcut whitelist and 4-layer key router (`docs/architecture.md` §2 Red Line #5, §5).
//!
//! Routing order: `WindowAccelerator -> BeforePlugins -> (Plugins) -> AfterPlugins -> Global`.
//! While a terminal Pane has focus, ONLY bindings marked `takes_from_pane = true` may intercept;
//! all other keystrokes pass losslessly to the remote PTY.

use vt_core::{TerminalKey, TerminalModifiers};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeySpec {
    Char(char),
    PageUp,
    PageDown,
    Home,
    End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyChord {
    pub key: KeySpec,
    pub mods: TerminalModifiers,
}

/// Deterministic shortcut evaluation layer (`docs/architecture.md` §5 Phase 3 `React`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindLayer {
    WindowAccelerator,
    BeforePlugins,
    AfterPlugins,
    Global,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
    // ---- BeforePlugins (scrollback navigation whitelisted from focused Pane) ----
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

/// Resolves a key press against `DEFAULT_BINDS` without plugins, enforcing Red Line #5 lossless
/// terminal input.
pub fn resolve_bind(
    key: &TerminalKey,
    mods: TerminalModifiers,
    terminal_focused: bool,
) -> Option<BindAction> {
    match route_key_layered(DEFAULT_BINDS, key, mods, terminal_focused, |_, _| false) {
        KeyRouteOutcome::Bound { action, .. } => Some(action),
        _ => None,
    }
}
