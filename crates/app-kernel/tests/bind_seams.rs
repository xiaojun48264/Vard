use app_kernel::{
    Bind, BindAction, BindLayer, DEFAULT_BINDS, KeyChord, KeyRouteOutcome, KeySpec, resolve_bind,
    route_key_layered,
};
use vt_core::{TerminalKey, TerminalModifiers};

#[test]
fn terminal_focus_passes_ctrl_c_and_ctrl_r_losslessly_unless_takes_from_pane() {
    // Ctrl+C, Ctrl+R, Ctrl+D, Ctrl+A, Ctrl+L, Ctrl+W, Ctrl+K must NEVER be swallowed while a
    // terminal Pane has focus.
    for ch in ["c", "r", "d", "a", "e", "l", "w", "u", "k"] {
        assert_eq!(
            route_key_layered(
                DEFAULT_BINDS,
                &TerminalKey::Text(ch.into()),
                TerminalModifiers::CTRL,
                true,
                |_, _| false,
            ),
            KeyRouteOutcome::PassToTerminal,
            "Ctrl+{ch} must pass losslessly to focused terminal PTY"
        );
        assert_eq!(
            resolve_bind(&TerminalKey::Text(ch.into()), TerminalModifiers::CTRL, true),
            None
        );
    }

    // Explicitly whitelisted `takes_from_pane = true` bindings intercept even while focused.
    let ctrl_shift = TerminalModifiers {
        ctrl: true,
        shift: true,
        ..TerminalModifiers::NONE
    };
    assert_eq!(
        route_key_layered(
            DEFAULT_BINDS,
            &TerminalKey::Text("c".into()),
            ctrl_shift,
            true,
            |_, _| false,
        ),
        KeyRouteOutcome::Bound {
            layer: BindLayer::WindowAccelerator,
            action: BindAction::CopySelection,
        }
    );
    assert_eq!(
        route_key_layered(
            DEFAULT_BINDS,
            &TerminalKey::Text("v".into()),
            ctrl_shift,
            true,
            |_, _| false,
        ),
        KeyRouteOutcome::Bound {
            layer: BindLayer::WindowAccelerator,
            action: BindAction::PasteClipboard,
        }
    );
    assert_eq!(
        resolve_bind(&TerminalKey::PageUp, TerminalModifiers::SHIFT, true),
        Some(BindAction::ScrollPageUp)
    );
    assert_eq!(
        resolve_bind(&TerminalKey::PageDown, TerminalModifiers::SHIFT, true),
        Some(BindAction::ScrollPageDown)
    );
    assert_eq!(
        resolve_bind(&TerminalKey::Home, TerminalModifiers::SHIFT, true),
        Some(BindAction::ScrollToTop)
    );
    assert_eq!(
        resolve_bind(&TerminalKey::End, TerminalModifiers::SHIFT, true),
        Some(BindAction::ScrollToBottom)
    );

    // Bindings with `takes_from_pane = false` (e.g. Global Ctrl+K) are suppressed while a terminal
    // Pane is focused, and active only when terminal focus is elsewhere.
    assert_eq!(
        route_key_layered(
            DEFAULT_BINDS,
            &TerminalKey::Text("k".into()),
            TerminalModifiers::CTRL,
            false,
            |_, _| false,
        ),
        KeyRouteOutcome::Bound {
            layer: BindLayer::Global,
            action: BindAction::QuickConnect,
        }
    );
    assert_eq!(
        resolve_bind(
            &TerminalKey::Text("k".into()),
            TerminalModifiers::CTRL,
            false
        ),
        Some(BindAction::QuickConnect)
    );
}

#[test]
fn layered_routing_enforces_window_accelerator_before_plugins_after_plugins_global_order() {
    let chord = KeyChord {
        key: KeySpec::Char('p'),
        mods: TerminalModifiers {
            ctrl: true,
            shift: true,
            ..TerminalModifiers::NONE
        },
    };
    let key = TerminalKey::Text("p".into());

    // 1. WindowAccelerator beats BeforePlugins, plugins, AfterPlugins, and Global regardless of slice order.
    let table_all = [
        Bind {
            chord,
            action: BindAction::QuickConnect,
            layer: BindLayer::Global,
            takes_from_pane: true,
        },
        Bind {
            chord,
            action: BindAction::ScrollToBottom,
            layer: BindLayer::AfterPlugins,
            takes_from_pane: true,
        },
        Bind {
            chord,
            action: BindAction::ScrollPageUp,
            layer: BindLayer::BeforePlugins,
            takes_from_pane: true,
        },
        Bind {
            chord,
            action: BindAction::CopySelection,
            layer: BindLayer::WindowAccelerator,
            takes_from_pane: true,
        },
    ];
    assert_eq!(
        route_key_layered(&table_all, &key, chord.mods, true, |_, _| true),
        KeyRouteOutcome::Bound {
            layer: BindLayer::WindowAccelerator,
            action: BindAction::CopySelection,
        }
    );

    // 2. BeforePlugins beats plugin interception.
    assert_eq!(
        route_key_layered(&table_all[..3], &key, chord.mods, true, |_, _| true),
        KeyRouteOutcome::Bound {
            layer: BindLayer::BeforePlugins,
            action: BindAction::ScrollPageUp,
        }
    );

    // 3. Plugin interception runs between BeforePlugins and AfterPlugins.
    assert_eq!(
        route_key_layered(&table_all[..2], &key, chord.mods, true, |_, _| true),
        KeyRouteOutcome::PluginConsumed
    );

    // 4. When plugin declines, AfterPlugins beats Global.
    assert_eq!(
        route_key_layered(&table_all[..2], &key, chord.mods, true, |_, _| false),
        KeyRouteOutcome::Bound {
            layer: BindLayer::AfterPlugins,
            action: BindAction::ScrollToBottom,
        }
    );

    // 5. Global runs last when no higher layer matched.
    assert_eq!(
        route_key_layered(&table_all[..1], &key, chord.mods, true, |_, _| false),
        KeyRouteOutcome::Bound {
            layer: BindLayer::Global,
            action: BindAction::QuickConnect,
        }
    );

    // 6. Unmatched key while terminal is unfocused returns Unhandled.
    assert_eq!(
        route_key_layered(&[], &key, chord.mods, false, |_, _| false),
        KeyRouteOutcome::Unhandled
    );
}
