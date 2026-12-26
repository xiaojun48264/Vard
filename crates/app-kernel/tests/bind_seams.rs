use app_kernel::{
    Bind, BindAction, BindLayer, DEFAULT_BINDS, KeyChord, KeyRouteOutcome, KeySpec, resolve_bind,
    route_key_layered,
};
use vt_core::{TerminalKey, TerminalModifiers};

#[test]
fn terminal_focus_passes_ctrl_c_and_ctrl_r_losslessly_unless_takes_from_pane() {
    // Ctrl+C, Ctrl+R, Ctrl+D, Ctrl+A, Ctrl+E, Ctrl+L, Ctrl+W, Ctrl+U must NEVER be swallowed
    // while a terminal Pane has focus.
    for ch in ["c", "r", "d", "a", "e", "l", "w", "u"] {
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

    // Issue #8: Both Cmd+K (`Super+K`) and `Ctrl+K` are explicitly whitelisted in `DEFAULT_BINDS`
    // with `takes_from_pane = true` so Quick Connect opens even while a terminal Pane has focus.
    assert_eq!(
        route_key_layered(
            DEFAULT_BINDS,
            &TerminalKey::Text("k".into()),
            TerminalModifiers::CTRL,
            true,
            |_, _| false,
        ),
        KeyRouteOutcome::Bound {
            layer: BindLayer::WindowAccelerator,
            action: BindAction::QuickConnect,
        }
    );
    assert_eq!(
        resolve_bind(
            &TerminalKey::Text("k".into()),
            TerminalModifiers::CTRL,
            true
        ),
        Some(BindAction::QuickConnect)
    );
    assert_eq!(
        resolve_bind(
            &TerminalKey::Text("k".into()),
            TerminalModifiers {
                super_key: true,
                ..TerminalModifiers::NONE
            },
            true
        ),
        Some(BindAction::QuickConnect)
    );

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

    // Bindings with `takes_from_pane = false` are suppressed while a terminal Pane is focused,
    // and active only when terminal focus is elsewhere.
    let non_stealing = [Bind {
        chord: KeyChord {
            key: KeySpec::Char('g'),
            mods: TerminalModifiers::CTRL,
        },
        action: BindAction::QuickConnect,
        layer: BindLayer::Global,
        takes_from_pane: false,
    }];
    assert_eq!(
        route_key_layered(
            &non_stealing,
            &TerminalKey::Text("g".into()),
            TerminalModifiers::CTRL,
            true,
            |_, _| false,
        ),
        KeyRouteOutcome::PassToTerminal
    );
    assert_eq!(
        route_key_layered(
            &non_stealing,
            &TerminalKey::Text("g".into()),
            TerminalModifiers::CTRL,
            false,
            |_, _| false,
        ),
        KeyRouteOutcome::Bound {
            layer: BindLayer::Global,
            action: BindAction::QuickConnect,
        }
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

#[test]
fn ctrl_shift_l_and_cmd_shift_l_bind_to_lock_vault_while_bare_ctrl_l_passes_to_pty() {
    let ctrl_shift = TerminalModifiers {
        ctrl: true,
        shift: true,
        ..TerminalModifiers::NONE
    };
    let super_shift = TerminalModifiers {
        super_key: true,
        shift: true,
        ..TerminalModifiers::NONE
    };

    for ch in ["l", "L"] {
        for mods in [ctrl_shift, super_shift] {
            assert_eq!(
                route_key_layered(
                    DEFAULT_BINDS,
                    &TerminalKey::Text(ch.into()),
                    mods,
                    true,
                    |_, _| false,
                ),
                KeyRouteOutcome::Bound {
                    layer: BindLayer::WindowAccelerator,
                    action: BindAction::LockVault,
                },
                "Ctrl/Cmd+Shift+{ch} must lock Vault even while terminal Pane has focus"
            );
            assert_eq!(
                resolve_bind(&TerminalKey::Text(ch.into()), mods, false),
                Some(BindAction::LockVault),
                "Ctrl/Cmd+Shift+{ch} must also resolve when no terminal Pane has focus"
            );
        }
    }

    // Red Line #5: bare Ctrl+L must continue passing losslessly to the focused terminal PTY.
    assert_eq!(
        route_key_layered(
            DEFAULT_BINDS,
            &TerminalKey::Text("l".into()),
            TerminalModifiers::CTRL,
            true,
            |_, _| false,
        ),
        KeyRouteOutcome::PassToTerminal
    );
    assert_eq!(
        resolve_bind(
            &TerminalKey::Text("l".into()),
            TerminalModifiers::CTRL,
            true
        ),
        None
    );
}

#[test]
fn ctrl_and_cmd_zoom_shortcuts_intercept_focused_terminal_pane() {
    let super_mod = TerminalModifiers {
        super_key: true,
        ..TerminalModifiers::NONE
    };
    let ctrl_shift = TerminalModifiers {
        ctrl: true,
        shift: true,
        ..TerminalModifiers::NONE
    };
    let super_shift = TerminalModifiers {
        super_key: true,
        shift: true,
        ..TerminalModifiers::NONE
    };

    for (key_ch, mods) in [
        ("=", TerminalModifiers::CTRL),
        ("+", TerminalModifiers::CTRL),
        ("+", ctrl_shift),
        ("=", ctrl_shift),
        ("=", super_mod),
        ("+", super_mod),
        ("+", super_shift),
        ("=", super_shift),
    ] {
        assert_eq!(
            route_key_layered(
                DEFAULT_BINDS,
                &TerminalKey::Text(key_ch.into()),
                mods,
                true,
                |_, _| false,
            ),
            KeyRouteOutcome::Bound {
                layer: BindLayer::WindowAccelerator,
                action: BindAction::ZoomIn,
            },
            "expected {mods:?}+{key_ch} to bind ZoomIn while terminal Pane is focused"
        );
    }

    for mods in [TerminalModifiers::CTRL, super_mod] {
        assert_eq!(
            route_key_layered(
                DEFAULT_BINDS,
                &TerminalKey::Text("-".into()),
                mods,
                true,
                |_, _| false,
            ),
            KeyRouteOutcome::Bound {
                layer: BindLayer::WindowAccelerator,
                action: BindAction::ZoomOut,
            }
        );
        assert_eq!(
            route_key_layered(
                DEFAULT_BINDS,
                &TerminalKey::Text("0".into()),
                mods,
                true,
                |_, _| false,
            ),
            KeyRouteOutcome::Bound {
                layer: BindLayer::WindowAccelerator,
                action: BindAction::ZoomReset,
            }
        );
    }
}

#[test]
fn keybind_override_validation_blocks_pty_signals_bare_keys_and_collisions_and_routes_custom_chords()
 {
    use app_kernel::{
        KeybindOverrides, effective_binds, resolve_bind_with, validate_keybind_override,
    };

    let mut overrides = KeybindOverrides::new();

    // 1. Bare Ctrl+<letter> (except Ctrl+K for QuickConnect) must be rejected to keep PTY lossless.
    for ch in ['c', 'r', 'd', 'l', 'z', 'u', 'w'] {
        let chord = KeyChord {
            key: KeySpec::Char(ch),
            mods: TerminalModifiers::CTRL,
        };
        assert!(
            validate_keybind_override(BindAction::NewTab, chord, &overrides).is_err(),
            "Ctrl+{ch} must be rejected as PTY-conflicting"
        );
    }

    // 2. Bare printable keys & bare Shift+char & bare navigation keys must be rejected.
    assert!(
        validate_keybind_override(
            BindAction::QuickConnect,
            KeyChord {
                key: KeySpec::Char('k'),
                mods: TerminalModifiers::NONE,
            },
            &overrides,
        )
        .is_err()
    );
    assert!(
        validate_keybind_override(
            BindAction::QuickConnect,
            KeyChord {
                key: KeySpec::Char('K'),
                mods: TerminalModifiers::SHIFT,
            },
            &overrides,
        )
        .is_err()
    );
    assert!(
        validate_keybind_override(
            BindAction::ScrollPageUp,
            KeyChord {
                key: KeySpec::PageUp,
                mods: TerminalModifiers::NONE,
            },
            &overrides,
        )
        .is_err()
    );

    // 3. Collision with another action's active binding must be rejected.
    let ctrl_shift = TerminalModifiers {
        ctrl: true,
        shift: true,
        ..TerminalModifiers::NONE
    };
    let copy_chord = KeyChord {
        key: KeySpec::Char('c'),
        mods: ctrl_shift,
    };
    assert!(
        validate_keybind_override(BindAction::NewTab, copy_chord, &overrides).is_err(),
        "Ctrl+Shift+C is already bound to CopySelection and must be rejected as collision"
    );

    // 4. Valid PTY-safe override (Ctrl+Shift+P -> QuickConnect) succeeds and takes effect cleanly.
    let custom_qc = KeyChord {
        key: KeySpec::Char('P'),
        mods: ctrl_shift,
    };
    let validated = validate_keybind_override(BindAction::QuickConnect, custom_qc, &overrides)
        .expect("Ctrl+Shift+P should be accepted");
    assert_eq!(validated.key, KeySpec::Char('p'));
    overrides.insert(BindAction::QuickConnect, validated);

    let table = effective_binds(&overrides);
    assert_eq!(
        resolve_bind_with(&table, &TerminalKey::Text("p".into()), ctrl_shift, true),
        Some(BindAction::QuickConnect)
    );
    // Old default Ctrl+K no longer matches QuickConnect once overridden.
    assert_eq!(
        resolve_bind_with(
            &table,
            &TerminalKey::Text("k".into()),
            TerminalModifiers::CTRL,
            true
        ),
        None
    );
    // Bare Ctrl+C remains 100% lossless PTY passthrough.
    assert_eq!(
        route_key_layered(
            &table,
            &TerminalKey::Text("c".into()),
            TerminalModifiers::CTRL,
            true,
            |_, _| false,
        ),
        KeyRouteOutcome::PassToTerminal
    );
}
