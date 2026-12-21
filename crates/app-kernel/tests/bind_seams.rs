use app_kernel::{BindAction, resolve_bind};
use vt_core::{TerminalKey, TerminalModifiers};

#[test]
fn terminal_focus_passes_ctrl_c_and_ctrl_r_losslessly_unless_takes_from_pane() {
    // Ctrl+C and Ctrl+R must NEVER be swallowed while a terminal Pane has focus.
    assert_eq!(
        resolve_bind(
            &TerminalKey::Text("c".into()),
            TerminalModifiers::CTRL,
            true
        ),
        None
    );
    assert_eq!(
        resolve_bind(
            &TerminalKey::Text("r".into()),
            TerminalModifiers::CTRL,
            true
        ),
        None
    );

    // Shift+PageUp is explicitly whitelisted with takes_from_pane = true for scrollback.
    assert_eq!(
        resolve_bind(&TerminalKey::PageUp, TerminalModifiers::SHIFT, true),
        Some(BindAction::ScrollPageUp)
    );
    assert_eq!(
        resolve_bind(&TerminalKey::PageDown, TerminalModifiers::SHIFT, true),
        Some(BindAction::ScrollPageDown)
    );

    // Bindings with `takes_from_pane = false` (e.g. Ctrl+K) are suppressed while a terminal Pane
    // is focused, and active only when terminal focus is elsewhere.
    assert_eq!(
        resolve_bind(&TerminalKey::Text("k".into()), TerminalModifiers::CTRL, true),
        None
    );
    assert_eq!(
        resolve_bind(&TerminalKey::Text("k".into()), TerminalModifiers::CTRL, false),
        Some(BindAction::QuickConnect)
    );
}
