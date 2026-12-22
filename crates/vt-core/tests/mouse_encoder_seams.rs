use bytes::Bytes;
use vt_core::{
    MouseButton, MouseEncoder, MouseEncodingFormat, MouseEvent, MouseEventKind, MouseModeState,
    MouseTrackingMode, TerminalModifiers,
};

#[test]
fn mouse_encoder_encodes_x10_and_sgr_press_release_drag_move_and_wheel() {
    // 1. Tracking off + main screen: all mouse events return None.
    let off = MouseModeState::default();
    assert!(!off.is_mouse_reporting_active());
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::Left),
                col: 4,
                row: 2,
                mods: TerminalModifiers::NONE,
            },
            off,
            false
        ),
        None
    );

    // 2. Normal tracking (1000) + X10 format: press/release/wheel encoded, drag/move ignored.
    let normal_x10 = MouseModeState {
        tracking: MouseTrackingMode::Normal,
        format: MouseEncodingFormat::X10,
        alternate_scroll: false,
    };
    assert!(normal_x10.is_mouse_reporting_active());
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::Left),
                col: 0,
                row: 0,
                mods: TerminalModifiers::NONE,
            },
            normal_x10,
            false
        ),
        Some(Bytes::from_static(&[0x1b, b'[', b'M', 32, 33, 33]))
    );
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::Right),
                col: 9,
                row: 4,
                mods: TerminalModifiers::CTRL,
            },
            normal_x10,
            false
        ),
        Some(Bytes::from_static(&[
            0x1b,
            b'[',
            b'M',
            32 + 2 + 16,
            32 + 10,
            32 + 5
        ]))
    );
    // Release in X10 uses button code 3.
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Release(MouseButton::Right),
                col: 9,
                row: 4,
                mods: TerminalModifiers::NONE,
            },
            normal_x10,
            false
        ),
        Some(Bytes::from_static(&[
            0x1b,
            b'[',
            b'M',
            32 + 3,
            32 + 10,
            32 + 5
        ]))
    );
    // Wheel up = 64, wheel down = 65.
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::WheelUp),
                col: 3,
                row: 5,
                mods: TerminalModifiers::NONE,
            },
            normal_x10,
            false
        ),
        Some(Bytes::from_static(&[
            0x1b,
            b'[',
            b'M',
            32 + 64,
            32 + 4,
            32 + 6
        ]))
    );
    // Drag & Move ignored in Normal (1000) mode.
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Drag(MouseButton::Left),
                col: 5,
                row: 5,
                mods: TerminalModifiers::NONE,
            },
            normal_x10,
            false
        ),
        None
    );
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Move,
                col: 5,
                row: 5,
                mods: TerminalModifiers::NONE,
            },
            normal_x10,
            false
        ),
        None
    );
    // Coordinates past 223 are unrepresentable in legacy X10 encoding.
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::Left),
                col: 230,
                row: 10,
                mods: TerminalModifiers::NONE,
            },
            normal_x10,
            false
        ),
        None
    );

    // 3. Button-event (1002) + SGR (1006): press (M), drag (+32 M), release (m with original button),
    //    large coordinates >223 supported, plain Move still ignored.
    let button_sgr = MouseModeState {
        tracking: MouseTrackingMode::ButtonEvent,
        format: MouseEncodingFormat::Sgr,
        alternate_scroll: false,
    };
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::Middle),
                col: 249,
                row: 59,
                mods: TerminalModifiers::ALT,
            },
            button_sgr,
            true
        ),
        Some(Bytes::from_static(b"\x1b[<9;250;60M"))
    );
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Drag(MouseButton::Left),
                col: 10,
                row: 20,
                mods: TerminalModifiers::NONE,
            },
            button_sgr,
            true
        ),
        Some(Bytes::from_static(b"\x1b[<32;11;21M"))
    );
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Release(MouseButton::Middle),
                col: 10,
                row: 20,
                mods: TerminalModifiers::NONE,
            },
            button_sgr,
            true
        ),
        Some(Bytes::from_static(b"\x1b[<1;11;21m"))
    );
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Move,
                col: 10,
                row: 20,
                mods: TerminalModifiers::NONE,
            },
            button_sgr,
            true
        ),
        None
    );

    // 4. Any-event (1003) + SGR (1006): unpressed Move encodes button 35 (3 + 32) with 'M'.
    let any_sgr = MouseModeState {
        tracking: MouseTrackingMode::AnyEvent,
        format: MouseEncodingFormat::Sgr,
        alternate_scroll: false,
    };
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Move,
                col: 7,
                row: 3,
                mods: TerminalModifiers::SHIFT,
            },
            any_sgr,
            true
        ),
        Some(Bytes::from_static(b"\x1b[<39;8;4M"))
    );
}

#[test]
fn mouse_encoder_alternate_scroll_converts_wheel_to_arrows_only_on_alt_screen() {
    let alt_scroll = MouseModeState {
        tracking: MouseTrackingMode::None,
        format: MouseEncodingFormat::X10,
        alternate_scroll: true,
    };

    // Main screen: wheel is NOT converted (stays local scrollback).
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::WheelUp),
                col: 0,
                row: 0,
                mods: TerminalModifiers::NONE,
            },
            alt_scroll,
            false
        ),
        None
    );

    // Alternate screen with DECSET 1007: wheel up -> Up arrow, wheel down -> Down arrow.
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::WheelUp),
                col: 0,
                row: 0,
                mods: TerminalModifiers::NONE,
            },
            alt_scroll,
            true
        ),
        Some(Bytes::from_static(b"\x1b[A"))
    );
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::WheelDown),
                col: 0,
                row: 0,
                mods: TerminalModifiers::NONE,
            },
            alt_scroll,
            true
        ),
        Some(Bytes::from_static(b"\x1b[B"))
    );

    // When explicit mouse tracking (1000/1006) IS active on alt screen, mouse protocol wins over 1007.
    let sgr_and_alt = MouseModeState {
        tracking: MouseTrackingMode::Normal,
        format: MouseEncodingFormat::Sgr,
        alternate_scroll: true,
    };
    assert_eq!(
        MouseEncoder::encode(
            MouseEvent {
                kind: MouseEventKind::Press(MouseButton::WheelDown),
                col: 2,
                row: 3,
                mods: TerminalModifiers::NONE,
            },
            sgr_and_alt,
            true
        ),
        Some(Bytes::from_static(b"\x1b[<65;3;4M"))
    );
}
