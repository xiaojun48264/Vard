//! Protocol-agnostic VT/xterm mouse event encoder (X10, SGR 1006, and Alternate Scroll 1007).

use bytes::Bytes;

use crate::TerminalModifiers;

/// Active terminal mouse tracking mode negotiated via DEC private modes (9 / 1000 / 1002 / 1003).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MouseTrackingMode {
    /// Mouse reporting disabled; pointer events remain local (selection / scrollback).
    #[default]
    None,
    /// Legacy X10 press-only reporting (DEC private mode 9).
    X10,
    /// Normal press/release/wheel tracking (DEC private mode 1000).
    Normal,
    /// Button-event tracking: press/release/drag/wheel (DEC private mode 1002).
    ButtonEvent,
    /// Any-event tracking: press/release/drag/hover-motion/wheel (DEC private mode 1003).
    AnyEvent,
}

/// Wire encoding format for mouse reports (legacy X10 vs SGR 1006).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MouseEncodingFormat {
    /// Legacy `CSI M Cb Cx Cy` encoding (1-based coords + 32, limited to 1..=223).
    #[default]
    X10,
    /// SGR extended encoding `CSI < Pb ; Px ; Py M/m` (DEC private mode 1006, unlimited coords).
    Sgr,
}

/// Snapshot of active terminal mouse reporting modes read from `libghostty-vt`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MouseModeState {
    pub tracking: MouseTrackingMode,
    pub format: MouseEncodingFormat,
    /// DEC private mode 1007: translate mouse wheel to Up/Down arrows on Alternate Screen.
    pub alternate_scroll: bool,
}

impl MouseModeState {
    /// Returns `true` when the remote terminal application requested mouse event reporting.
    pub const fn is_mouse_reporting_active(self) -> bool {
        !matches!(self.tracking, MouseTrackingMode::None)
    }
}

/// Logical mouse button or wheel direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    WheelLeft,
    WheelRight,
}

impl MouseButton {
    const fn is_wheel(self) -> bool {
        matches!(
            self,
            Self::WheelUp | Self::WheelDown | Self::WheelLeft | Self::WheelRight
        )
    }

    const fn base_code(self) -> u8 {
        match self {
            Self::Left => 0,
            Self::Middle => 1,
            Self::Right => 2,
            Self::WheelUp => 64,
            Self::WheelDown => 65,
            Self::WheelLeft => 66,
            Self::WheelRight => 67,
        }
    }
}

/// Logical mouse event kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseEventKind {
    Press(MouseButton),
    Release(MouseButton),
    Drag(MouseButton),
    Move,
}

/// Viewport-relative mouse event (0-based `col` / `row`) to encode for the remote PTY.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MouseEvent {
    pub kind: MouseEventKind,
    pub col: u16,
    pub row: u16,
    pub mods: TerminalModifiers,
}

/// Encodes logical mouse events into standard VT/xterm PTY byte sequences.
pub struct MouseEncoder;

impl MouseEncoder {
    /// Encodes `event` according to `mode` and `is_alt_screen`, returning `None` when the event
    /// should not be reported to the remote PTY.
    pub fn encode(event: MouseEvent, mode: MouseModeState, is_alt_screen: bool) -> Option<Bytes> {
        if mode.tracking == MouseTrackingMode::None {
            if is_alt_screen && mode.alternate_scroll {
                return match event.kind {
                    MouseEventKind::Press(MouseButton::WheelUp) => {
                        Some(Bytes::from_static(b"\x1b[A"))
                    }
                    MouseEventKind::Press(MouseButton::WheelDown) => {
                        Some(Bytes::from_static(b"\x1b[B"))
                    }
                    _ => None,
                };
            }
            return None;
        }

        // Gate event kind against active tracking mode.
        let allowed = match (mode.tracking, event.kind) {
            (MouseTrackingMode::X10, MouseEventKind::Press(btn)) => !btn.is_wheel(),
            (MouseTrackingMode::Normal, MouseEventKind::Press(_)) => true,
            (MouseTrackingMode::Normal, MouseEventKind::Release(btn)) => !btn.is_wheel(),
            (MouseTrackingMode::ButtonEvent, MouseEventKind::Press(_)) => true,
            (
                MouseTrackingMode::ButtonEvent,
                MouseEventKind::Release(btn) | MouseEventKind::Drag(btn),
            ) => !btn.is_wheel(),
            (MouseTrackingMode::AnyEvent, MouseEventKind::Press(_)) => true,
            (
                MouseTrackingMode::AnyEvent,
                MouseEventKind::Release(btn) | MouseEventKind::Drag(btn),
            ) => !btn.is_wheel(),
            (MouseTrackingMode::AnyEvent, MouseEventKind::Move) => true,
            _ => false,
        };
        if !allowed {
            return None;
        }

        let mod_bits = if mode.tracking == MouseTrackingMode::X10 {
            0u8
        } else {
            let mut bits = 0u8;
            if event.mods.shift {
                bits |= 4;
            }
            if event.mods.alt {
                bits |= 8;
            }
            if event.mods.ctrl {
                bits |= 16;
            }
            bits
        };

        let col_1 = usize::from(event.col) + 1;
        let row_1 = usize::from(event.row) + 1;

        match mode.format {
            MouseEncodingFormat::Sgr => {
                let (cb, suffix) = match event.kind {
                    MouseEventKind::Press(btn) => (btn.base_code() | mod_bits, 'M'),
                    MouseEventKind::Release(btn) => (btn.base_code() | mod_bits, 'm'),
                    MouseEventKind::Drag(btn) => (btn.base_code() | 32 | mod_bits, 'M'),
                    MouseEventKind::Move => (3 | 32 | mod_bits, 'M'),
                };
                Some(Bytes::from(format!("\x1b[<{cb};{col_1};{row_1}{suffix}")))
            }
            MouseEncodingFormat::X10 => {
                if col_1 > 223 || row_1 > 223 {
                    return None;
                }
                let cb = match event.kind {
                    MouseEventKind::Press(btn) => btn.base_code() | mod_bits,
                    MouseEventKind::Release(_) => 3 | mod_bits,
                    MouseEventKind::Drag(btn) => btn.base_code() | 32 | mod_bits,
                    MouseEventKind::Move => 3 | 32 | mod_bits,
                };
                Some(Bytes::copy_from_slice(&[
                    0x1b,
                    b'[',
                    b'M',
                    32u8.saturating_add(cb),
                    32u8 + col_1 as u8,
                    32u8 + row_1 as u8,
                ]))
            }
        }
    }
}
