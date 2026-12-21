//! Protocol-agnostic VT/ANSI keyboard encoder.

use bytes::Bytes;

/// Modifier keys associated with a terminal key event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TerminalModifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub super_key: bool,
}

impl TerminalModifiers {
    pub const NONE: Self = Self {
        ctrl: false,
        alt: false,
        shift: false,
        super_key: false,
    };
    pub const CTRL: Self = Self {
        ctrl: true,
        alt: false,
        shift: false,
        super_key: false,
    };
    pub const ALT: Self = Self {
        ctrl: false,
        alt: true,
        shift: false,
        super_key: false,
    };
    pub const SHIFT: Self = Self {
        ctrl: false,
        alt: false,
        shift: true,
        super_key: false,
    };

    fn xterm_param(self) -> Option<u8> {
        let mut code = 1u8;
        if self.shift {
            code += 1;
        }
        if self.alt {
            code += 2;
        }
        if self.ctrl {
            code += 4;
        }
        (code > 1).then_some(code)
    }
}

/// Platform-agnostic terminal key representation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TerminalKey {
    Text(String),
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Right,
    Left,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    F(u8),
}

/// Encodes logical keyboard input into standard VT/xterm PTY byte sequences.
pub struct KeyEncoder;

impl KeyEncoder {
    pub fn encode(key: &TerminalKey, mods: TerminalModifiers) -> Option<Bytes> {
        match key {
            TerminalKey::Enter => Some(if mods.alt {
                Bytes::from_static(b"\x1b\r")
            } else {
                Bytes::from_static(b"\r")
            }),
            TerminalKey::Backspace => Some(if mods.alt {
                Bytes::from_static(b"\x1b\x7f")
            } else if mods.ctrl {
                Bytes::from_static(b"\x08")
            } else {
                Bytes::from_static(b"\x7f")
            }),
            TerminalKey::Tab => Some(if mods.shift {
                Bytes::from_static(b"\x1b[Z")
            } else {
                Bytes::from_static(b"\t")
            }),
            TerminalKey::Escape => Some(Bytes::from_static(b"\x1b")),
            TerminalKey::Up => Some(encode_csi_final(b'A', mods)),
            TerminalKey::Down => Some(encode_csi_final(b'B', mods)),
            TerminalKey::Right => Some(encode_csi_final(b'C', mods)),
            TerminalKey::Left => Some(encode_csi_final(b'D', mods)),
            TerminalKey::Home => Some(encode_csi_final(b'H', mods)),
            TerminalKey::End => Some(encode_csi_final(b'F', mods)),
            TerminalKey::Insert => Some(encode_csi_tilde(2, mods)),
            TerminalKey::Delete => Some(encode_csi_tilde(3, mods)),
            TerminalKey::PageUp => Some(encode_csi_tilde(5, mods)),
            TerminalKey::PageDown => Some(encode_csi_tilde(6, mods)),
            TerminalKey::F(n) => encode_function_key(*n, mods),
            TerminalKey::Text(text) => encode_text(text, mods),
        }
    }
}

fn encode_csi_final(final_byte: u8, mods: TerminalModifiers) -> Bytes {
    match mods.xterm_param() {
        Some(param) => Bytes::from(format!("\x1b[1;{param}{}", final_byte as char)),
        None => Bytes::copy_from_slice(&[0x1b, b'[', final_byte]),
    }
}

fn encode_csi_tilde(num: u8, mods: TerminalModifiers) -> Bytes {
    match mods.xterm_param() {
        Some(param) => Bytes::from(format!("\x1b[{num};{param}~")),
        None => Bytes::from(format!("\x1b[{num}~")),
    }
}

fn encode_function_key(n: u8, mods: TerminalModifiers) -> Option<Bytes> {
    let ss3 = |code: char| match mods.xterm_param() {
        Some(p) => Bytes::from(format!("\x1b[1;{p}{code}")),
        None => Bytes::from(format!("\x1bO{code}")),
    };
    match n {
        1 => Some(ss3('P')),
        2 => Some(ss3('Q')),
        3 => Some(ss3('R')),
        4 => Some(ss3('S')),
        5 => Some(encode_csi_tilde(15, mods)),
        6 => Some(encode_csi_tilde(17, mods)),
        7 => Some(encode_csi_tilde(18, mods)),
        8 => Some(encode_csi_tilde(19, mods)),
        9 => Some(encode_csi_tilde(20, mods)),
        10 => Some(encode_csi_tilde(21, mods)),
        11 => Some(encode_csi_tilde(23, mods)),
        12 => Some(encode_csi_tilde(24, mods)),
        _ => None,
    }
}

fn encode_text(text: &str, mods: TerminalModifiers) -> Option<Bytes> {
    // Never leak OS/Cmd/Win chords as literal characters to the remote PTY.
    if text.is_empty() || mods.super_key {
        return None;
    }
    if mods.ctrl
        && let Some(ch) = text.chars().next()
        && text.len() == ch.len_utf8()
    {
        let ctrl_byte = match ch.to_ascii_lowercase() {
            'a'..='z' => Some((ch.to_ascii_lowercase() as u8) - b'a' + 1),
            '@' | ' ' => Some(0x00),
            '[' => Some(0x1b),
            '\\' => Some(0x1c),
            ']' => Some(0x1d),
            '^' => Some(0x1e),
            '_' => Some(0x1f),
            _ => None,
        };
        if let Some(byte) = ctrl_byte {
            return Some(if mods.alt {
                Bytes::copy_from_slice(&[0x1b, byte])
            } else {
                Bytes::copy_from_slice(&[byte])
            });
        }
    }

    if mods.alt {
        let mut buf = Vec::with_capacity(1 + text.len());
        buf.push(0x1b);
        buf.extend_from_slice(text.as_bytes());
        Some(Bytes::from(buf))
    } else {
        Some(Bytes::copy_from_slice(text.as_bytes()))
    }
}
