use vt_core::{KeyEncoder, TerminalKey, TerminalModifiers};

#[test]
fn key_encoder_encodes_control_navigation_and_text_keys() {
    assert_eq!(
        KeyEncoder::encode(&TerminalKey::Text("a".into()), TerminalModifiers::NONE).as_deref(),
        Some(b"a".as_slice())
    );
    assert_eq!(
        KeyEncoder::encode(&TerminalKey::Text("c".into()), TerminalModifiers::CTRL).as_deref(),
        Some(b"\x03".as_slice())
    );
    assert_eq!(
        KeyEncoder::encode(&TerminalKey::Text("r".into()), TerminalModifiers::CTRL).as_deref(),
        Some(b"\x12".as_slice())
    );
    assert_eq!(
        KeyEncoder::encode(&TerminalKey::Enter, TerminalModifiers::NONE).as_deref(),
        Some(b"\r".as_slice())
    );
    assert_eq!(
        KeyEncoder::encode(&TerminalKey::Backspace, TerminalModifiers::NONE).as_deref(),
        Some(b"\x7f".as_slice())
    );
    assert_eq!(
        KeyEncoder::encode(&TerminalKey::Tab, TerminalModifiers::NONE).as_deref(),
        Some(b"\t".as_slice())
    );
    assert_eq!(
        KeyEncoder::encode(&TerminalKey::Escape, TerminalModifiers::NONE).as_deref(),
        Some(b"\x1b".as_slice())
    );
    assert_eq!(
        KeyEncoder::encode(&TerminalKey::Up, TerminalModifiers::NONE).as_deref(),
        Some(b"\x1b[A".as_slice())
    );
    assert_eq!(
        KeyEncoder::encode(&TerminalKey::Text("x".into()), TerminalModifiers::ALT).as_deref(),
        Some(b"\x1bx".as_slice())
    );
    assert_eq!(
        KeyEncoder::encode(
            &TerminalKey::Text("c".into()),
            TerminalModifiers {
                super_key: true,
                ..TerminalModifiers::NONE
            }
        ),
        None
    );
}
