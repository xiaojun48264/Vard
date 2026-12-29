use vt_core::{
    PtySignal, TMUX_CONTROL_MAX_LINE_BYTES, TmuxControlEvent, TmuxControlParser,
    encode_resize_pane, encode_send_keys_bytes, encode_send_signal, parse_tmux_layout_pane_ids,
    unescape_tmux_output,
};

#[test]
fn parser_decodes_octal_escaped_output_and_handles_arbitrary_chunk_boundaries() {
    let mut parser = TmuxControlParser::new();
    let stream = b"%output %3 hello\\015\\012\\033[31mred\\033[0m\n%output %12 raw\\134slash\n";

    let mut events = Vec::new();
    // Feed one byte at a time to exercise partial-line buffering across every boundary.
    for byte in stream {
        events.extend(parser.feed(std::slice::from_ref(byte)));
    }
    events.extend(parser.feed(b""));

    assert_eq!(
        events,
        vec![
            TmuxControlEvent::Output {
                pane_id: 3,
                bytes: b"hello\r\n\x1b[31mred\x1b[0m".to_vec(),
            },
            TmuxControlEvent::Output {
                pane_id: 12,
                bytes: b"raw\\slash".to_vec(),
            },
        ]
    );
    assert_eq!(parser.pending_len(), 0);
}

#[test]
fn parser_handles_window_pane_session_lifecycle_and_exit_notifications() {
    let mut parser = TmuxControlParser::new();
    let stream = concat!(
        "%begin 1700000000 1 0\n",
        "session_name\n",
        "%end 1700000000 1 0\n",
        "%session-changed $0 dev\n",
        "%window-add @1\n",
        "%window-renamed @1 editor\n",
        "%layout-change @1 bb62,159x48,0,0{79x48,0,0,0,79x48,80,0,1} bb62,159x48,0,0{79x48,0,0,0,79x48,80,0,1} *\n",
        "%window-pane-changed @1 %1\n",
        "%session-window-changed $0 @1\n",
        "%pane-mode-changed %1\n",
        "%window-close @1\n",
        "%exit detached by user\n",
    );
    let events = parser.feed(stream.as_bytes());
    assert_eq!(
        events,
        vec![
            TmuxControlEvent::Begin {
                number: 1,
                flags: 0,
            },
            TmuxControlEvent::BlockLine {
                number: 1,
                line: "session_name".to_owned(),
            },
            TmuxControlEvent::End {
                number: 1,
                flags: 0,
            },
            TmuxControlEvent::SessionChanged {
                session_id: 0,
                name: "dev".to_owned(),
            },
            TmuxControlEvent::WindowAdd { window_id: 1 },
            TmuxControlEvent::WindowRenamed {
                window_id: 1,
                name: "editor".to_owned(),
            },
            TmuxControlEvent::LayoutChange {
                window_id: 1,
                layout: "bb62,159x48,0,0{79x48,0,0,0,79x48,80,0,1}".to_owned(),
            },
            TmuxControlEvent::WindowPaneChanged {
                window_id: 1,
                pane_id: 1,
            },
            TmuxControlEvent::SessionWindowChanged {
                session_id: 0,
                window_id: 1,
            },
            TmuxControlEvent::PaneModeChanged { pane_id: 1 },
            TmuxControlEvent::WindowClose { window_id: 1 },
            TmuxControlEvent::Exit {
                reason: Some("detached by user".to_owned()),
            },
        ]
    );
    assert_eq!(
        parse_tmux_layout_pane_ids("bb62,159x48,0,0{79x48,0,0,0,79x48,80,0,1}"),
        vec![0, 1]
    );
}

#[test]
fn parser_emits_error_blocks_plain_lines_and_tolerates_malformed_input() {
    let mut parser = TmuxControlParser::new();
    let events = parser.feed(
        concat!(
            "shell ready\r\n",
            "%error 42 0\n",
            "%begin not-a-number\n",
            "%output nope\\015\n",
            "%output %x\\015\n",
            "%window-add @bad\n",
            "%unknown-notification @1 %2\n",
            "%end 42 0\n",
            "%exit\n",
        )
        .as_bytes(),
    );
    assert_eq!(
        events,
        vec![
            TmuxControlEvent::PlainLine("shell ready".to_owned()),
            TmuxControlEvent::Error {
                number: 42,
                flags: 0,
            },
            TmuxControlEvent::End {
                number: 42,
                flags: 0,
            },
            TmuxControlEvent::Exit { reason: None },
        ]
    );
}

#[test]
fn parser_bounds_oversized_lines_and_resynchronizes_on_next_newline() {
    let mut parser = TmuxControlParser::new();
    let mut huge = Vec::new();
    huge.extend_from_slice(b"%output %0 ");
    huge.extend(std::iter::repeat_n(b'a', TMUX_CONTROL_MAX_LINE_BYTES + 100));
    huge.extend_from_slice(b"\n%output %0 ok\n");

    let events = parser.feed(&huge);
    assert_eq!(
        events,
        vec![TmuxControlEvent::Output {
            pane_id: 0,
            bytes: b"ok".to_vec(),
        }]
    );
    assert!(parser.pending_len() <= TMUX_CONTROL_MAX_LINE_BYTES);
}

#[test]
fn parser_reset_clears_partial_tail_and_block_state_for_clean_reattach() {
    let mut parser = TmuxControlParser::new();
    let begin_events = parser.feed(b"%begin 1 0\npartial");
    assert_eq!(
        begin_events,
        vec![TmuxControlEvent::Begin {
            number: 1,
            flags: 0
        }]
    );
    assert!(parser.in_command_block());
    parser.reset();
    assert!(!parser.in_command_block());
    assert_eq!(parser.pending_len(), 0);
    let events = parser.feed(b"%output %0 fresh\\015\\012\n");
    assert_eq!(
        events,
        vec![TmuxControlEvent::Output {
            pane_id: 0,
            bytes: b"fresh\r\n".to_vec(),
        }]
    );
}

#[test]
fn encoder_preserves_arbitrary_bytes_losslessly_and_encodes_resize_and_signals() {
    let payload = b"ls -la\r\x03\x1b[A\x7f\xff\x00";
    let encoded = encode_send_keys_bytes(7, payload);
    assert!(encoded.starts_with("send-keys -t %7 -H "));
    assert!(encoded.ends_with('\n'));
    let hex_tokens: Vec<&str> = encoded
        .lines()
        .flat_map(|line| line.split_whitespace().skip(4))
        .collect();
    let decoded: Vec<u8> = hex_tokens
        .iter()
        .map(|tok| u8::from_str_radix(tok, 16).expect("hex byte"))
        .collect();
    assert_eq!(decoded, payload);
    assert_eq!(encode_send_keys_bytes(7, b""), "");

    assert_eq!(
        encode_resize_pane(2, 120, 40),
        "resize-pane -t %2 -x 120 -y 40\n"
    );
    assert_eq!(
        encode_send_signal(5, PtySignal::Int).as_deref(),
        Some("send-keys -t %5 C-c\n")
    );
    assert_eq!(encode_send_signal(5, PtySignal::Term), None);

    assert_eq!(
        unescape_tmux_output(b"\\000\\001\\377"),
        vec![0x00, 0x01, 0xff]
    );
}

#[test]
fn parses_standard_three_field_begin_end_across_seconds_dcs_prefix_and_layout_orientation() {
    let mut parser = TmuxControlParser::new();
    let events = parser.feed(b"\x1bP1000p%begin 1700000000 7 0\nhello\n%end 1700000002 7 0\n");
    assert!(parser.saw_dcs_prefix());
    assert!(
        !parser.in_command_block(),
        "3-field %end with advancing unix timestamp must close command block 7"
    );
    assert_eq!(
        events,
        vec![
            TmuxControlEvent::Begin {
                number: 7,
                flags: 0,
            },
            TmuxControlEvent::BlockLine {
                number: 7,
                line: "hello".to_owned(),
            },
            TmuxControlEvent::End {
                number: 7,
                flags: 0,
            },
        ]
    );

    let horizontal = vt_core::parse_tmux_layout_splits("bb62,159x48,0,0{79x48,0,0,0,79x48,80,0,1}");
    assert_eq!(
        horizontal,
        vec![
            (0, Some(vt_core::TmuxSplitDirection::Horizontal)),
            (1, Some(vt_core::TmuxSplitDirection::Horizontal)),
        ]
    );
    let vertical = vt_core::parse_tmux_layout_splits("cc12,159x48,0,0[159x23,0,0,2,159x24,0,24,3]");
    assert_eq!(
        vertical,
        vec![
            (2, Some(vt_core::TmuxSplitDirection::Vertical)),
            (3, Some(vt_core::TmuxSplitDirection::Vertical)),
        ]
    );

    // `%`-prefixed payload lines inside a `%begin`..`%end` block (e.g., `list-panes -F "#{pane_id}"`)
    // must be emitted as `BlockLine`, never swallowed as unknown control notifications.
    let mut block_parser = TmuxControlParser::new();
    let block_events = block_parser.feed(b"%begin 1700000000 9 0\n%0\n%1\n%end 1700000000 9 0\n");
    assert_eq!(
        block_events,
        vec![
            TmuxControlEvent::Begin {
                number: 9,
                flags: 0,
            },
            TmuxControlEvent::BlockLine {
                number: 9,
                line: "%0".to_owned(),
            },
            TmuxControlEvent::BlockLine {
                number: 9,
                line: "%1".to_owned(),
            },
            TmuxControlEvent::End {
                number: 9,
                flags: 0,
            },
        ]
    );
}
