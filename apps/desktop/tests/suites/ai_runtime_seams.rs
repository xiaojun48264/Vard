use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AiChatMessage, AiRedactionReport, AiSelectionMode, MAX_AI_RESPONSE_CHARS, PaneId,
};
use parking_lot::Mutex;
use vard_desktop::ai_runtime::{AiChatEvent, AiChatRequest, AiRequestKind, DesktopAiRuntime};
use vault_core::SecretString;

use super::ai_mock_server::{MockAiServer, MockBehavior};

const TEST_API_KEY: &str = "sk-test-secret-key-0123456789";

fn make_request(
    base_url: &str,
    timeout: Duration,
    prompt: &str,
    kind: AiRequestKind,
) -> AiChatRequest {
    AiChatRequest {
        base_url: base_url.to_owned(),
        model: "qwen2.5:7b".to_owned(),
        api_key: SecretString::new(TEST_API_KEY),
        timeout,
        messages: vec![
            AiChatMessage::system("你是运维助手"),
            AiChatMessage::user(prompt),
        ],
        kind,
        redaction: AiRedactionReport {
            ip_count: 1,
            token_count: 0,
            password_count: 0,
            private_key_count: 0,
        },
    }
}

fn wait_for_terminal(
    runtime: &mut DesktopAiRuntime,
    request_id: u64,
    timeout: Duration,
) -> (String, Vec<AiChatEvent>) {
    let deadline = Instant::now() + timeout;
    let mut deltas = String::new();
    let mut events = Vec::new();
    loop {
        for event in runtime.drain_events() {
            match &event {
                AiChatEvent::Delta {
                    request_id: id,
                    text,
                } if *id == request_id => {
                    deltas.push_str(text);
                    events.push(event);
                }
                AiChatEvent::Done { request_id: id, .. }
                | AiChatEvent::Failed { request_id: id, .. }
                | AiChatEvent::Cancelled { request_id: id }
                    if *id == request_id =>
                {
                    events.push(event);
                    return (deltas, events);
                }
                AiChatEvent::Started { .. } => events.push(event),
                _ => {}
            }
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for terminal AI event; deltas={deltas:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn streaming_response_emits_deltas_and_submit_never_blocks_ui_thread() {
    let server = MockAiServer::start(MockBehavior::Stream {
        chunks: vec![
            (20, "你好，".to_owned()),
            (20, "这是".to_owned()),
            (20, "流式响应".to_owned()),
        ],
        done: true,
    });
    let waker_slot = Arc::new(Mutex::new(None));
    let mut runtime = DesktopAiRuntime::new(waker_slot);
    let request = make_request(
        server.base_url(),
        Duration::from_secs(5),
        "解释 nginx 502",
        AiRequestKind::Drawer,
    );
    let debug = format!("{request:?}");
    assert!(
        !debug.contains(TEST_API_KEY),
        "AiChatRequest Debug must redact API key: {debug}"
    );
    assert!(debug.contains("[REDACTED]"));

    let start = Instant::now();
    let request_id = runtime.submit(request).expect("submit request");
    assert!(
        start.elapsed() < Duration::from_millis(150),
        "submit must return immediately without waiting for network I/O: {:?}",
        start.elapsed()
    );

    // Draining while the request is still in-flight is non-blocking.
    let drain_start = Instant::now();
    let _ = runtime.drain_events();
    assert!(drain_start.elapsed() < Duration::from_millis(50));

    let (text, events) = wait_for_terminal(&mut runtime, request_id, Duration::from_secs(3));
    assert_eq!(text, "你好，这是流式响应");
    assert!(matches!(
        events.last(),
        Some(AiChatEvent::Done { redaction, .. }) if redaction.ip_count == 1
    ));

    let captured = server.wait_for_requests(1, Duration::from_secs(1));
    let request = &captured[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/v1/chat/completions");
    assert_eq!(
        request.header("authorization"),
        Some(format!("Bearer {TEST_API_KEY}").as_str())
    );
    assert!(
        !request.body.contains(TEST_API_KEY),
        "API key must only travel in Authorization header, never in request body"
    );
    let json = request.json();
    assert_eq!(json["model"], "qwen2.5:7b");
    assert_eq!(json["stream"], true);
    assert_eq!(json["messages"][1]["content"], "解释 nginx 502");
}

#[test]
fn cancellation_stops_in_flight_stream_promptly_without_further_deltas() {
    let server = MockAiServer::start(MockBehavior::Stream {
        chunks: vec![
            (0, "first-chunk".to_owned()),
            (1200, "late-chunk".to_owned()),
        ],
        done: true,
    });
    let mut runtime = DesktopAiRuntime::new(Arc::new(Mutex::new(None)));
    let request = make_request(
        server.base_url(),
        Duration::from_secs(10),
        "长回答",
        AiRequestKind::Inline {
            pane_id: PaneId(1),
            mode: AiSelectionMode::Explain,
        },
    );
    let request_id = runtime.submit(request).expect("submit request");

    let mut saw_first = false;
    let mut seen_events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !saw_first && Instant::now() < deadline {
        for event in runtime.drain_events() {
            match &event {
                AiChatEvent::Delta {
                    request_id: id,
                    text,
                } if *id == request_id && text == "first-chunk" => {
                    saw_first = true;
                }
                AiChatEvent::Failed { message, .. } => {
                    panic!("stream failed before first chunk: {message}");
                }
                _ => {}
            }
            seen_events.push(event);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        saw_first,
        "expected first streamed chunk before cancellation; events={seen_events:?}"
    );

    let cancel_start = Instant::now();
    assert!(runtime.cancel(request_id));
    let (_, events) = wait_for_terminal(&mut runtime, request_id, Duration::from_millis(600));
    assert!(
        cancel_start.elapsed() < Duration::from_millis(600),
        "cancellation must complete promptly: {:?}",
        cancel_start.elapsed()
    );
    assert!(matches!(
        events.last(),
        Some(AiChatEvent::Cancelled { request_id: id }) if *id == request_id
    ));

    // No late delta may arrive after cancellation.
    std::thread::sleep(Duration::from_millis(150));
    for event in runtime.drain_events() {
        assert!(
            !matches!(event, AiChatEvent::Delta { text, .. } if text == "late-chunk"),
            "late chunk leaked after cancellation"
        );
    }
}

#[test]
fn timeout_emits_failure_and_ui_thread_stays_non_blocking() {
    let server = MockAiServer::start(MockBehavior::Hang { delay_ms: 2000 });
    let mut runtime = DesktopAiRuntime::new(Arc::new(Mutex::new(None)));
    let request = make_request(
        server.base_url(),
        Duration::from_millis(180),
        "会超时的请求",
        AiRequestKind::Drawer,
    );
    let start = Instant::now();
    let request_id = runtime.submit(request).expect("submit request");
    assert!(start.elapsed() < Duration::from_millis(100));

    // While the server is hanging, UI-thread drain remains non-blocking.
    let drain_start = Instant::now();
    let _ = runtime.drain_events();
    assert!(drain_start.elapsed() < Duration::from_millis(50));

    let (_, events) = wait_for_terminal(&mut runtime, request_id, Duration::from_secs(2));
    match events.last() {
        Some(AiChatEvent::Failed { message, .. }) => {
            assert!(
                message.contains("超时"),
                "unexpected timeout message: {message}"
            );
        }
        other => panic!("expected timeout Failed event, got {other:?}"),
    }
    assert!(
        start.elapsed() >= Duration::from_millis(120),
        "timeout should not fire before configured deadline"
    );
}

#[test]
fn non_streaming_json_response_and_bounded_response_cap_work() {
    let server = MockAiServer::start(MockBehavior::Json {
        content: "普通 JSON 响应".to_owned(),
    });
    let mut runtime = DesktopAiRuntime::new(Arc::new(Mutex::new(None)));
    let request = make_request(
        server.base_url(),
        Duration::from_secs(3),
        "ping",
        AiRequestKind::Drawer,
    );
    let request_id = runtime.submit(request).expect("submit");
    let (text, events) = wait_for_terminal(&mut runtime, request_id, Duration::from_secs(2));
    assert_eq!(text, "普通 JSON 响应");
    assert!(matches!(events.last(), Some(AiChatEvent::Done { .. })));

    // Oversized streamed responses are capped to MAX_AI_RESPONSE_CHARS.
    let big = "x".repeat(MAX_AI_RESPONSE_CHARS + 500);
    let server = MockAiServer::start(MockBehavior::Stream {
        chunks: vec![(0, big)],
        done: true,
    });
    let request = make_request(
        server.base_url(),
        Duration::from_secs(3),
        "big",
        AiRequestKind::Drawer,
    );
    let request_id = runtime.submit(request).expect("submit");
    let (text, events) = wait_for_terminal(&mut runtime, request_id, Duration::from_secs(2));
    assert_eq!(text.len(), MAX_AI_RESPONSE_CHARS);
    assert!(matches!(
        events.last(),
        Some(AiChatEvent::Done {
            truncated: true,
            ..
        })
    ));
}

#[test]
fn http_error_status_maps_to_chinese_failure_without_leaking_key() {
    let server = MockAiServer::start(MockBehavior::Status(401));
    let mut runtime = DesktopAiRuntime::new(Arc::new(Mutex::new(None)));
    let request = make_request(
        server.base_url(),
        Duration::from_secs(2),
        "auth test",
        AiRequestKind::Drawer,
    );
    let request_id = runtime.submit(request).expect("submit");
    let (_, events) = wait_for_terminal(&mut runtime, request_id, Duration::from_secs(2));
    match events.last() {
        Some(AiChatEvent::Failed { message, .. }) => {
            assert!(
                message.contains("HTTP 401"),
                "unexpected message: {message}"
            );
            assert!(!message.contains(TEST_API_KEY));
        }
        other => panic!("expected Failed event, got {other:?}"),
    }
}

#[test]
fn dropping_ai_runtime_with_unconsumed_stream_never_deadlocks() {
    // Emit more chunks than the 256-slot bounded event channel without draining, then drop.
    let chunks: Vec<(u64, String)> = (0..320).map(|i| (0, format!("chunk-{i} "))).collect();
    let server = MockAiServer::start(MockBehavior::Stream { chunks, done: true });
    let mut runtime = DesktopAiRuntime::new(Arc::new(Mutex::new(None)));
    let request = make_request(
        server.base_url(),
        Duration::from_secs(5),
        "flood",
        AiRequestKind::Drawer,
    );
    let _ = runtime.submit(request).expect("submit");
    std::thread::sleep(Duration::from_millis(80));
    let started = std::time::Instant::now();
    drop(runtime);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "dropping AiWorker with a full bounded event queue must not deadlock"
    );
}
