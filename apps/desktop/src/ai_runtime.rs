//! Off-UI-thread OpenAI-compatible streaming chat runtime for the controlled AI ops assistant.
//!
//! Design invariants:
//! - All HTTP I/O runs on a dedicated `"vard-ai-assistant"` background thread with its own
//!   lightweight Tokio runtime; the Rune UI thread only submits jobs via `try_send` and drains
//!   bounded events in Phase 1 (`Ingest`).
//! - All queues are bounded (`4` jobs / `256` events); streaming uses bounded backpressure.
//! - Cancellation and total timeouts are enforced via `tokio::select!` and drop the in-flight
//!   HTTP request immediately.
//! - The API key lives inside a zeroizing [`SecretString`] and is never exposed in `Debug`,
//!   logs, or the request body (sent only as a sensitive `Authorization` header).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use app_kernel::{
    AiChatMessage, AiRedactionReport, AiSelectionMode, MAX_AI_RESPONSE_CHARS, PaneId,
};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use futures_util::StreamExt;
use parking_lot::Mutex;
use rune::Waker;
use vault_core::SecretString;

const AI_JOB_QUEUE_CAPACITY: usize = 4;
const AI_EVENT_QUEUE_CAPACITY: usize = 256;
const MAX_NON_STREAM_BODY_BYTES: usize = 1024 * 1024;
const MAX_SSE_LINE_BYTES: usize = 256 * 1024;

/// Destination of an AI chat request (right-drawer conversation or inline selection popover).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiRequestKind {
    Drawer,
    Inline {
        pane_id: PaneId,
        mode: AiSelectionMode,
    },
}

/// Non-secret request payload submitted from the tick loop to the host seam.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiChatRequestSpec {
    pub messages: Vec<AiChatMessage>,
    pub kind: AiRequestKind,
    pub redaction: AiRedactionReport,
}

/// Full worker request including the secret API key (redacted `Debug`).
pub struct AiChatRequest {
    pub base_url: String,
    pub model: String,
    pub api_key: SecretString,
    pub timeout: Duration,
    pub messages: Vec<AiChatMessage>,
    pub kind: AiRequestKind,
    pub redaction: AiRedactionReport,
}

impl fmt::Debug for AiChatRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiChatRequest")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .field(
                "messages",
                &format_args!("[{} message(s)]", self.messages.len()),
            )
            .field("kind", &self.kind)
            .field("redaction", &self.redaction)
            .finish()
    }
}

/// Bounded streaming events drained non-blockingly during Phase 1 (`Ingest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AiChatEvent {
    Started {
        request_id: u64,
    },
    Delta {
        request_id: u64,
        text: String,
    },
    Done {
        request_id: u64,
        redaction: AiRedactionReport,
        truncated: bool,
    },
    Failed {
        request_id: u64,
        message: String,
    },
    Cancelled {
        request_id: u64,
    },
}

impl AiChatEvent {
    pub fn request_id(&self) -> u64 {
        match self {
            Self::Started { request_id }
            | Self::Delta { request_id, .. }
            | Self::Done { request_id, .. }
            | Self::Failed { request_id, .. }
            | Self::Cancelled { request_id } => *request_id,
        }
    }
}

struct CancelToken {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl CancelToken {
    fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

struct AiWorkerJob {
    request_id: u64,
    request: AiChatRequest,
    cancel: Arc<CancelToken>,
}

#[derive(Debug)]
enum AiRunError {
    Cancelled,
    Timeout,
    Message(String),
}

struct AiWorker {
    tx_jobs: Option<Sender<AiWorkerJob>>,
    rx_events: Option<Receiver<AiChatEvent>>,
    handle: Option<JoinHandle<()>>,
}

impl AiWorker {
    fn spawn(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let (tx_jobs, rx_jobs) = bounded::<AiWorkerJob>(AI_JOB_QUEUE_CAPACITY);
        let (tx_events, rx_events) = bounded::<AiChatEvent>(AI_EVENT_QUEUE_CAPACITY);
        let handle = thread::Builder::new()
            .name("vard-ai-assistant".to_owned())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name("vard-ai-io")
                    .enable_all()
                    .build()
                else {
                    return;
                };
                while let Ok(job) = rx_jobs.recv() {
                    runtime.spawn(run_job(job, tx_events.clone(), waker_slot.clone()));
                }
                // Dropping the runtime cancels any still-running HTTP tasks promptly.
                drop(runtime);
            })
            .expect("failed to spawn vard-ai-assistant thread");
        Self {
            tx_jobs: Some(tx_jobs),
            rx_events: Some(rx_events),
            handle: Some(handle),
        }
    }
}

impl Drop for AiWorker {
    fn drop(&mut self) {
        if let Some(tx) = self.tx_jobs.take() {
            drop(tx);
        }
        // Drop the event receiver before joining so a full bounded queue immediately returns
        // `Disconnected` to in-flight tasks instead of deadlocking shutdown.
        if let Some(rx) = self.rx_events.take() {
            drop(rx);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Desktop-hosted AI runtime owning the bounded background worker and active request handles.
pub struct DesktopAiRuntime {
    worker: AiWorker,
    next_request_id: u64,
    active: Vec<(u64, Arc<CancelToken>)>,
}

impl DesktopAiRuntime {
    pub fn new(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        Self {
            worker: AiWorker::spawn(waker_slot),
            next_request_id: 0,
            active: Vec::new(),
        }
    }

    /// Submits a chat request non-blockingly and returns its request ID.
    pub fn submit(&mut self, request: AiChatRequest) -> Result<u64, String> {
        self.next_request_id = self.next_request_id.saturating_add(1);
        let request_id = self.next_request_id;
        let cancel = Arc::new(CancelToken::new());
        let Some(tx) = self.worker.tx_jobs.as_ref() else {
            return Err("AI 助手后台服务不可用。".to_owned());
        };
        match tx.try_send(AiWorkerJob {
            request_id,
            request,
            cancel: Arc::clone(&cancel),
        }) {
            Ok(()) => {
                self.active.push((request_id, cancel));
                Ok(request_id)
            }
            Err(TrySendError::Full(_)) => Err("AI 助手正忙，请稍后重试。".to_owned()),
            Err(TrySendError::Disconnected(_)) => Err("AI 助手后台服务不可用。".to_owned()),
        }
    }

    /// Requests cancellation of an in-flight request; returns `true` when it was active.
    pub fn cancel(&mut self, request_id: u64) -> bool {
        let Some((_, token)) = self.active.iter().find(|(id, _)| *id == request_id) else {
            return false;
        };
        token.cancel();
        true
    }

    /// Cancels every in-flight or queued request (used on Vault lock / shutdown).
    pub fn cancel_all(&mut self) {
        for (_, token) in &self.active {
            token.cancel();
        }
    }

    /// Non-blocking drain of worker events for Phase 1 (`Ingest`).
    pub fn drain_events(&mut self) -> Vec<AiChatEvent> {
        let Some(rx_events) = self.worker.rx_events.as_ref() else {
            return Vec::new();
        };
        let mut events = Vec::new();
        while let Ok(event) = rx_events.try_recv() {
            if matches!(
                event,
                AiChatEvent::Done { .. }
                    | AiChatEvent::Failed { .. }
                    | AiChatEvent::Cancelled { .. }
            ) {
                let id = event.request_id();
                self.active.retain(|(active_id, _)| *active_id != id);
            }
            events.push(event);
        }
        events
    }
}

impl Drop for DesktopAiRuntime {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

async fn run_job(
    job: AiWorkerJob,
    tx_events: Sender<AiChatEvent>,
    waker_slot: Arc<Mutex<Option<Waker>>>,
) {
    let AiWorkerJob {
        request_id,
        request,
        cancel,
    } = job;
    emit_event(
        &tx_events,
        &waker_slot,
        AiChatEvent::Started { request_id },
        &cancel,
    )
    .await;
    if cancel.is_cancelled() {
        emit_terminal_event(
            &tx_events,
            &waker_slot,
            AiChatEvent::Cancelled { request_id },
        )
        .await;
        return;
    }

    let timeout = request.timeout;
    let redaction = request.redaction;
    let outcome = {
        let chat_future = run_chat(&request, request_id, &tx_events, &waker_slot, &cancel);
        tokio::pin!(chat_future);
        let cancel_future = cancel.cancelled();
        tokio::pin!(cancel_future);
        tokio::select! {
            biased;
            _ = &mut cancel_future => Err(AiRunError::Cancelled),
            result = tokio::time::timeout(timeout, &mut chat_future) => {
                match result {
                    Ok(inner) => inner,
                    Err(_) => Err(AiRunError::Timeout),
                }
            }
        }
    };

    match outcome {
        Ok(truncated) => {
            emit_terminal_event(
                &tx_events,
                &waker_slot,
                AiChatEvent::Done {
                    request_id,
                    redaction,
                    truncated,
                },
            )
            .await
        }
        Err(AiRunError::Cancelled) => {
            emit_terminal_event(
                &tx_events,
                &waker_slot,
                AiChatEvent::Cancelled { request_id },
            )
            .await
        }
        Err(AiRunError::Timeout) => {
            emit_terminal_event(
                &tx_events,
                &waker_slot,
                AiChatEvent::Failed {
                    request_id,
                    message: "AI 请求超时，请检查网络或增大超时时间。".to_owned(),
                },
            )
            .await
        }
        Err(AiRunError::Message(message)) => {
            emit_terminal_event(
                &tx_events,
                &waker_slot,
                AiChatEvent::Failed {
                    request_id,
                    message,
                },
            )
            .await
        }
    }
}

async fn run_chat(
    request: &AiChatRequest,
    request_id: u64,
    tx_events: &Sender<AiChatEvent>,
    waker_slot: &Arc<Mutex<Option<Waker>>>,
    cancel: &CancelToken,
) -> Result<bool, AiRunError> {
    let url = app_kernel::ai_chat_completions_url(&request.base_url);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(request.timeout.min(Duration::from_secs(8)))
        .build()
        .map_err(|_| AiRunError::Message("无法初始化 AI 请求客户端。".to_owned()))?;

    let messages: Vec<serde_json::Value> = request
        .messages
        .iter()
        .map(|m| {
            serde_json::json!({
                "role": m.role.as_str(),
                "content": m.content,
            })
        })
        .collect();
    let body = serde_json::json!({
        "model": request.model,
        "stream": true,
        "messages": messages,
    });

    let body_bytes = serde_json::to_vec(&body)
        .map_err(|_| AiRunError::Message("无法构建 AI 请求内容。".to_owned()))?;
    let mut builder = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body_bytes);
    if !request.api_key.is_empty() {
        let bearer = zeroize::Zeroizing::new(format!("Bearer {}", request.api_key.expose()));
        let mut value = reqwest::header::HeaderValue::from_str(&bearer)
            .map_err(|_| AiRunError::Message("访问密钥包含无效字符。".to_owned()))?;
        value.set_sensitive(true);
        builder = builder.header(reqwest::header::AUTHORIZATION, value);
    }

    let response = builder.send().await.map_err(map_reqwest_error)?;
    let status = response.status();
    if !status.is_success() {
        return Err(AiRunError::Message(format!(
            "AI 服务返回错误（HTTP {}）。",
            status.as_u16()
        )));
    }
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_sse = content_type.contains("text/event-stream");

    let mut stream = response.bytes_stream();
    let mut total_chars = 0usize;
    let mut emitted_any = false;
    let mut truncated = false;

    if is_sse {
        let mut pending: Vec<u8> = Vec::new();
        let mut done_marker = false;
        while !done_marker {
            let Some(chunk) = stream.next().await else {
                break;
            };
            let chunk = chunk.map_err(map_reqwest_error)?;
            if cancel.is_cancelled() {
                return Err(AiRunError::Cancelled);
            }
            let first_line_len = pending.len().saturating_add(
                chunk
                    .iter()
                    .position(|b| *b == b'\n')
                    .unwrap_or(chunk.len()),
            );
            if first_line_len > MAX_SSE_LINE_BYTES || chunk.len() > MAX_SSE_LINE_BYTES * 4 {
                return Err(AiRunError::Message("AI 服务响应格式异常。".to_owned()));
            }
            pending.extend_from_slice(&chunk);
            while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
                let line_bytes: Vec<u8> = pending.drain(..=pos).collect();
                let line = String::from_utf8_lossy(&line_bytes);
                let line = line.trim_end_matches(['\r', '\n']);
                if let Some((text, is_done)) = parse_sse_line(line)? {
                    if is_done {
                        done_marker = true;
                        break;
                    }
                    if !text.is_empty() {
                        emitted_any = true;
                        if emit_delta(
                            tx_events,
                            waker_slot,
                            request_id,
                            &text,
                            &mut total_chars,
                            cancel,
                        )
                        .await?
                        {
                            truncated = true;
                            done_marker = true;
                            break;
                        }
                    }
                }
            }
            if pending.len() > MAX_SSE_LINE_BYTES {
                return Err(AiRunError::Message("AI 服务响应格式异常。".to_owned()));
            }
        }
        if !done_marker && !pending.is_empty() {
            let line = String::from_utf8_lossy(&pending);
            if let Some((text, _)) = parse_sse_line(line.trim_end_matches(['\r', '\n']))?
                && !text.is_empty()
            {
                emitted_any = true;
                if emit_delta(
                    tx_events,
                    waker_slot,
                    request_id,
                    &text,
                    &mut total_chars,
                    cancel,
                )
                .await?
                {
                    truncated = true;
                }
            }
        }
    } else {
        let mut body_bytes: Vec<u8> = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(map_reqwest_error)?;
            if cancel.is_cancelled() {
                return Err(AiRunError::Cancelled);
            }
            body_bytes.extend_from_slice(&chunk);
            if body_bytes.len() > MAX_NON_STREAM_BODY_BYTES {
                return Err(AiRunError::Message("AI 服务响应过大。".to_owned()));
            }
        }
        let body_text = String::from_utf8_lossy(&body_bytes);
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&body_text) {
            if let Some(err) = value
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
            {
                let redacted = app_kernel::redact_sensitive_text(err.trim()).text;
                return Err(AiRunError::Message(format!(
                    "AI 服务返回错误：{}",
                    crate::ai_assistant::truncate_chars(&redacted, 200)
                )));
            }
            if let Some(text) = extract_openai_content(&value)
                && !text.is_empty()
            {
                emitted_any = true;
                if emit_delta(
                    tx_events,
                    waker_slot,
                    request_id,
                    &text,
                    &mut total_chars,
                    cancel,
                )
                .await?
                {
                    truncated = true;
                }
            }
        } else {
            // Fallback: some gateways stream SSE without the `text/event-stream` header.
            for line in body_text.lines() {
                if let Some((text, is_done)) = parse_sse_line(line)? {
                    if is_done {
                        break;
                    }
                    if !text.is_empty() {
                        emitted_any = true;
                        if emit_delta(
                            tx_events,
                            waker_slot,
                            request_id,
                            &text,
                            &mut total_chars,
                            cancel,
                        )
                        .await?
                        {
                            truncated = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    if !emitted_any && total_chars == 0 {
        return Err(AiRunError::Message("AI 服务未返回任何内容。".to_owned()));
    }
    Ok(truncated)
}

fn parse_sse_line(line: &str) -> Result<Option<(String, bool)>, AiRunError> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        return Ok(None);
    }
    let Some(data) = trimmed.strip_prefix("data:") else {
        return Ok(None);
    };
    let data = data.trim();
    if data.is_empty() {
        return Ok(None);
    }
    if data == "[DONE]" {
        return Ok(Some((String::new(), true)));
    }
    let value: serde_json::Value = serde_json::from_str(data)
        .map_err(|_| AiRunError::Message("AI 服务响应解析失败。".to_owned()))?;
    if let Some(err) = value
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
    {
        let redacted = app_kernel::redact_sensitive_text(err.trim()).text;
        return Err(AiRunError::Message(format!(
            "AI 服务返回错误：{}",
            crate::ai_assistant::truncate_chars(&redacted, 200)
        )));
    }
    Ok(Some((
        extract_openai_content(&value).unwrap_or_default(),
        false,
    )))
}

fn extract_openai_content(value: &serde_json::Value) -> Option<String> {
    let choice = value.get("choices").and_then(|c| c.get(0));
    let content_value = choice
        .and_then(|c| c.get("delta"))
        .and_then(|d| d.get("content"))
        .or_else(|| {
            choice
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("content"))
        })
        .or_else(|| choice.and_then(|c| c.get("text")));
    match content_value? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(parts) => {
            let mut out = String::new();
            for part in parts {
                if let Some(text) = part
                    .get("text")
                    .and_then(|t| t.as_str())
                    .or_else(|| part.as_str())
                {
                    out.push_str(text);
                }
            }
            Some(out)
        }
        _ => None,
    }
}

async fn emit_delta(
    tx_events: &Sender<AiChatEvent>,
    waker_slot: &Arc<Mutex<Option<Waker>>>,
    request_id: u64,
    text: &str,
    total_chars: &mut usize,
    cancel: &CancelToken,
) -> Result<bool, AiRunError> {
    if cancel.is_cancelled() {
        return Err(AiRunError::Cancelled);
    }
    if text.is_empty() {
        return Ok(false);
    }
    let remaining = MAX_AI_RESPONSE_CHARS.saturating_sub(*total_chars);
    if remaining == 0 {
        return Ok(true);
    }
    let piece_chars = text.chars().count();
    let clipped = piece_chars > remaining;
    let (piece, emitted_chars) = if !clipped {
        (text, piece_chars)
    } else {
        let end = text
            .char_indices()
            .nth(remaining)
            .map_or(text.len(), |(idx, _)| idx);
        (&text[..end], remaining)
    };
    if piece.is_empty() {
        return Ok(clipped);
    }
    *total_chars += emitted_chars;
    emit_event(
        tx_events,
        waker_slot,
        AiChatEvent::Delta {
            request_id,
            text: piece.to_owned(),
        },
        cancel,
    )
    .await;
    if cancel.is_cancelled() {
        return Err(AiRunError::Cancelled);
    }
    Ok(clipped)
}

async fn emit_event(
    tx_events: &Sender<AiChatEvent>,
    waker_slot: &Arc<Mutex<Option<Waker>>>,
    mut event: AiChatEvent,
    cancel: &CancelToken,
) {
    loop {
        if cancel.is_cancelled() {
            return;
        }
        match tx_events.try_send(event) {
            Ok(()) => break,
            Err(TrySendError::Full(returned)) => {
                event = returned;
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
            Err(TrySendError::Disconnected(_)) => return,
        }
    }
    if let Some(waker) = waker_slot.lock().as_ref() {
        waker();
    }
}

async fn emit_terminal_event(
    tx_events: &Sender<AiChatEvent>,
    waker_slot: &Arc<Mutex<Option<Waker>>>,
    mut event: AiChatEvent,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        match tx_events.try_send(event) {
            Ok(()) => break,
            Err(TrySendError::Full(returned)) => {
                if tokio::time::Instant::now() >= deadline {
                    return;
                }
                event = returned;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(TrySendError::Disconnected(_)) => return,
        }
    }
    if let Some(waker) = waker_slot.lock().as_ref() {
        waker();
    }
}

fn map_reqwest_error(err: reqwest::Error) -> AiRunError {
    if err.is_timeout() {
        AiRunError::Timeout
    } else if err.is_connect() {
        AiRunError::Message("无法连接 AI 服务，请检查服务地址和网络。".to_owned())
    } else if err.is_redirect() {
        AiRunError::Message("AI 服务返回了不允许的重定向。".to_owned())
    } else {
        AiRunError::Message("AI 请求失败，请稍后重试。".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emit_delta_exact_cap_is_not_truncated_and_overflow_is_truncated() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("rt");
        rt.block_on(async {
            let (tx, rx) = crossbeam_channel::bounded::<AiChatEvent>(16);
            let waker = Arc::new(Mutex::new(None));
            let cancel = CancelToken::new();
            let mut total = 0usize;

            let exact = "a".repeat(MAX_AI_RESPONSE_CHARS);
            let hit_exact = emit_delta(&tx, &waker, 1, &exact, &mut total, &cancel)
                .await
                .expect("exact cap delta");
            assert!(!hit_exact, "exact MAX_AI_RESPONSE_CHARS must NOT report truncated");
            assert_eq!(total, MAX_AI_RESPONSE_CHARS);

            // Empty trailing chunk at cap must still not report truncated.
            let hit_empty = emit_delta(&tx, &waker, 1, "", &mut total, &cancel)
                .await
                .expect("empty delta");
            assert!(!hit_empty);

            // One extra character past the cap triggers truncation.
            let hit_over = emit_delta(&tx, &waker, 1, "b", &mut total, &cancel)
                .await
                .expect("overflow delta");
            assert!(hit_over, "extra char beyond MAX_AI_RESPONSE_CHARS must report truncated");
            assert_eq!(total, MAX_AI_RESPONSE_CHARS);

            let first = rx.try_recv().expect("delta event");
            assert!(matches!(first, AiChatEvent::Delta { ref text, .. } if text.len() == MAX_AI_RESPONSE_CHARS));
        });
    }
}
