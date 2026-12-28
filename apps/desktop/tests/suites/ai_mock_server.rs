//! Minimal loopback OpenAI-compatible mock HTTP server for desktop seam tests.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct CapturedRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl CapturedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).expect("captured request body must be valid JSON")
    }
}

#[derive(Clone, Debug)]
pub enum MockBehavior {
    /// Streams OpenAI SSE deltas with per-chunk delay in milliseconds.
    Stream {
        chunks: Vec<(u64, String)>,
        done: bool,
    },
    /// Accepts the request and stalls before responding.
    Hang { delay_ms: u64 },
    /// Responds with a non-success HTTP status.
    Status(u16),
    /// Responds with a non-streaming JSON chat completion.
    Json { content: String },
}

pub struct MockAiServer {
    base_url: String,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockAiServer {
    pub fn start(behavior: MockBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock AI server");
        listener
            .set_nonblocking(true)
            .expect("set mock AI listener nonblocking");
        let addr = listener.local_addr().expect("mock AI local addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let captured_thread = Arc::clone(&captured);
        let stop_thread = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("mock-ai-server".to_owned())
            .spawn(move || {
                while !stop_thread.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let behavior = behavior.clone();
                            let captured = Arc::clone(&captured_thread);
                            thread::spawn(move || {
                                let _ = handle_connection(stream, behavior, captured);
                            });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
            .expect("spawn mock AI server");
        Self {
            base_url: format!("http://{addr}/v1"),
            captured,
            stop,
            handle: Some(handle),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn captured(&self) -> Vec<CapturedRequest> {
        self.captured.lock().expect("captured lock").clone()
    }

    pub fn wait_for_requests(&self, count: usize, timeout: Duration) -> Vec<CapturedRequest> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let requests = self.captured();
            if requests.len() >= count {
                return requests;
            }
            if std::time::Instant::now() >= deadline {
                panic!(
                    "timed out waiting for {count} captured request(s), got {}",
                    requests.len()
                );
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for MockAiServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    behavior: MockBehavior,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buffer) {
            break pos;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..n]);
        if buffer.len() > 256 * 1024 {
            return Ok(());
        }
    };
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            headers.push((key.trim().to_owned(), value.trim().to_owned()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
    let body_end = (body_start + content_length).min(buffer.len());
    let body = String::from_utf8_lossy(&buffer[body_start..body_end]).into_owned();
    captured
        .lock()
        .expect("captured lock")
        .push(CapturedRequest {
            method,
            path,
            headers,
            body,
        });

    match behavior {
        MockBehavior::Stream { chunks, done } => {
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
            )?;
            stream.flush()?;
            for (delay_ms, content) in chunks {
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                let payload = serde_json::json!({
                    "choices": [{"delta": {"content": content}}]
                });
                let line = format!("data: {payload}\n\n");
                if stream.write_all(line.as_bytes()).is_err() {
                    return Ok(());
                }
                let _ = stream.flush();
            }
            if done {
                let _ = stream.write_all(b"data: [DONE]\n\n");
                let _ = stream.flush();
            }
        }
        MockBehavior::Hang { delay_ms } => {
            thread::sleep(Duration::from_millis(delay_ms));
        }
        MockBehavior::Status(code) => {
            let response = format!(
                "HTTP/1.1 {code} Error\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
        MockBehavior::Json { content } => {
            let body = serde_json::json!({
                "choices": [{"message": {"role": "assistant", "content": content}}]
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    }
    Ok(())
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}
