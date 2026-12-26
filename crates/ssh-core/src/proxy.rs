//! Outbound SSH transport proxies: HTTP `CONNECT`, SOCKS5 (RFC 1928 / RFC 1929), and
//! `ProxyCommand` subprocess stdio streams with OpenSSH token expansion (`%h`, `%p`, `%r`, `%%`).
//!
//! All three modes produce an [`OutboundStream`] passed directly to `russh::client::connect_stream`
//! so `known_hosts` verification, multiplexing, KeepAlive, and reconnect semantics remain
//! identical to direct TCP connections.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};

use data_encoding::BASE64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use zeroize::Zeroize;

use crate::error::SshError;

const MAX_HTTP_CONNECT_HEADER_BYTES: usize = 16 * 1024;

/// Redacting, zeroizing secret wrapper for outbound proxy passwords.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxySecret {
    inner: String,
}

impl ProxySecret {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    pub fn expose(&self) -> &str {
        &self.inner
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl Drop for ProxySecret {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for ProxySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxySecret(<redacted>)")
    }
}

/// Outbound proxy or `ProxyCommand` configuration for the outermost SSH transport.
#[derive(Clone, PartialEq, Eq)]
pub enum ProxyConfig {
    HttpConnect {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<ProxySecret>,
    },
    Socks5 {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<ProxySecret>,
    },
    ProxyCommand {
        command: String,
    },
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpConnect {
                host,
                port,
                username,
                password,
            } => f
                .debug_struct("HttpConnect")
                .field("host", host)
                .field("port", port)
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::Socks5 {
                host,
                port,
                username,
                password,
            } => f
                .debug_struct("Socks5")
                .field("host", host)
                .field("port", port)
                .field("username", username)
                .field("password", &password.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::ProxyCommand { command } => f
                .debug_struct("ProxyCommand")
                .field("command", command)
                .finish(),
        }
    }
}

impl ProxyConfig {
    /// Non-secret canonical identity key used by `SessionPool` to avoid reusing stale transports
    /// across proxy configuration changes.
    pub fn slot_identity(&self) -> String {
        match self {
            Self::HttpConnect {
                host,
                port,
                username,
                password,
            } => format!(
                "http://{}:{}:{}:{}",
                username.as_deref().unwrap_or(""),
                password.is_some(),
                host,
                port
            ),
            Self::Socks5 {
                host,
                port,
                username,
                password,
            } => format!(
                "socks5://{}:{}:{}:{}",
                username.as_deref().unwrap_or(""),
                password.is_some(),
                host,
                port
            ),
            Self::ProxyCommand { command } => format!("cmd:{command}"),
        }
    }
}

/// Expands OpenSSH `ProxyCommand` tokens (`%h`, `%p`, `%r`, `%%`) in a single pass so values
/// containing `%` are never double-expanded.
pub fn expand_proxy_command_tokens(
    template: &str,
    target_host: &str,
    target_port: u16,
    remote_user: &str,
) -> String {
    let mut out = String::with_capacity(template.len() + target_host.len() + 16);
    let mut chars = template.chars();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.next() {
                Some('h') => out.push_str(target_host),
                Some('p') => out.push_str(&target_port.to_string()),
                Some('r') => out.push_str(remote_user),
                Some('%') => out.push('%'),
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Bidirectional async stream backed by a `ProxyCommand` child process (`stdin` / `stdout`),
/// terminating the subprocess cleanly on drop.
pub struct ProxyCommandStream {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl ProxyCommandStream {
    pub fn spawn(
        template: &str,
        target_host: &str,
        target_port: u16,
        remote_user: &str,
    ) -> Result<Self, SshError> {
        let expanded =
            expand_proxy_command_tokens(template.trim(), target_host, target_port, remote_user);
        if expanded.trim().is_empty() {
            return Err(SshError::Proxy("ProxyCommand must not be empty".to_owned()));
        }
        if expanded.contains(['\0', '\r', '\n']) {
            return Err(SshError::Proxy(
                "ProxyCommand must not contain control characters".to_owned(),
            ));
        }

        let mut cmd = build_proxy_command(&expanded)?;
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|err| SshError::Proxy(format!("failed to spawn ProxyCommand: {err}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| SshError::Proxy("ProxyCommand stdin pipe unavailable".to_owned()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SshError::Proxy("ProxyCommand stdout pipe unavailable".to_owned()))?;

        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    pub fn child_id(&self) -> Option<u32> {
        self.child.id()
    }
}

impl Drop for ProxyCommandStream {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// Unified outer transport stream fed into `russh::client::connect_stream`.
pub enum OutboundStream {
    Tcp(TcpStream),
    ProxyCommand(Box<ProxyCommandStream>),
}

impl AsyncRead for OutboundStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::ProxyCommand(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OutboundStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::ProxyCommand(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::ProxyCommand(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::ProxyCommand(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Connects the outermost SSH transport either directly over TCP or via the configured
/// HTTP `CONNECT` proxy, SOCKS5 proxy, or `ProxyCommand`.
pub async fn connect_outer_transport(
    proxy: Option<&ProxyConfig>,
    target_host: &str,
    target_port: u16,
    remote_user: &str,
) -> Result<OutboundStream, SshError> {
    match proxy {
        None => {
            let stream = TcpStream::connect((target_host, target_port)).await?;
            let _ = stream.set_nodelay(true);
            Ok(OutboundStream::Tcp(stream))
        }
        Some(ProxyConfig::HttpConnect {
            host,
            port,
            username,
            password,
        }) => {
            let stream = connect_http_proxy(
                host,
                *port,
                username.as_deref(),
                password.as_ref().map(ProxySecret::expose),
                target_host,
                target_port,
            )
            .await?;
            Ok(OutboundStream::Tcp(stream))
        }
        Some(ProxyConfig::Socks5 {
            host,
            port,
            username,
            password,
        }) => {
            let stream = connect_socks5_proxy(
                host,
                *port,
                username.as_deref(),
                password.as_ref().map(ProxySecret::expose),
                target_host,
                target_port,
            )
            .await?;
            Ok(OutboundStream::Tcp(stream))
        }
        Some(ProxyConfig::ProxyCommand { command }) => {
            let stream = ProxyCommandStream::spawn(command, target_host, target_port, remote_user)?;
            Ok(OutboundStream::ProxyCommand(Box::new(stream)))
        }
    }
}

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Establishes a tunneled TCP stream through an HTTP `CONNECT` proxy with optional Basic auth.
pub async fn connect_http_proxy(
    proxy_host: &str,
    proxy_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, SshError> {
    let proxy_host = proxy_host.trim();
    if proxy_host.is_empty() || proxy_port == 0 {
        return Err(SshError::Proxy(
            "HTTP proxy host and port must be configured".to_owned(),
        ));
    }
    if target_host.contains(['\r', '\n', ' ']) {
        return Err(SshError::Proxy(
            "invalid target host for HTTP CONNECT".to_owned(),
        ));
    }

    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .map_err(|err| SshError::Proxy(format!("HTTP proxy connect failed: {err}")))?;
    let _ = stream.set_nodelay(true);

    let authority = format_authority(target_host, target_port);
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(user) = username.filter(|u| !u.is_empty()) {
        let pass = password.unwrap_or("");
        if user.contains(['\r', '\n']) || pass.contains(['\r', '\n']) {
            return Err(SshError::Proxy(
                "HTTP proxy credentials must not contain CR/LF".to_owned(),
            ));
        }
        let mut raw_cred = format!("{user}:{pass}");
        let encoded = BASE64.encode(raw_cred.as_bytes());
        raw_cred.zeroize();
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&encoded);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    let mut req_bytes = request.into_bytes();
    let write_res = stream.write_all(&req_bytes).await;
    req_bytes.zeroize();
    write_res.map_err(|err| SshError::Proxy(format!("HTTP proxy write failed: {err}")))?;
    stream
        .flush()
        .await
        .map_err(|err| SshError::Proxy(format!("HTTP proxy flush failed: {err}")))?;

    // Read response headers byte-by-byte until `\r\n\r\n` so zero SSH banner bytes are consumed.
    let mut header_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|err| SshError::Proxy(format!("HTTP proxy read failed: {err}")))?;
        if n == 0 {
            return Err(SshError::Proxy(
                "HTTP proxy closed connection before completing CONNECT handshake".to_owned(),
            ));
        }
        header_buf.push(byte[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if header_buf.len() >= MAX_HTTP_CONNECT_HEADER_BYTES {
            return Err(SshError::Proxy(
                "HTTP proxy response headers exceeded 16 KiB limit".to_owned(),
            ));
        }
    }

    let response_text = String::from_utf8_lossy(&header_buf);
    let status_line = response_text.lines().next().unwrap_or("").trim();
    let mut parts = status_line.split_whitespace();
    let http_ver = parts.next().unwrap_or("");
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !http_ver.starts_with("HTTP/") || !(200..300).contains(&status_code) {
        return Err(SshError::Proxy(format!(
            "HTTP CONNECT rejected by proxy: {status_line}"
        )));
    }

    Ok(stream)
}

/// Establishes a tunneled TCP stream through a SOCKS5 proxy (RFC 1928 + RFC 1929 auth).
pub async fn connect_socks5_proxy(
    proxy_host: &str,
    proxy_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, SshError> {
    let proxy_host = proxy_host.trim();
    if proxy_host.is_empty() || proxy_port == 0 {
        return Err(SshError::Proxy(
            "SOCKS5 proxy host and port must be configured".to_owned(),
        ));
    }

    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .map_err(|err| SshError::Proxy(format!("SOCKS5 proxy connect failed: {err}")))?;
    let _ = stream.set_nodelay(true);

    let auth_user = username.filter(|u| !u.is_empty());
    let greeting: &[u8] = if auth_user.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .await
        .map_err(|err| SshError::Proxy(format!("SOCKS5 greeting write failed: {err}")))?;

    let mut method_reply = [0u8; 2];
    stream
        .read_exact(&mut method_reply)
        .await
        .map_err(|err| SshError::Proxy(format!("SOCKS5 method reply failed: {err}")))?;
    if method_reply[0] != 0x05 {
        return Err(SshError::Proxy(format!(
            "SOCKS5 protocol version mismatch: {}",
            method_reply[0]
        )));
    }

    match method_reply[1] {
        0x00 => {}
        0x02 => {
            let user = auth_user.ok_or_else(|| {
                SshError::Proxy("SOCKS5 proxy requires username/password auth".to_owned())
            })?;
            let pass = password.unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                return Err(SshError::Proxy(
                    "SOCKS5 username/password exceeds 255 bytes".to_owned(),
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01);
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user.as_bytes());
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass.as_bytes());
            let write_res = stream.write_all(&auth_req).await;
            auth_req.zeroize();
            write_res.map_err(|err| SshError::Proxy(format!("SOCKS5 auth write failed: {err}")))?;

            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .await
                .map_err(|err| SshError::Proxy(format!("SOCKS5 auth reply failed: {err}")))?;
            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                return Err(SshError::Proxy(
                    "SOCKS5 username/password authentication rejected".to_owned(),
                ));
            }
        }
        0xFF => {
            return Err(SshError::Proxy(
                "SOCKS5 proxy rejected all offered authentication methods".to_owned(),
            ));
        }
        other => {
            return Err(SshError::Proxy(format!(
                "SOCKS5 proxy selected unsupported auth method 0x{other:02x}"
            )));
        }
    }

    let mut connect_req = Vec::with_capacity(7 + target_host.len());
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                connect_req.push(0x01);
                connect_req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                connect_req.push(0x04);
                connect_req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if target_host.is_empty() || target_host.len() > 255 {
            return Err(SshError::Proxy(
                "SOCKS5 target domain name length invalid".to_owned(),
            ));
        }
        connect_req.push(0x03);
        connect_req.push(target_host.len() as u8);
        connect_req.extend_from_slice(target_host.as_bytes());
    }
    connect_req.extend_from_slice(&target_port.to_be_bytes());

    stream
        .write_all(&connect_req)
        .await
        .map_err(|err| SshError::Proxy(format!("SOCKS5 CONNECT write failed: {err}")))?;

    let mut reply_head = [0u8; 4];
    stream
        .read_exact(&mut reply_head)
        .await
        .map_err(|err| SshError::Proxy(format!("SOCKS5 CONNECT reply failed: {err}")))?;
    if reply_head[0] != 0x05 {
        return Err(SshError::Proxy(format!(
            "SOCKS5 CONNECT reply version mismatch: {}",
            reply_head[0]
        )));
    }
    if reply_head[1] != 0x00 {
        return Err(SshError::Proxy(format!(
            "SOCKS5 CONNECT rejected (code 0x{:02x})",
            reply_head[1]
        )));
    }

    // Consume exact bound address + port bytes so subsequent SSH bytes stay aligned.
    match reply_head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut skip).await?;
        }
        atyp => {
            return Err(SshError::Proxy(format!(
                "SOCKS5 CONNECT reply contained unknown address type 0x{atyp:02x}"
            )));
        }
    }

    Ok(stream)
}

fn contains_shell_operators(cmd: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in cmd.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single && cfg!(unix) {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '|' | '&' | ';' | '<' | '>' | '`' | '$' if !in_single && !in_double => return true,
            _ => {}
        }
    }
    false
}

fn parse_direct_argv(cmd: &str) -> Result<Vec<String>, SshError> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' if cfg!(unix) => {
                if let Some(next) = chars.next() {
                    current.push(next);
                    has_token = true;
                }
            }
            c if c.is_whitespace() => {
                if has_token {
                    args.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            other => {
                current.push(other);
                has_token = true;
            }
        }
    }

    if in_single || in_double {
        return Err(SshError::Proxy(
            "ProxyCommand contains an unterminated quote".to_owned(),
        ));
    }
    if has_token {
        args.push(current);
    }
    if args.is_empty() {
        return Err(SshError::Proxy("ProxyCommand must not be empty".to_owned()));
    }
    Ok(args)
}

fn build_proxy_command(expanded: &str) -> Result<Command, SshError> {
    if !contains_shell_operators(expanded) {
        let argv = parse_direct_argv(expanded)?;
        let mut cmd = Command::new(&argv[0]);
        if argv.len() > 1 {
            cmd.args(&argv[1..]);
        }
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        return Ok(cmd);
    }

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", expanded]);
        cmd.creation_flags(CREATE_NO_WINDOW);
        Ok(cmd)
    }

    #[cfg(not(windows))]
    {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", expanded]);
        Ok(cmd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_proxy_command_tokens_single_pass_no_double_expansion() {
        assert_eq!(
            expand_proxy_command_tokens(
                "cloudflared access ssh --hostname %h --port %p --user %r --pct %%",
                "prod.example.com",
                2222,
                "ops"
            ),
            "cloudflared access ssh --hostname prod.example.com --port 2222 --user ops --pct %"
        );
        // Host containing `%p` must NOT be re-expanded.
        assert_eq!(
            expand_proxy_command_tokens("nc %h %p", "weird%phost", 22, "root"),
            "nc weird%phost 22"
        );
    }

    #[test]
    fn proxy_config_debug_and_slot_identity_never_expose_password() {
        let cfg = ProxyConfig::HttpConnect {
            host: "proxy.corp".to_owned(),
            port: 8080,
            username: Some("alice".to_owned()),
            password: Some(ProxySecret::new("super-secret-proxy-pw")),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-proxy-pw"));
        assert!(dbg.contains("<redacted>"));
        let slot = cfg.slot_identity();
        assert!(!slot.contains("super-secret-proxy-pw"));
    }
}
