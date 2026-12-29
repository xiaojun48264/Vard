//! Typed errors surfaced by `ssh-core`.

use thiserror::Error;

/// Errors returned during SSH2 transport handshake, `known_hosts` verification, authentication,
/// or PTY channel I/O.
#[derive(Debug, Error)]
pub enum SshError {
    #[error("SSH protocol error: {0}")]
    Protocol(#[from] russh::Error),

    #[error("SSH key error: {0}")]
    Key(#[from] russh::keys::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("could not resolve default ~/.ssh/known_hosts path")]
    NoKnownHostsPath,

    #[error("server host key rejected by user")]
    HostKeyRejected,

    #[error("host key mismatch (expected {expected}, got {actual})")]
    HostKeyMismatch { expected: String, actual: String },

    #[error("host key is revoked in known_hosts ({fingerprint})")]
    HostKeyRevoked { fingerprint: String },

    #[error("interactive handshake cancelled")]
    HandshakeCancelled,

    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),

    #[error("SSH agent unavailable: {0}")]
    AgentUnavailable(String),

    #[error("invalid TOTP configuration: {0}")]
    InvalidTotpConfig(String),

    #[error("FIDO2 authentication error: {0}")]
    Fido2(String),

    #[error("invalid ProxyJump jump chain: {0}")]
    InvalidJumpChain(String),

    #[error("pooled transport handshake failed: {0}")]
    PoolHandshakeFailed(String),

    #[error("tunnel error: {0}")]
    Tunnel(String),

    #[error("outbound proxy error: {0}")]
    Proxy(String),

    #[error("SSH key management error: {0}")]
    KeyManagement(String),

    #[error("local PTY error: {0}")]
    LocalPty(String),
}

impl SshError {
    /// Returns a Simplified Chinese user-facing error message free of raw English transport or OS
    /// jargon (`docs/ui-design-spec.md`, Red Line #9).
    pub fn user_message(&self) -> String {
        match self {
            Self::Protocol(_) => "SSH 协议通信异常，请检查网络连接后重试".to_owned(),
            Self::Key(_) => "SSH 私钥解析失败，请检查密钥格式或口令".to_owned(),
            Self::Io(io_err) => match io_err.kind() {
                std::io::ErrorKind::NotFound => "未找到对应的命令、文件或设备".to_owned(),
                std::io::ErrorKind::PermissionDenied => "权限不足，无法访问目标资源".to_owned(),
                std::io::ErrorKind::TimedOut => "连接或操作超时，请检查网络后重试".to_owned(),
                std::io::ErrorKind::ConnectionRefused => {
                    "目标主机拒绝连接，请检查端口与服务状态".to_owned()
                }
                std::io::ErrorKind::InvalidInput => "参数无效，请核对配置后重试".to_owned(),
                _ => "网络或系统读写失败，请稍后重试".to_owned(),
            },
            Self::NoKnownHostsPath => "无法定位本地 known_hosts 路径".to_owned(),
            Self::HostKeyRejected => "已拒绝该主机指纹，连接已取消".to_owned(),
            Self::HostKeyMismatch { .. } => "主机指纹不匹配，已阻断连接".to_owned(),
            Self::HostKeyRevoked { .. } => "主机指纹已被吊销，已阻断连接".to_owned(),
            Self::HandshakeCancelled => "连接握手已取消".to_owned(),
            Self::AuthenticationFailed(msg) => {
                sanitize_cjk_or_fallback(msg, "SSH 身份认证失败，请检查用户名、密钥或密码")
            }
            Self::AgentUnavailable(msg) => sanitize_cjk_or_fallback(msg, "本地 SSH Agent 不可用"),
            Self::InvalidTotpConfig(msg) => {
                sanitize_cjk_or_fallback(msg, "动态口令（TOTP）配置无效")
            }
            Self::Fido2(msg) => sanitize_cjk_or_fallback(msg, "硬件安全密钥验证失败"),
            Self::InvalidJumpChain(msg) => sanitize_cjk_or_fallback(msg, "跳板机链路配置无效"),
            Self::PoolHandshakeFailed(msg) => {
                sanitize_cjk_or_fallback(msg, "SSH 连接握手失败，请检查主机地址与认证方式")
            }
            Self::Tunnel(msg) => {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("in use") || lower.contains("addrinuse") {
                    "本地监听端口已被占用，请更换端口后重试".to_owned()
                } else if lower.contains("permission") || lower.contains("access is denied") {
                    "权限不足，无法绑定指定的本地监听端口".to_owned()
                } else if lower.contains("bind") || lower.contains("listener") {
                    "无法绑定监听地址或端口，请检查配置与端口占用".to_owned()
                } else if lower.contains("target_host") || lower.contains("target_port") {
                    "隧道目标主机或目标端口配置缺失".to_owned()
                } else {
                    sanitize_cjk_or_fallback(msg, "端口转发隧道操作失败")
                }
            }
            Self::Proxy(msg) => sanitize_cjk_or_fallback(msg, "出站代理连接失败，请检查代理配置"),
            Self::KeyManagement(msg) => {
                sanitize_cjk_or_fallback(msg, "SSH 密钥操作失败，请检查密钥格式与路径权限")
            }
            Self::LocalPty(msg) => {
                sanitize_cjk_or_fallback(msg, "本地终端启动失败，请检查本机环境配置")
            }
        }
    }
}

/// Returns `true` only when `msg` is a clean Simplified Chinese user-facing message free of raw
/// English OS, protocol, internal architecture, or CLI error fragments.
pub fn is_clean_chinese_message(msg: &str) -> bool {
    let trimmed = msg.trim();
    if trimmed.is_empty() {
        return false;
    }
    let has_cjk = trimmed
        .chars()
        .any(|ch| ('\u{4E00}'..='\u{9FFF}').contains(&ch));
    if !has_cjk {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    const RAW_ENGLISH_HINTS: &[&str] = &[
        "os error",
        "connection refused",
        "connection reset",
        "broken pipe",
        "timed out",
        "permission denied",
        "access is denied",
        "no such file",
        "no such container",
        "address already in use",
        "error response",
        "error from server",
        "argon2id",
        "handshake failed",
        "protocol error",
        "russh",
        "sessionpool",
        "adr-000",
        "libghostty-vt",
        "rendersnapshot",
        "takes_from_pane",
        "unable to",
        "failed to",
        "invalid argument",
        "read-only",
        "file-system",
        "i/o",
        "tcp/ip",
        "not found",
        "no such",
    ];
    if RAW_ENGLISH_HINTS.iter().any(|hint| lower.contains(hint)) {
        return false;
    }

    // Word-boundary raw English error/errno tokens (catches standalone words, trailing `cannot`,
    // punctuation-joined forms like `I/O error`, `tcp/ip reset`, `Error (os 10061)`, and POSIX
    // errno names).
    const RAW_ERROR_TOKENS: &[&str] = &[
        "error",
        "failed",
        "failure",
        "invalid",
        "denied",
        "refused",
        "broken",
        "cannot",
        "timeout",
        "eof",
        "reset",
        "disconnected",
        "forbidden",
        "unauthorized",
        "panic",
        "exception",
        "ctap",
        "econnreset",
        "etimedout",
        "econnrefused",
        "eacces",
        "enoent",
        "ehostunreach",
        "enetunreach",
        "epipe",
        "einval",
        "eisdir",
        "enotdir",
        "ebusy",
        "eperm",
        "eexist",
        "enospc",
        "erofs",
        "emfile",
    ];
    let mut prev_token_was_os = false;
    for raw_tok in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if raw_tok.is_empty() {
            continue;
        }
        if RAW_ERROR_TOKENS.contains(&raw_tok) {
            return false;
        }
        if prev_token_was_os && raw_tok.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        prev_token_was_os = raw_tok == "os";
    }

    // Reject raw CamelCase English error/type identifiers (e.g. `KeepaliveTimeout`,
    // `ConnectionRefused`, `HostKeyMismatch`) outside a tiny known proper-noun allowlist.
    const ALLOWED_CAMEL_NOUNS: &[&str] = &[
        "OpenSSH",
        "ProxyJump",
        "FinalShell",
        "JavaScript",
        "TypeScript",
        "WebSocket",
        "macOS",
        "GitHub",
        "GitLab",
        "WebDAV",
        "OneDrive",
        "Xshell",
        "PuTTY",
        "KiB",
        "MiB",
        "GiB",
    ];
    for word in trimmed.split(|c: char| !c.is_ascii_alphanumeric()) {
        if word.len() >= 3
            && !ALLOWED_CAMEL_NOUNS.contains(&word)
            && word
                .as_bytes()
                .windows(2)
                .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
        {
            return false;
        }
    }

    // Reject any embedded multi-word English clause (two consecutive ASCII letter words separated
    // by whitespace, including 1-letter words like `a bad key`) outside known proper nouns.
    let normalized = lower
        .replace("ssh agent", "")
        .replace("known_hosts", "")
        .replace("proxyjump", "");
    let mut prev_ascii_word = false;
    for token in normalized.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        let is_ascii_word = !cleaned.is_empty() && cleaned.chars().all(|c| c.is_ascii_alphabetic());
        if is_ascii_word && prev_ascii_word {
            return false;
        }
        prev_ascii_word = is_ascii_word;
    }
    true
}

/// Validates a Chinese diagnostic message that may embed a user filesystem path inside `（path）`
/// or after `：` (e.g. `"已跳过符号链接：C:\\Program Files\\app.conf"` or
/// `"解析 JSON 清单文件失败（/tmp/my app/aws.json）：JSON 格式无效"`).
///
/// The Chinese prefix/suffix portions are checked strictly with [`is_clean_chinese_message`],
/// while path segments are only rejected if they contain raw OS/protocol error strings.
pub fn is_clean_chinese_message_with_path_suffix(msg: &str) -> bool {
    let trimmed = msg.trim();
    if is_clean_chinese_message(trimmed) {
        return true;
    }
    if !trimmed
        .chars()
        .any(|ch| ('\u{4E00}'..='\u{9FFF}').contains(&ch))
    {
        return false;
    }
    // Strip parenthesized path `（...）` and trailing `：path` when the path segment looks like a
    // filename/path rather than a raw English error sentence.
    let (head, tail) = match trimmed.split_once('：') {
        Some((h, t)) => (h, Some(t)),
        None => (trimmed, None),
    };
    let head_without_parens = strip_parenthesized_path(head);
    if !is_clean_chinese_message(&head_without_parens) {
        return false;
    }
    if let Some(tail_str) = tail {
        let tail_trimmed = tail_str.trim();
        let has_cjk = tail_trimmed
            .chars()
            .any(|ch| ('\u{4E00}'..='\u{9FFF}').contains(&ch));
        if has_cjk {
            return is_clean_chinese_message(tail_trimmed);
        }
        // Non-CJK tail is allowed only if it looks like a path/identifier and carries no raw
        // English OS/protocol error phrases.
        let lower = tail_trimmed.to_ascii_lowercase();
        const FORBIDDEN_TAIL: &[&str] = &[
            "os error",
            "permission denied",
            "access is denied",
            "connection refused",
            "connection reset",
            "no such file",
            "timed out",
            "broken pipe",
            "i/o error",
            "read-only",
            "adr-000",
            "sessionpool",
            "libghostty-vt",
            "russh",
        ];
        if FORBIDDEN_TAIL.iter().any(|h| lower.contains(h)) {
            return false;
        }
        // Must look like a path or identifier, not a plain English sentence.
        let looks_like_path = tail_trimmed.contains(['/', '\\', '.', '_', '-'])
            || !tail_trimmed.contains(char::is_whitespace);
        if !looks_like_path {
            return false;
        }
    }
    true
}

fn strip_parenthesized_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open_idx) = rest.find('（') {
        out.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx + '（'.len_utf8()..];
        if let Some(close_idx) = after_open.find('）') {
            let inner = &after_open[..close_idx];
            if inner.contains(['/', '\\', '.', ':']) {
                rest = &after_open[close_idx + '）'.len_utf8()..];
                continue;
            }
            out.push('（');
            out.push_str(inner);
            out.push('）');
            rest = &after_open[close_idx + '）'.len_utf8()..];
        } else {
            out.push('（');
            rest = after_open;
            break;
        }
    }
    out.push_str(rest);
    out
}

fn sanitize_cjk_or_fallback(msg: &str, fallback: &str) -> String {
    if is_clean_chinese_message(msg) {
        msg.trim().to_owned()
    } else {
        fallback.to_owned()
    }
}

/// Converts raw `SshEvent::Error` transport strings into concise Simplified Chinese UI messages
/// (`docs/ui-design-spec.md`, Red Line #9) without mutating lower-level protocol error strings.
pub fn localize_ssh_error_message(raw: &str) -> String {
    if is_clean_chinese_message(raw) {
        return raw.trim().to_owned();
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("mismatch") {
        "主机指纹不匹配，已阻断连接".to_owned()
    } else if lower.contains("revoked") {
        "主机指纹已被吊销，已阻断连接".to_owned()
    } else if lower.contains("rejected") {
        "已拒绝该主机指纹，连接已取消".to_owned()
    } else if lower.contains("cancelled") || lower.contains("canceled") {
        "连接握手已取消".to_owned()
    } else if lower.contains("keepalive")
        || lower.contains("timed out")
        || lower.contains("timeout")
    {
        "SSH 连接心跳或通信超时，连接已中断".to_owned()
    } else if lower.contains("refused") {
        "目标主机拒绝连接，请检查端口与服务状态".to_owned()
    } else if lower.contains("authentication") || lower.contains("auth") {
        "SSH 身份认证失败，请检查用户名、密钥或密码".to_owned()
    } else if lower.contains("proxy") {
        "出站代理连接失败，请检查代理配置".to_owned()
    } else if lower.contains("jump") || lower.contains("bastion") {
        "跳板机链路连接失败，请检查跳板配置".to_owned()
    } else if lower.contains("disconnect") || lower.contains("reset") || lower.contains("eof") {
        "SSH 连接已断开，请检查网络后重试".to_owned()
    } else {
        "SSH 连接通信异常，请检查网络或认证配置后重试".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_clean_chinese_message_rejects_mixed_raw_english_and_identifiers() {
        assert!(is_clean_chinese_message("主机指纹不匹配，已阻断连接"));
        assert!(is_clean_chinese_message(
            "清单文件超过 512 KiB 安全上限，已拒绝读取。"
        ));
        assert!(is_clean_chinese_message("无法使用 OpenSSH 代理完成认证"));

        for dirty in [
            "连接失败：KeepaliveTimeout",
            "连接失败：ConnectionRefused",
            "连接失败：ECONNRESET",
            "写入失败：read-only file-system",
            "读取失败：I/O error",
            "连接失败：tcp/ip reset",
            "连接失败：Error (os 10061)",
            "操作失败：cannot",
            "触发 ADR-0004 策略",
            "底层 libghostty-vt 异常",
            "解析失败：a bad key",
        ] {
            assert!(
                !is_clean_chinese_message(dirty),
                "expected dirty mixed message to be rejected: {dirty}"
            );
        }

        // Path-bearing Chinese diagnostics pass cleanly while raw English error tails still fail.
        assert!(is_clean_chinese_message_with_path_suffix(
            "已跳过符号链接：C:\\Program Files\\my app\\config.toml"
        ));
        assert!(is_clean_chinese_message_with_path_suffix(
            "解析 JSON 清单文件失败（/tmp/my app/aws.json）：JSON 格式无效"
        ));
        assert!(!is_clean_chinese_message_with_path_suffix(
            "操作失败：permission denied"
        ));
    }
}
