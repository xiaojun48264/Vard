//! Framed SSH Agent forwarding proxy with interactive `SSH_AGENTC_SIGN_REQUEST`
//! confirmation (`ssh-add -c` style).
//!
//! Remote hosts that open an `auth-agent@openssh.com` **Channel** never talk to the local agent
//! directly. Every length-prefixed agent message is parsed on the Tokio network domain:
//! - `SSH_AGENTC_REQUEST_IDENTITIES` / `SSH_AGENTC_EXTENSION` are forwarded to the local agent
//!   (identity-answer comments are cached so sign prompts can display them).
//! - `SSH_AGENTC_SIGN_REQUEST` pauses for an interactive `AuthChallengeKind::AgentSignRequest`
//!   unless the key was already approved for this **Transport Session**. Rejection, timeout, or
//!   cancellation returns `SSH_AGENT_FAILURE` to the remote without tearing down the session.
//! - Mutating agent requests (`ADD_IDENTITY`, `REMOVE_IDENTITY`, `LOCK`, ...) are rejected with
//!   `SSH_AGENT_FAILURE` so a remote host can never alter the local agent.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use app_kernel::HostId;
use parking_lot::Mutex;
use russh::keys::PublicKey;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use crate::known_hosts::pubkey_fingerprint;
use crate::session::wait_for_agent_forward_cancel;
use crate::{AuthChallenge, AuthChallengeKind, AuthResponse};

/// Maximum accepted agent protocol message length (OpenSSH `AGENT_MAX_LEN` = 256 KiB).
pub const MAX_AGENT_MESSAGE_LEN: usize = 256 * 1024;
/// Default bounded timeout waiting for interactive sign confirmation.
pub const DEFAULT_AGENT_SIGN_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENTC_EXTENSION: u8 = 27;

/// Shared context for the framed agent proxy running on the Tokio network domain.
pub(crate) struct AgentProxyContext {
    pub host_id: HostId,
    pub tx_challenges: mpsc::Sender<AuthChallenge>,
    pub wake: Arc<dyn Fn() + Send + Sync>,
    pub confirm: bool,
    pub timeout: Duration,
    pub approvals: Arc<Mutex<HashSet<Vec<u8>>>>,
}

#[derive(Debug, PartialEq, Eq)]
enum AgentSignDecision {
    ApproveOnce,
    ApproveSession,
    Reject,
}

/// Runs the framed SSH Agent forwarding proxy for one server-opened agent **Channel**.
pub(crate) async fn run_agent_proxy<R, A>(
    remote: &mut R,
    agent: &mut A,
    cancel_rx: &mut watch::Receiver<bool>,
    ctx: &AgentProxyContext,
) -> io::Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin,
    A: AsyncRead + AsyncWrite + Unpin,
{
    let mut key_comments: HashMap<Vec<u8>, String> = HashMap::new();

    loop {
        let frame = tokio::select! {
            biased;
            _ = wait_for_agent_forward_cancel(cancel_rx) => break,
            res = read_frame(remote) => match res {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(_) => {
                    let _ = write_frame(remote, &[SSH_AGENT_FAILURE]).await;
                    break;
                }
            },
        };
        let Some(&msg_type) = frame.first() else {
            write_frame(remote, &[SSH_AGENT_FAILURE]).await?;
            continue;
        };

        match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => match forward_to_agent(agent, &frame).await {
                Ok(response) => {
                    if response.first() == Some(&SSH_AGENT_IDENTITIES_ANSWER) {
                        parse_identities_answer(&response, &mut key_comments);
                    }
                    write_frame(remote, &response).await?;
                }
                Err(_) => write_frame(remote, &[SSH_AGENT_FAILURE]).await?,
            },
            SSH_AGENTC_SIGN_REQUEST => {
                let Some((key_blob, _, _)) = parse_sign_request(&frame) else {
                    write_frame(remote, &[SSH_AGENT_FAILURE]).await?;
                    continue;
                };
                let key_blob = key_blob.to_vec();
                let approved = if ctx.approvals.lock().contains(&key_blob) {
                    true
                } else if ctx.confirm {
                    let fingerprint = key_fingerprint(&key_blob);
                    let comment = key_comments
                        .get(&key_blob)
                        .cloned()
                        .filter(|c| !c.trim().is_empty());
                    match request_sign_decision(ctx, fingerprint, comment, cancel_rx).await {
                        AgentSignDecision::ApproveOnce => true,
                        AgentSignDecision::ApproveSession => {
                            ctx.approvals.lock().insert(key_blob);
                            true
                        }
                        AgentSignDecision::Reject => false,
                    }
                } else {
                    true
                };

                if !approved {
                    // Rejection returns SSH_AGENT_FAILURE only; never touches the Transport Session.
                    write_frame(remote, &[SSH_AGENT_FAILURE]).await?;
                    continue;
                }
                match forward_to_agent(agent, &frame).await {
                    Ok(response) => write_frame(remote, &response).await?,
                    Err(_) => write_frame(remote, &[SSH_AGENT_FAILURE]).await?,
                }
            }
            SSH_AGENTC_EXTENSION => {
                // Only allow the read-only RFC `query` extension; reject unknown/mutating
                // extensions (e.g. `session-bind@openssh.com` or custom sign extensions).
                if is_allowed_agent_extension(&frame) {
                    match forward_to_agent(agent, &frame).await {
                        Ok(response) => write_frame(remote, &response).await?,
                        Err(_) => write_frame(remote, &[SSH_AGENT_FAILURE]).await?,
                    }
                } else {
                    write_frame(remote, &[SSH_AGENT_FAILURE]).await?;
                }
            }
            // Mutating or unsupported requests (ADD_IDENTITY / REMOVE_IDENTITY / LOCK / ...)
            // are never forwarded to the local agent.
            _ => write_frame(remote, &[SSH_AGENT_FAILURE]).await?,
        }
    }
    Ok(())
}

async fn request_sign_decision(
    ctx: &AgentProxyContext,
    key_fingerprint: String,
    key_comment: Option<String>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> AgentSignDecision {
    let challenge = crate::session::request_challenge(
        ctx.host_id,
        AuthChallengeKind::AgentSignRequest {
            key_fingerprint,
            key_comment,
        },
        &ctx.tx_challenges,
        &ctx.wake,
    );
    let decision = tokio::select! {
        biased;
        _ = wait_for_agent_forward_cancel(cancel_rx) => AgentSignDecision::Reject,
        result = tokio::time::timeout(ctx.timeout, challenge) => match result {
            Ok(Ok(AuthResponse::Accept)) => AgentSignDecision::ApproveOnce,
            Ok(Ok(AuthResponse::ApproveSession)) => AgentSignDecision::ApproveSession,
            Ok(Ok(_)) | Ok(Err(_)) | Err(_) => AgentSignDecision::Reject,
        },
    };
    if decision == AgentSignDecision::Reject {
        // Wake the UI after `challenge` (and its oneshot::Receiver) has been dropped so any
        // expired confirmation modal can auto-dismiss immediately.
        (ctx.wake)();
    }
    decision
}

async fn forward_to_agent<A>(agent: &mut A, frame: &[u8]) -> io::Result<Vec<u8>>
where
    A: AsyncRead + AsyncWrite + Unpin,
{
    write_frame(agent, frame).await?;
    read_frame(agent)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "local agent closed"))
}

async fn read_frame<R>(reader: &mut R) -> io::Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "agent message exceeds bounded length",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

async fn write_frame<W>(writer: &mut W, payload: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if payload.is_empty() || payload.len() > MAX_AGENT_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agent message exceeds bounded length",
        ));
    }
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    writer.write_all(&buf).await?;
    writer.flush().await
}

/// Returns `true` only for read-only, explicitly allowlisted `SSH_AGENTC_EXTENSION` requests
/// with no trailing bytes.
fn is_allowed_agent_extension(frame: &[u8]) -> bool {
    if frame.first().copied() != Some(SSH_AGENTC_EXTENSION) {
        return false;
    }
    let mut cursor = Cursor::new(&frame[1..]);
    matches!(cursor.read_string(), Some(b"query")) && cursor.pos == frame.len() - 1
}

/// Parses `SSH_AGENTC_SIGN_REQUEST`: `type(1) | string key_blob | string data | u32 flags`.
fn parse_sign_request(frame: &[u8]) -> Option<(&[u8], &[u8], u32)> {
    if frame.first().copied() != Some(SSH_AGENTC_SIGN_REQUEST) {
        return None;
    }
    let mut cursor = Cursor::new(&frame[1..]);
    let key_blob = cursor.read_string()?;
    let data = cursor.read_string()?;
    let flags = cursor.read_u32()?;
    Some((key_blob, data, flags))
}

/// Caches `key blob -> comment` pairs from an `SSH_AGENT_IDENTITIES_ANSWER` response.
fn parse_identities_answer(frame: &[u8], comments: &mut HashMap<Vec<u8>, String>) {
    if frame.first().copied() != Some(SSH_AGENT_IDENTITIES_ANSWER) {
        return;
    }
    let mut cursor = Cursor::new(&frame[1..]);
    let Some(count) = cursor.read_u32() else {
        return;
    };
    for _ in 0..count {
        let Some(key_blob) = cursor.read_string() else {
            return;
        };
        let Some(comment) = cursor.read_string() else {
            return;
        };
        let comment = String::from_utf8_lossy(comment).trim().to_owned();
        if !comment.is_empty() {
            comments.insert(key_blob.to_vec(), comment);
        }
    }
}

fn key_fingerprint(key_blob: &[u8]) -> String {
    if let Ok(public_key) = PublicKey::from_bytes(key_blob) {
        return pubkey_fingerprint(&public_key);
    }
    use data_encoding::BASE64_NOPAD;
    let digest = Sha256::digest(key_blob);
    format!("SHA256:{}", BASE64_NOPAD.encode(&digest))
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u32(&mut self) -> Option<u32> {
        let end = self.pos.checked_add(4)?;
        let bytes = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_string(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        let end = self.pos.checked_add(len)?;
        let bytes = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extension_frame(name: &[u8]) -> Vec<u8> {
        let mut frame = vec![SSH_AGENTC_EXTENSION];
        frame.extend_from_slice(&(name.len() as u32).to_be_bytes());
        frame.extend_from_slice(name);
        frame
    }

    #[test]
    fn agent_extension_only_allows_readonly_query() {
        assert!(is_allowed_agent_extension(&extension_frame(b"query")));
        let mut with_trailing = extension_frame(b"query");
        with_trailing.push(0x01);
        assert!(
            !is_allowed_agent_extension(&with_trailing),
            "query extension with trailing bytes must be rejected"
        );
        assert!(!is_allowed_agent_extension(&extension_frame(
            b"session-bind@openssh.com"
        )));
        assert!(!is_allowed_agent_extension(&[SSH_AGENTC_EXTENSION]));
    }
}
