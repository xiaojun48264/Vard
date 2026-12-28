//! Honest reconnect backoff policy, KeepAlive defaults, and optional `tmux` auto-attach helpers
//! (`docs/architecture.md` §4.1, Milestone 4).

use std::time::Duration;

/// Default SSH2 KeepAlive interval (`30s`) when not overridden per **Host**.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Default maximum unanswered KeepAlive probes before `russh` closes the **Transport Session**.
pub const DEFAULT_KEEPALIVE_MAX: usize = 3;
/// Default initial reconnect backoff delay before the first automatic retry.
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_secs(1);
/// Default maximum capped exponential backoff delay between automatic retries.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Default `tmux` session name used when `tmux_control_mode` is enabled without an explicit name.
pub const DEFAULT_TMUX_CONTROL_SESSION: &str = "main";

/// Configures automatic exponential-backoff reconnect for an established **Transport Session**
/// after an unexpected disconnect or KeepAlive timeout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Whether an established **Transport Session** automatically enters `Reconnecting` on drop.
    pub enabled: bool,
    /// Backoff delay for attempt 1 (`attempt = 1`).
    pub initial_backoff: Duration,
    /// Upper bound on exponential backoff (`initial_backoff * 2^(attempt-1)` capped here).
    pub max_backoff: Duration,
    /// Optional maximum automatic retry attempts (`None` = retry until connected or cancelled).
    pub max_attempts: Option<u32>,
    /// Optional symmetric jitter percentage (`0..=50`). `0` produces strictly deterministic delays.
    pub jitter_percent: u8,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            max_attempts: None,
            jitter_percent: 0,
        }
    }
}

impl ReconnectPolicy {
    /// Returns a policy with automatic reconnect disabled.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Returns `true` if another automatic reconnect attempt is permitted for 1-based `attempt`.
    pub fn allows_attempt(&self, attempt: u32) -> bool {
        self.enabled && self.max_attempts.is_none_or(|max| attempt <= max)
    }

    /// Computes the bounded exponential backoff delay for 1-based `attempt` (`1, 2, 3, ...`).
    ///
    /// Uses saturating shifts so arbitrarily large attempt counts never overflow and always cap at
    /// `max_backoff`.
    pub fn backoff_for_attempt(&self, attempt: u32) -> Duration {
        let base_ms = self.initial_backoff.as_millis().max(1);
        let cap_ms = self.max_backoff.as_millis().max(base_ms);
        let shift = attempt.saturating_sub(1).min(62);
        let factor = 1u128 << shift;
        let exp_ms = base_ms.saturating_mul(factor).min(cap_ms);

        let jitter = u128::from(self.jitter_percent.min(50));
        let final_ms = if jitter == 0 {
            exp_ms
        } else {
            // Deterministic lightweight spread without adding RNG dependencies to `ssh-core`.
            let span = exp_ms.saturating_mul(jitter) / 100;
            if span == 0 {
                exp_ms
            } else {
                let hash = u128::from(attempt.wrapping_mul(2_654_435_761));
                let offset = hash % (span.saturating_mul(2).saturating_add(1));
                exp_ms
                    .saturating_sub(span)
                    .saturating_add(offset)
                    .clamp(1, cap_ms)
            }
        };

        let clamped_u64 = u64::try_from(final_ms).unwrap_or(u64::MAX);
        Duration::from_millis(clamped_u64)
    }
}

/// Builds a POSIX-safe `tmux attach || tmux new` command terminated with `\n` for a **Host** that
/// explicitly opted into `auto_tmux_session`.
pub fn build_tmux_attach_command(session_name: &str) -> String {
    let quoted = posix_single_quote(session_name);
    format!("tmux attach -t {quoted} || tmux new -s {quoted}\n")
}

/// Builds a POSIX-safe `tmux -CC` control-mode attach command terminated with `\n`.
///
/// Used when a **Host** opts into native `tmux` Tab/Pane mapping; re-attaches the same session on
/// reconnect without disturbing the remote `tmux` server.
pub fn build_tmux_control_attach_command(session_name: &str) -> String {
    let quoted = posix_single_quote(session_name);
    format!("tmux -CC attach -t {quoted} || tmux -CC new -s {quoted}\n")
}

/// Builds a POSIX-safe initial shell command combining optional workspace preset `initial_dir`,
/// optional `auto_tmux_session`, and `tmux -CC` control-mode opt-in.
/// Rejects control characters (`\0`, `\r`, `\n`) in `initial_dir` and session names.
pub fn build_initial_shell_command_with_tmux_control(
    initial_dir: Option<&str>,
    auto_tmux_session: Option<&str>,
    tmux_control_mode: bool,
) -> Option<String> {
    let clean_dir = initial_dir
        .map(str::trim)
        .filter(|d| !d.is_empty() && !d.chars().any(|c| c.is_control()));
    let clean_tmux = auto_tmux_session
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control()));
    if tmux_control_mode {
        let session = clean_tmux.unwrap_or(DEFAULT_TMUX_CONTROL_SESSION);
        let qsession = posix_single_quote(session);
        return Some(match clean_dir {
            Some(dir) => {
                let qdir = posix_single_quote(dir);
                format!(
                    "cd -- {qdir} && (tmux -CC attach -t {qsession} || tmux -CC new -s {qsession} -c {qdir})\n"
                )
            }
            None => build_tmux_control_attach_command(session),
        });
    }
    match (clean_dir, clean_tmux) {
        (Some(dir), Some(tmux)) => {
            let qdir = posix_single_quote(dir);
            let qtmux = posix_single_quote(tmux);
            Some(format!(
                "cd -- {qdir} && (tmux attach -t {qtmux} || tmux new -s {qtmux} -c {qdir})\n"
            ))
        }
        (Some(dir), None) => {
            let qdir = posix_single_quote(dir);
            Some(format!("cd -- {qdir}\n"))
        }
        (None, Some(tmux)) => Some(build_tmux_attach_command(tmux)),
        (None, None) => None,
    }
}

/// Builds a POSIX-safe initial shell command combining optional workspace preset `initial_dir`
/// and optional `auto_tmux_session` (`cd -- <dir>` and/or `tmux attach || tmux new`).
/// Rejects control characters (`\0`, `\r`, `\n`) in `initial_dir`.
pub fn build_initial_shell_command(
    initial_dir: Option<&str>,
    auto_tmux_session: Option<&str>,
) -> Option<String> {
    build_initial_shell_command_with_tmux_control(initial_dir, auto_tmux_session, false)
}

fn posix_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Internal notification sent by `VardClientHandler` when `russh` terminates a **Transport
/// Session** (KeepAlive timeout, remote disconnect, or underlying TCP EOF/reset).
#[derive(Clone, Debug)]
pub(crate) struct DisconnectNotice {
    pub(crate) reason: String,
    pub(crate) is_keepalive_timeout: bool,
}

impl DisconnectNotice {
    pub(crate) fn transport_closed() -> Self {
        Self {
            reason: "SSH transport session closed unexpectedly".to_owned(),
            is_keepalive_timeout: false,
        }
    }
}
