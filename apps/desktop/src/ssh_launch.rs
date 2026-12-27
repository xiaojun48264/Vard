//! Real SSH session launch configuration and CLI/environment parser for Milestone 1.
//!
//! Performs zero file or network I/O on the UI thread: private key files and `known_hosts` are
//! loaded exclusively on `ssh-core`'s background Tokio domain.

use std::path::PathBuf;

use app_kernel::{Environment, HostId};
use ssh_core::{AgentConnector, SshAuthMethod, SshConnectConfig};

/// Launch specification for opening a real `russh` SSH2 PTY Pane in `apps/desktop`.
#[derive(Clone, Debug)]
pub struct SshLaunchConfig {
    pub host_label: String,
    pub environment: Environment,
    pub connect: SshConnectConfig,
}

impl SshLaunchConfig {
    /// Parses optional SSH connection arguments from CLI flags (`--ssh user@host[:port]`,
    /// `--identity <path>`, `--password-env <VAR>`, `--agent`, `--keyboard-interactive`,
    /// `--known-hosts <path>`, `--env dev|staging|prod`) or `VARD_SSH_HOST`.
    pub fn from_env_and_args() -> Option<Self> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        Self::parse_from(&args, |var| std::env::var(var).ok())
    }

    pub fn parse_from<F>(args: &[String], get_env: F) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut host_spec: Option<String> = None;
        let mut identity: Option<PathBuf> = None;
        let mut password_env: Option<String> = None;
        let mut use_agent = false;
        let mut use_ki = false;
        let mut known_hosts: Option<PathBuf> = None;
        let mut environment = Environment::Dev;
        let mut auto_tmux_session: Option<String> = None;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--ssh" if i + 1 < args.len() => {
                    host_spec = Some(args[i + 1].clone());
                    i += 2;
                }
                "--identity" | "-i" if i + 1 < args.len() => {
                    identity = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                }
                "--password-env" if i + 1 < args.len() => {
                    password_env = Some(args[i + 1].clone());
                    i += 2;
                }
                "--agent" => {
                    use_agent = true;
                    i += 1;
                }
                "--keyboard-interactive" => {
                    use_ki = true;
                    i += 1;
                }
                "--known-hosts" if i + 1 < args.len() => {
                    known_hosts = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                }
                "--env" if i + 1 < args.len() => {
                    environment = parse_environment(&args[i + 1]);
                    i += 2;
                }
                "--tmux-session" if i + 1 < args.len() => {
                    let name = args[i + 1].trim();
                    if !name.is_empty() {
                        auto_tmux_session = Some(name.to_owned());
                    }
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
        }

        let host_spec = host_spec.or_else(|| get_env("VARD_SSH_HOST"))?;
        let (user, host, port) = parse_host_spec(&host_spec)?;
        let host_label = if port == 22 {
            format!("{user}@{host}")
        } else {
            format!("{user}@{host}:{port}")
        };

        let auth = if let Some(path) = identity {
            SshAuthMethod::PrivateKeyFile {
                path,
                passphrase: None,
                certificate_path: None,
            }
        } else if let Some(env_name) = password_env {
            let pw = get_env(&env_name).unwrap_or_default();
            SshAuthMethod::Password(pw)
        } else if use_ki {
            SshAuthMethod::KeyboardInteractive
        } else if use_agent {
            SshAuthMethod::Agent(AgentConnector::System)
        } else if let Some(pw) = get_env("VARD_SSH_PASSWORD") {
            SshAuthMethod::Password(pw)
        } else {
            SshAuthMethod::Agent(AgentConnector::System)
        };

        let mut connect = SshConnectConfig::new(HostId(1), host, port, user, auth);
        connect.known_hosts_path = known_hosts;
        connect.auto_tmux_session = auto_tmux_session;

        Some(Self {
            host_label,
            environment,
            connect,
        })
    }
}

fn parse_environment(raw: &str) -> Environment {
    match raw.trim().to_ascii_lowercase().as_str() {
        "prod" | "production" => Environment::Prod,
        "staging" => Environment::Staging,
        _ => Environment::Dev,
    }
}

fn parse_host_spec(host_spec: &str) -> Option<(String, String, u16)> {
    let trimmed = host_spec.trim();
    let (user, host_port) = trimmed.split_once('@')?;
    if user.is_empty() || host_port.is_empty() {
        return None;
    }

    // Handle bracketed IPv6 `[::1]:2222` or `host:port` or plain `host`.
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok()?,
            None if after.is_empty() => 22,
            None => return None,
        };
        (h.to_owned(), port)
    } else if let Some((h, p)) = host_port.rsplit_once(':')
        && !h.contains(':')
    {
        (h.to_owned(), p.parse::<u16>().ok()?)
    } else {
        (host_port.to_owned(), 22)
    };

    if host.is_empty() {
        return None;
    }
    Some((user.to_owned(), host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_ssh_host_port_identity_and_environment() {
        let args: Vec<String> = [
            "--ssh",
            "ops@10.0.0.5:2222",
            "--identity",
            "/tmp/id_ed25519",
            "--env",
            "prod",
            "--tmux-session",
            "ops-main",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let cfg = SshLaunchConfig::parse_from(&args, |_| None).expect("parsed launch config");
        assert_eq!(cfg.host_label, "ops@10.0.0.5:2222");
        assert_eq!(cfg.environment, Environment::Prod);
        assert_eq!(cfg.connect.user, "ops");
        assert_eq!(cfg.connect.host, "10.0.0.5");
        assert_eq!(cfg.connect.port, 2222);
        assert_eq!(cfg.connect.auto_tmux_session.as_deref(), Some("ops-main"));
        assert!(matches!(
            cfg.connect.auth,
            SshAuthMethod::PrivateKeyFile { .. }
        ));

        let env_cfg = SshLaunchConfig::parse_from(&[], |var| {
            (var == "VARD_SSH_HOST").then(|| "dev@host.internal".to_owned())
        })
        .expect("parsed VARD_SSH_HOST config");
        assert_eq!(env_cfg.host_label, "dev@host.internal");
        assert_eq!(env_cfg.connect.port, 22);
    }
}
