//! First-class SSH key lifecycle management: Ed25519 OpenSSH keypair generation with atomic
//! `0600`/`0644` persistence, local key inspection (`~/.ssh/*.pub` + Vault-referenced paths),
//! and safe idempotent `ssh-copy-id` deployment over a multiplexed **Transport Session**.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use russh::ChannelMsg;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use zeroize::Zeroize;

use crate::cert::{SshCertificateInfo, current_epoch_secs, inspect_certificate_for_identity};
use crate::error::SshError;
use crate::known_hosts::pubkey_fingerprint;
use crate::pool::PooledTransportHandle;

const MAX_DEPLOY_OUTPUT_BYTES: usize = 16 * 1024;
const DEPLOY_KEY_TIMEOUT: Duration = Duration::from_secs(15);

static KEYGEN_TEMP_SUFFIX: AtomicU64 = AtomicU64::new(1);

/// Metadata for a local SSH public/private key discovered under `~/.ssh/` or referenced by Vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSshKeyInfo {
    /// Display name (typically the private key filename, e.g. `id_ed25519`).
    pub name: String,
    /// Path to the corresponding private key if present on disk.
    pub private_key_path: Option<PathBuf>,
    /// Path to the `.pub` OpenSSH public key file.
    pub public_key_path: PathBuf,
    /// Key algorithm identifier (e.g. `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`).
    pub algorithm: String,
    /// Canonical OpenSSH SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint: String,
    /// Optional key comment embedded in the OpenSSH public key.
    pub comment: Option<String>,
    /// Canonical single-line OpenSSH public key string ready for clipboard copy or `ssh-copy-id`.
    pub public_key_openssh: String,
    /// Optional sibling OpenSSH user certificate (`<key>-cert.pub`) discovered alongside this key.
    pub certificate: Option<SshCertificateInfo>,
}

/// Outcome of deploying a public key to a remote **Host**'s `~/.ssh/authorized_keys`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeployKeyOutcome {
    /// Key was appended to `~/.ssh/authorized_keys`.
    Added,
    /// Key was already authorized on the remote **Host** (idempotent no-op).
    AlreadyPresent,
}

/// Resolves the default user `~/.ssh` directory without touching `~/.ssh/config`.
pub fn default_ssh_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(home.join(".ssh"))
}

/// Validates and normalizes a key filename for creation under `~/.ssh/`.
///
/// Rejects empty names, path traversal (`..`, `/`, `\`), drive prefixes (`:`), and control
/// characters. Strips a trailing `.pub` suffix if provided so we never generate `name.pub.pub`.
pub fn validate_key_filename(raw: &str) -> Result<String, SshError> {
    let trimmed = raw.trim();
    let base = trimmed.strip_suffix(".pub").unwrap_or(trimmed).trim();
    if base.is_empty() {
        return Err(SshError::KeyManagement("密钥文件名不能为空".to_owned()));
    }
    if base == "." || base == ".." || base.contains("..") {
        return Err(SshError::KeyManagement(
            "密钥文件名不能包含路径跳转 (..)".to_owned(),
        ));
    }
    if base.len() > 128 {
        return Err(SshError::KeyManagement(
            "密钥文件名长度不能超过 128 个字符".to_owned(),
        ));
    }
    if base
        .chars()
        .any(|c| matches!(c, '/' | '\\' | ':' | '\0') || c.is_control() || c.is_whitespace())
    {
        return Err(SshError::KeyManagement(
            "密钥文件名只能包含单级安全字符，不能包含空格或路径分隔符".to_owned(),
        ));
    }
    Ok(base.to_owned())
}

/// Validates and canonicalizes a single-line OpenSSH public key string.
pub fn validate_openssh_public_key(public_key_openssh: &str) -> Result<String, SshError> {
    let trimmed = public_key_openssh.trim();
    if trimmed.is_empty() {
        return Err(SshError::KeyManagement("公钥内容不能为空".to_owned()));
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | '\0') || c.is_control())
    {
        return Err(SshError::KeyManagement(
            "公钥必须为单行 OpenSSH 格式，不能包含换行或控制字符".to_owned(),
        ));
    }
    let parsed = PublicKey::from_openssh(trimmed)
        .map_err(|err| SshError::KeyManagement(format!("无效的 OpenSSH 公钥: {err}")))?;
    let canonical = parsed
        .to_openssh()
        .map_err(|err| SshError::KeyManagement(format!("无法编码 OpenSSH 公钥: {err}")))?;
    Ok(canonical)
}

/// Generates a new Ed25519 OpenSSH keypair inside `ssh_dir` using atomic temp-file + rename
/// writes (`0600` private key, `0644` `.pub` public key on Unix).
///
/// Refuses to overwrite any existing private or `.pub` key file.
pub fn generate_ed25519_keypair(
    ssh_dir: &Path,
    filename: &str,
    comment: Option<&str>,
    passphrase: Option<&str>,
) -> Result<LocalSshKeyInfo, SshError> {
    let safe_name = validate_key_filename(filename)?;
    let clean_comment = comment
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.replace(['\r', '\n'], " "));

    ensure_ssh_dir(ssh_dir)?;

    let private_path = ssh_dir.join(&safe_name);
    let public_path = ssh_dir.join(format!("{safe_name}.pub"));
    if private_path.exists() || public_path.exists() {
        return Err(SshError::KeyManagement(format!(
            "密钥文件 `{safe_name}` 已存在，为避免覆盖现有密钥，请更换文件名"
        )));
    }

    let mut private_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|err| SshError::KeyManagement(format!("生成 Ed25519 密钥失败: {err}")))?;
    if let Some(ref c) = clean_comment {
        private_key.set_comment(c.clone());
    }

    let pubkey = private_key.public_key().clone();
    let public_key_openssh = pubkey
        .to_openssh()
        .map_err(|err| SshError::KeyManagement(format!("编码公钥失败: {err}")))?;
    let fingerprint = pubkey_fingerprint(&pubkey);
    let algorithm = pubkey.algorithm().to_string();

    if let Some(pass) = passphrase.filter(|p| !p.is_empty()) {
        private_key = private_key
            .encrypt(&mut rand::rng(), pass)
            .map_err(|err| SshError::KeyManagement(format!("使用口令加密私钥失败: {err}")))?;
    }

    let mut private_openssh = private_key
        .to_openssh(LineEnding::LF)
        .map_err(|err| SshError::KeyManagement(format!("编码私钥失败: {err}")))?
        .to_string();
    let mut public_file_bytes = public_key_openssh.clone();
    public_file_bytes.push('\n');

    let write_res = atomic_write_with_mode(&private_path, private_openssh.as_bytes(), 0o600);
    private_openssh.zeroize();
    write_res?;

    if let Err(err) = atomic_write_with_mode(&public_path, public_file_bytes.as_bytes(), 0o644) {
        let _ = fs::remove_file(&private_path);
        return Err(err.into());
    }

    Ok(LocalSshKeyInfo {
        name: safe_name,
        private_key_path: Some(private_path),
        public_key_path: public_path,
        algorithm,
        fingerprint,
        comment: clean_comment,
        public_key_openssh,
        certificate: None,
    })
}

/// Inspects local SSH public keys under `ssh_dir` (`*.pub`) plus any additional Vault-referenced
/// identity file paths (deduplicated and sorted deterministically by name).
pub fn list_local_ssh_keys(
    ssh_dir: &Path,
    extra_identity_paths: &[PathBuf],
) -> Vec<LocalSshKeyInfo> {
    let mut candidate_pub_paths: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    if let Ok(read_dir) = fs::read_dir(ssh_dir) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("pub"))
            {
                let key = normalize_dedup_path(&path);
                if seen.insert(key) {
                    candidate_pub_paths.push(path);
                }
            }
        }
    }

    for extra in extra_identity_paths {
        let pub_path = resolve_pub_path_for_identity(extra);
        if pub_path.is_file() {
            let key = normalize_dedup_path(&pub_path);
            if seen.insert(key) {
                candidate_pub_paths.push(pub_path);
            }
        }
    }

    let mut keys: Vec<LocalSshKeyInfo> = candidate_pub_paths
        .into_iter()
        .filter_map(|pub_path| parse_local_public_key_file(&pub_path))
        .collect();

    keys.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.public_key_path.cmp(&b.public_key_path))
    });
    keys
}

/// Deploys `public_key_openssh` onto a remote **Host** over an authenticated multiplexed
/// [`PooledTransportHandle`] (`ssh-copy-id` equivalent).
///
/// - Creates `~/.ssh` with `0700` permissions and `~/.ssh/authorized_keys` with `0600`.
/// - Passes the validated OpenSSH public key strictly over channel stdin (zero shell quoting
///   injection risk).
/// - Deduplicates by `<algorithm> <base64_blob>` so repeated deployments are idempotent.
pub async fn deploy_public_key_over_transport(
    transport: &PooledTransportHandle,
    public_key_openssh: &str,
) -> Result<DeployKeyOutcome, SshError> {
    let canonical_key = validate_openssh_public_key(public_key_openssh)?;
    let mut channel = transport.open_session_channel().await?;

    let remote_script = concat!(
        "umask 077 && ",
        "mkdir -p \"$HOME/.ssh\" && chmod 700 \"$HOME/.ssh\" && ",
        "touch \"$HOME/.ssh/authorized_keys\" && chmod 600 \"$HOME/.ssh/authorized_keys\" && ",
        "IFS= read -r key && set -- $key && key_body=\"$1 $2\" && ",
        "if grep -Fq -- \"$key_body\" \"$HOME/.ssh/authorized_keys\"; then ",
        "printf 'VARD_KEY_ALREADY_PRESENT\\n'; ",
        "else printf '%s\\n' \"$key\" >> \"$HOME/.ssh/authorized_keys\" && ",
        "printf 'VARD_KEY_ADDED\\n'; fi"
    );

    channel.exec(true, remote_script).await?;
    let mut stdin_payload = canonical_key.into_bytes();
    stdin_payload.push(b'\n');
    channel.data(&stdin_payload[..]).await?;
    channel.eof().await?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status: Option<u32> = None;

    let collect_result = tokio::time::timeout(DEPLOY_KEY_TIMEOUT, async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    let remaining = MAX_DEPLOY_OUTPUT_BYTES.saturating_sub(stdout.len());
                    if remaining > 0 {
                        let slice = &data[..data.len().min(remaining)];
                        stdout.extend_from_slice(slice);
                    }
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    let remaining = MAX_DEPLOY_OUTPUT_BYTES.saturating_sub(stderr.len());
                    if remaining > 0 {
                        let slice = &data[..data.len().min(remaining)];
                        stderr.extend_from_slice(slice);
                    }
                }
                ChannelMsg::ExitStatus {
                    exit_status: status,
                } => {
                    exit_status = Some(status);
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
    })
    .await;

    let _ = channel.close().await;

    if collect_result.is_err() {
        return Err(SshError::KeyManagement(
            "部署公钥超时，远端未在 15 秒内完成响应".to_owned(),
        ));
    }

    let stdout_str = String::from_utf8_lossy(&stdout);
    let stderr_str = String::from_utf8_lossy(&stderr).trim().to_owned();

    if exit_status.unwrap_or(0) != 0 {
        let detail = if stderr_str.is_empty() {
            format!("远端退出码 {}", exit_status.unwrap_or(1))
        } else {
            stderr_str
        };
        return Err(SshError::KeyManagement(format!(
            "远端写入公钥失败: {detail}"
        )));
    }

    if stdout_str.contains("VARD_KEY_ALREADY_PRESENT") {
        Ok(DeployKeyOutcome::AlreadyPresent)
    } else if stdout_str.contains("VARD_KEY_ADDED") {
        Ok(DeployKeyOutcome::Added)
    } else {
        let detail = if !stderr_str.is_empty() {
            stderr_str
        } else {
            stdout_str.trim().to_owned()
        };
        Err(SshError::KeyManagement(format!(
            "无法确认公钥部署结果: {}",
            if detail.is_empty() {
                "远端未返回状态标记"
            } else {
                &detail
            }
        )))
    }
}

fn parse_local_public_key_file(pub_path: &Path) -> Option<LocalSshKeyInfo> {
    if pub_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with("-cert.pub"))
    {
        return None;
    }
    let raw = fs::read_to_string(pub_path).ok()?;
    let line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?;
    let pubkey = PublicKey::from_openssh(line).ok()?;
    let public_key_openssh = pubkey.to_openssh().ok()?;
    let fingerprint = pubkey_fingerprint(&pubkey);
    let algorithm = pubkey.algorithm().to_string();
    let comment = {
        let raw = pubkey.comment().to_string();
        let c = raw.trim();
        if c.is_empty() {
            None
        } else {
            Some(c.to_owned())
        }
    };

    let candidate_private = pub_path.with_extension("");
    let private_key_path = candidate_private.is_file().then_some(candidate_private);
    let name = pub_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| pub_path.to_string_lossy().into_owned());

    let certificate = inspect_certificate_for_identity(None, Some(pub_path), current_epoch_secs());

    Some(LocalSshKeyInfo {
        name,
        private_key_path,
        public_key_path: pub_path.to_path_buf(),
        algorithm,
        fingerprint,
        comment,
        public_key_openssh,
        certificate,
    })
}

fn resolve_pub_path_for_identity(identity_path: &Path) -> PathBuf {
    if identity_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("pub"))
    {
        identity_path.to_path_buf()
    } else {
        let mut os = identity_path.as_os_str().to_os_string();
        os.push(".pub");
        PathBuf::from(os)
    }
}

fn normalize_dedup_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn ensure_ssh_dir(ssh_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(ssh_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(ssh_dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write_with_mode(path: &Path, bytes: &[u8], _mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ssh_key");
    let suffix = KEYGEN_TEMP_SUFFIX.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.vard-tmp-{}-{suffix}",
        std::process::id()
    ));

    {
        let mut tmp = File::create(&tmp_path)?;
        tmp.write_all(bytes)?;
        tmp.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(_mode))?;
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}
