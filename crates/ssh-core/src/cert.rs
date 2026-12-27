//! OpenSSH short-lived user certificate (`*-cert.pub`) parsing, auto-discovery, and validity
//! evaluation (`ssh-key 0.7.1` / `russh`).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use app_kernel::{SshCertSummary, SshCertValidity};
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::{Certificate, PublicKey};

use crate::error::SshError;
use crate::known_hosts::pubkey_fingerprint;

/// Threshold under which a valid OpenSSH user certificate is flagged as [`SshCertValidity::ExpiringSoon`] (24 hours).
pub const CERT_EXPIRING_SOON_THRESHOLD_SECS: u64 = 24 * 3600;

/// Parsed metadata and evaluated validity state for an OpenSSH user certificate (`*-cert.pub`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshCertificateInfo {
    pub path: Option<PathBuf>,
    pub key_id: String,
    pub serial: u64,
    pub principals: Vec<String>,
    pub valid_after_epoch_secs: u64,
    pub valid_before_epoch_secs: u64,
    pub ca_fingerprint: String,
    pub validity: SshCertValidity,
}

impl SshCertificateInfo {
    /// Converts into a read-only `app-kernel` UI projection.
    pub fn to_summary(&self) -> SshCertSummary {
        SshCertSummary {
            path: self
                .path
                .as_deref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            key_id: self.key_id.clone(),
            serial: self.serial,
            principals: self.principals.clone(),
            valid_after_epoch_secs: self.valid_after_epoch_secs,
            valid_before_epoch_secs: self.valid_before_epoch_secs,
            ca_fingerprint: self.ca_fingerprint.clone(),
            validity: self.validity,
        }
    }
}

/// Returns the current UNIX timestamp in seconds.
pub fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Evaluates an OpenSSH certificate's `[valid_after, valid_before)` window against `now_epoch_secs`.
pub fn evaluate_cert_validity(
    valid_after_epoch_secs: u64,
    valid_before_epoch_secs: u64,
    now_epoch_secs: u64,
) -> SshCertValidity {
    if now_epoch_secs < valid_after_epoch_secs {
        return SshCertValidity::NotYetValid {
            starts_in_secs: valid_after_epoch_secs.saturating_sub(now_epoch_secs),
        };
    }
    if valid_before_epoch_secs != u64::MAX && now_epoch_secs >= valid_before_epoch_secs {
        return SshCertValidity::Expired {
            expired_ago_secs: now_epoch_secs.saturating_sub(valid_before_epoch_secs),
        };
    }
    let remaining_secs = if valid_before_epoch_secs == u64::MAX {
        u64::MAX
    } else {
        valid_before_epoch_secs.saturating_sub(now_epoch_secs)
    };
    if remaining_secs < CERT_EXPIRING_SOON_THRESHOLD_SECS {
        SshCertValidity::ExpiringSoon { remaining_secs }
    } else {
        SshCertValidity::Valid { remaining_secs }
    }
}

/// Parses an OpenSSH `*-cert.pub` user certificate string and extracts structured metadata.
pub fn parse_openssh_user_certificate(
    raw: &str,
    now_epoch_secs: u64,
) -> Result<(Certificate, SshCertificateInfo), SshError> {
    let line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| SshError::AuthenticationFailed("SSH 证书文件内容为空".to_owned()))?;

    let cert = Certificate::from_openssh(line).map_err(|err| {
        SshError::AuthenticationFailed(format!("无法解析 OpenSSH 证书文件：{err}"))
    })?;

    let info = inspect_user_certificate(&cert, now_epoch_secs)?;
    Ok((cert, info))
}

pub(crate) fn inspect_user_certificate(
    cert: &Certificate,
    now_epoch_secs: u64,
) -> Result<SshCertificateInfo, SshError> {
    if cert.cert_type() != CertType::User {
        return Err(SshError::AuthenticationFailed(
            "所选证书不是 OpenSSH 用户证书（User Certificate）".to_owned(),
        ));
    }

    // Verify the embedded signature. CA trust and principal policy belong to the SSH server.
    cert.verify_signature().map_err(|_| {
        SshError::AuthenticationFailed("SSH 用户证书签名无效，请重新签发证书".to_owned())
    })?;
    let ca_pubkey = PublicKey::new(cert.signature_key().clone(), "");
    let ca_fingerprint = pubkey_fingerprint(&ca_pubkey);
    let valid_after = cert.valid_after();
    let valid_before = cert.valid_before();
    let validity = evaluate_cert_validity(valid_after, valid_before, now_epoch_secs);

    let info = SshCertificateInfo {
        path: None,
        key_id: cert.key_id().to_owned(),
        serial: cert.serial(),
        principals: cert.valid_principals().to_vec(),
        valid_after_epoch_secs: valid_after,
        valid_before_epoch_secs: valid_before,
        ca_fingerprint,
        validity,
    };
    Ok(info)
}

/// Loads and parses an OpenSSH user certificate from `path` (must be called off the UI thread).
pub fn load_openssh_user_certificate(
    path: &Path,
    now_epoch_secs: u64,
) -> Result<(Certificate, SshCertificateInfo), SshError> {
    if !path.is_file() {
        return Err(SshError::AuthenticationFailed(format!(
            "找不到 SSH 证书文件 `{}`，请检查证书路径",
            path.display()
        )));
    }
    // Preview also inspects user-selected and imported paths. Bound the read if a path
    // points to a different file or grows while the worker is reading it.
    const MAX_CERT_BYTES: u64 = 1024 * 1024;
    let mut raw = zeroize::Zeroizing::new(String::new());
    let read = fs::File::open(path)
        .and_then(|file| file.take(MAX_CERT_BYTES + 1).read_to_string(&mut raw))
        .map_err(|err| {
            SshError::AuthenticationFailed(format!(
                "无法读取 SSH 证书文件 `{}`：{err}",
                path.display()
            ))
        })?;
    if read as u64 > MAX_CERT_BYTES {
        return Err(SshError::AuthenticationFailed(
            "SSH 证书文件超过 1 MiB，请检查所选文件".to_owned(),
        ));
    }
    let (cert, mut info) = parse_openssh_user_certificate(&raw, now_epoch_secs)?;
    info.path = Some(path.to_path_buf());
    Ok((cert, info))
}

/// Computes the OpenSSH sibling certificate path `<identity_stem>-cert.pub`.
///
/// Examples:
/// - `~/.ssh/id_ed25519` -> `~/.ssh/id_ed25519-cert.pub`
/// - `~/.ssh/id_ed25519.pub` -> `~/.ssh/id_ed25519-cert.pub`
pub fn discover_sibling_cert_path(identity_path: &Path) -> PathBuf {
    let base = if identity_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("pub"))
    {
        identity_path.with_extension("")
    } else {
        identity_path.to_path_buf()
    };
    let mut os = base.into_os_string();
    os.push("-cert.pub");
    PathBuf::from(os)
}

/// Resolves the certificate path to use for an identity file:
/// - Explicit `explicit_cert` takes precedence (returned even if missing so connection surfaces a
///   clear missing-file diagnostic).
/// - Otherwise auto-discovers `<identity_path>-cert.pub` when that sibling file exists on disk.
pub fn resolve_certificate_path(
    explicit_cert: Option<&Path>,
    identity_path: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(explicit) = explicit_cert.filter(|p| !p.as_os_str().is_empty()) {
        return Some(explicit.to_path_buf());
    }
    let id = identity_path.filter(|p| !p.as_os_str().is_empty())?;
    let sibling = discover_sibling_cert_path(id);
    sibling.is_file().then_some(sibling)
}

/// Best-effort off-UI-thread inspection of a host or key's OpenSSH user certificate for UI badges.
pub fn inspect_certificate_for_identity(
    explicit_cert: Option<&Path>,
    identity_path: Option<&Path>,
    now_epoch_secs: u64,
) -> Option<SshCertificateInfo> {
    let cert_path = resolve_certificate_path(explicit_cert, identity_path)?;
    load_openssh_user_certificate(&cert_path, now_epoch_secs)
        .ok()
        .map(|(_, info)| info)
}

/// Validates that a user certificate is currently within its validity window, returning an
/// actionable diagnostic when expired or not yet valid.
pub fn ensure_certificate_currently_valid(info: &SshCertificateInfo) -> Result<(), SshError> {
    let id_hint = if info.key_id.is_empty() {
        info.path
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "用户证书".to_owned())
    } else {
        info.key_id.clone()
    };
    match info.validity {
        SshCertValidity::Valid { .. } | SshCertValidity::ExpiringSoon { .. } => Ok(()),
        SshCertValidity::Expired { expired_ago_secs } => {
            let ago = format_elapsed_zh(expired_ago_secs);
            Err(SshError::AuthenticationFailed(format!(
                "SSH 用户证书（{id_hint}）已于 {ago}前过期，请申请新证书后再连接"
            )))
        }
        SshCertValidity::NotYetValid { starts_in_secs } => {
            let starts_in = format_elapsed_zh(starts_in_secs);
            Err(SshError::AuthenticationFailed(format!(
                "SSH 用户证书（{id_hint}）尚未生效（将于 {starts_in}后生效），请检查本机时钟或证书有效期"
            )))
        }
    }
}

fn format_elapsed_zh(secs: u64) -> String {
    if secs >= 86_400 {
        format!("{} 天", secs / 86_400)
    } else if secs >= 3_600 {
        format!("{} 小时", secs / 3_600)
    } else if secs >= 60 {
        format!("{} 分钟", secs / 60)
    } else {
        format!("{} 秒", secs.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::certificate::Builder as CertBuilder;
    use russh::keys::{Algorithm, PrivateKey};

    fn make_signed_user_cert(
        valid_after: u64,
        valid_before: u64,
        principals: &[&str],
    ) -> (PrivateKey, PrivateKey, String) {
        let ca_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("ca key");
        let user_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("user key");
        let mut builder = CertBuilder::new_with_random_nonce(
            &mut rand::rng(),
            user_key.public_key(),
            valid_after,
            valid_before,
        )
        .expect("cert builder");
        builder.serial(42).expect("serial");
        builder.key_id("ops-alice-2026").expect("key_id");
        builder.cert_type(CertType::User).expect("cert_type");
        for p in principals {
            builder.valid_principal(*p).expect("principal");
        }
        let cert = builder.sign(&ca_key).expect("sign cert");
        let openssh = cert.to_openssh().expect("to_openssh");
        (ca_key, user_key, openssh)
    }

    #[test]
    fn evaluates_valid_expiring_soon_not_yet_valid_and_expired_windows() {
        assert_eq!(
            evaluate_cert_validity(1_000, 1_000 + 48 * 3600, 1_000),
            SshCertValidity::Valid {
                remaining_secs: 48 * 3600
            }
        );
        assert_eq!(
            evaluate_cert_validity(1_000, 1_000 + 6 * 3600, 1_000),
            SshCertValidity::ExpiringSoon {
                remaining_secs: 6 * 3600
            }
        );
        assert_eq!(
            evaluate_cert_validity(5_000, 9_000, 4_500),
            SshCertValidity::NotYetValid {
                starts_in_secs: 500
            }
        );
        assert_eq!(
            evaluate_cert_validity(1_000, 2_000, 2_120),
            SshCertValidity::Expired {
                expired_ago_secs: 120
            }
        );
    }

    #[test]
    fn parses_signed_openssh_user_certificate_metadata_and_ca_fingerprint() {
        let (ca_key, _user_key, raw) =
            make_signed_user_cert(1_000, 1_000 + 12 * 3600, &["alice", "ops"]);
        let (cert, info) = parse_openssh_user_certificate(&raw, 1_000 + 3600).expect("parse cert");

        assert_eq!(cert.cert_type(), CertType::User);
        assert_eq!(info.key_id, "ops-alice-2026");
        assert_eq!(info.serial, 42);
        assert_eq!(info.principals, vec!["alice", "ops"]);
        assert_eq!(info.valid_after_epoch_secs, 1_000);
        assert_eq!(info.valid_before_epoch_secs, 1_000 + 12 * 3600);
        assert_eq!(info.ca_fingerprint, pubkey_fingerprint(ca_key.public_key()));
        assert_eq!(
            info.validity,
            SshCertValidity::ExpiringSoon {
                remaining_secs: 11 * 3600
            }
        );
        assert!(ensure_certificate_currently_valid(&info).is_ok());

        let (_, expired_info) =
            parse_openssh_user_certificate(&raw, 1_000 + 13 * 3600).expect("parse expired");
        let err = ensure_certificate_currently_valid(&expired_info).unwrap_err();
        assert!(
            err.to_string().contains("过期") && err.to_string().contains("ops-alice-2026"),
            "unexpected expired diagnostic: {err}"
        );
    }

    #[test]
    fn discovers_sibling_cert_pub_path_for_private_and_pub_paths() {
        assert_eq!(
            discover_sibling_cert_path(Path::new("/home/ops/.ssh/id_ed25519")),
            PathBuf::from("/home/ops/.ssh/id_ed25519-cert.pub")
        );
        assert_eq!(
            discover_sibling_cert_path(Path::new("/home/ops/.ssh/id_ed25519.pub")),
            PathBuf::from("/home/ops/.ssh/id_ed25519-cert.pub")
        );
    }
}
