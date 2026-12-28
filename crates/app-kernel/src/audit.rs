//! Closed audit schema. Commands, paths, fingerprints, key material and free-form
//! descriptions never cross the queue boundary. Historical rows are re-sanitized.
use crate::Environment;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    DangerBlocked,
    DangerCancelled,
    DangerOverride,
    SftpUpload,
    SftpOverwrite,
    SftpDelete,
    TunnelStarted,
    TunnelStopped,
    KnownHostApproved,
    KnownHostOverride,
    AgentForwardApproved,
    AgentForwardRejected,
    FleetBatchRun,
}

impl AuditKind {
    pub const ALL: [Self; 13] = [
        Self::DangerBlocked,
        Self::DangerCancelled,
        Self::DangerOverride,
        Self::SftpUpload,
        Self::SftpOverwrite,
        Self::SftpDelete,
        Self::TunnelStarted,
        Self::TunnelStopped,
        Self::KnownHostApproved,
        Self::KnownHostOverride,
        Self::AgentForwardApproved,
        Self::AgentForwardRejected,
        Self::FleetBatchRun,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::DangerBlocked => "高危拦截",
            Self::DangerCancelled => "高危取消",
            Self::DangerOverride => "高危放行",
            Self::SftpUpload => "SFTP 上传",
            Self::SftpOverwrite => "SFTP 覆盖",
            Self::SftpDelete => "SFTP 删除",
            Self::TunnelStarted => "隧道启动",
            Self::TunnelStopped => "隧道停止",
            Self::KnownHostApproved => "信任密钥",
            Self::KnownHostOverride => "替换密钥",
            Self::AgentForwardApproved => "代理签名允许",
            Self::AgentForwardRejected => "代理签名拒绝",
            Self::FleetBatchRun => "批量执行",
        }
    }

    pub fn summary(self) -> &'static str {
        match self {
            Self::DangerBlocked => "高危操作已拦截",
            Self::DangerCancelled => "高危操作已取消",
            Self::DangerOverride => "高危操作已确认放行",
            Self::SftpUpload => "SFTP 文件已上传",
            Self::SftpOverwrite => "SFTP 文件已覆盖",
            Self::SftpDelete => "SFTP 文件或目录已删除",
            Self::TunnelStarted => "隧道已启动",
            Self::TunnelStopped => "隧道已停止",
            Self::KnownHostApproved => "已信任主机密钥",
            Self::KnownHostOverride => "已确认替换主机密钥",
            Self::AgentForwardApproved => "已允许远端使用本机 SSH Agent 签名",
            Self::AgentForwardRejected => "已拒绝远端 SSH Agent 签名请求",
            Self::FleetBatchRun => "Fleet 批量执行已记录",
        }
    }
}

// Keep ordinary aliases, including Chinese names, but reject credential-shaped
// values, OTPs, bearer/API tokens, private keys, control characters and spreadsheet formulas.
fn safe_alias(alias: &str) -> String {
    let alias = alias.trim();
    if alias.is_empty()
        || alias.len() > 128
        || alias.starts_with(['-', '+', '=', '@', '#'])
        || !alias
            .chars()
            .all(|c| c.is_alphanumeric() || "._- #".contains(c))
    {
        return "[已隐藏]".to_owned();
    }
    let lower = alias.to_ascii_lowercase();
    const REDACT_KEYWORDS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "bearer",
        "authorization",
        "totp",
        "otp",
        "apikey",
        "api_key",
        "api-key",
        "access_key",
        "secret_key",
        "credential",
        "private key",
        "private_key",
        "begin openssh",
        "begin rsa",
        "begin private",
        "ghp_",
        "gho_",
        "sk-",
        "akia",
        "密码",
        "口令",
        "私钥",
        "令牌",
        "验证码",
    ];
    if REDACT_KEYWORDS.iter().any(|s| lower.contains(s))
        || alias
            .split(|c: char| !c.is_ascii_digit())
            .any(|s| s.len() >= 6)
        || alias
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|s| s.len() >= 32)
    {
        return "[已隐藏]".to_owned();
    }
    alias.to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditRow {
    pub timestamp: u64,
    host: String,
    pub environment: Environment,
    pub kind: AuditKind,
    summary: &'static str,
}

#[derive(Deserialize)]
struct StoredRow {
    timestamp: u64,
    host: String,
    environment: Environment,
    kind: AuditKind,
}

impl From<StoredRow> for AuditRow {
    fn from(row: StoredRow) -> Self {
        Self::new(row.timestamp, &row.host, row.environment, row.kind)
    }
}

impl<'de> Deserialize<'de> for AuditRow {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        StoredRow::deserialize(deserializer).map(Self::from)
    }
}

impl AuditRow {
    pub fn new(timestamp: u64, host: &str, environment: Environment, kind: AuditKind) -> Self {
        Self {
            timestamp,
            host: safe_alias(host),
            environment,
            kind,
            summary: kind.summary(),
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn summary(&self) -> &'static str {
        self.summary
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditFilter {
    pub host: String,
    pub environment: Option<Environment>,
    pub kind: Option<AuditKind>,
}

impl AuditFilter {
    pub fn matches(&self, row: &AuditRow) -> bool {
        self.environment.is_none_or(|env| env == row.environment)
            && self.kind.is_none_or(|kind| kind == row.kind)
            && (self.host.trim().is_empty()
                || row
                    .host()
                    .to_lowercase()
                    .contains(&self.host.trim().to_lowercase()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_redacts_before_storage_and_rebuilds_untrusted_summaries() {
        for alias in [
            "password hunter2",
            "user:secret@example",
            "Bearer abc123",
            "sk-live-abc",
            "TOTP 123456",
            "12345678",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
            "=cmd()",
            "-formula",
            "\"bad\"",
            "生产密码机",
        ] {
            let row = AuditRow::new(1, alias, Environment::Prod, AuditKind::DangerOverride);
            assert_eq!(row.host(), "[已隐藏]", "failed to redact alias: {alias}");
            assert_eq!(row.summary(), AuditKind::DangerOverride.summary());
            let mut json = serde_json::to_value(&row).unwrap();
            json["summary"] = "password=hunter2".into();
            json["host"] = alias.into();
            let restored: AuditRow = serde_json::from_value(json).unwrap();
            assert_eq!(restored, row);
        }

        // Ordinary aliases including Chinese names and Host #N remain readable.
        for safe in [
            "prod-web-01",
            "WEB-上海",
            "10.10.1.10",
            "Host #3",
            "本地终端",
        ] {
            let row = AuditRow::new(2, safe, Environment::Dev, AuditKind::TunnelStarted);
            assert_eq!(row.host(), safe);
        }
    }

    #[test]
    fn audit_filters_are_conjunctive_and_case_insensitive() {
        let filter = AuditFilter {
            host: "web".into(),
            environment: Some(Environment::Prod),
            kind: Some(AuditKind::SftpUpload),
        };
        for kind in AuditKind::ALL {
            let row = AuditRow::new(1, "WEB-上海", Environment::Prod, kind);
            assert_eq!(filter.matches(&row), kind == AuditKind::SftpUpload);
            assert!(AuditFilter::default().matches(&row));
        }
        assert!(!filter.matches(&AuditRow::new(
            1,
            "web",
            Environment::Dev,
            AuditKind::SftpUpload
        )));
        assert!(!filter.matches(&AuditRow::new(
            1,
            "db",
            Environment::Prod,
            AuditKind::SftpUpload
        )));
    }
}
