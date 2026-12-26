//! OpenSSH `known_hosts` verification and atomic persistence (`docs/architecture.md` Red Line #7).
//!
//! - Verifies host keys against `~/.ssh/known_hosts` (or a caller-supplied path for tests).
//! - Supports plain hosts, `[host]:port` entries, comma-separated host lists, and `|1|...`
//!   HMAC-SHA1 hashed OpenSSH host entries.
//! - Never touches `~/.ssh/config`.

use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use russh::keys::{HashAlg, PublicKey};
use sha1::Sha1;

static TEMP_SUFFIX: AtomicU64 = AtomicU64::new(1);

/// Result of checking a presented server public key against a `known_hosts` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KnownHostStatus {
    /// Host key matches a recorded entry for `(host, port)`.
    Match,
    /// No entry exists for `(host, port)`; caller should prompt for TOFU confirmation.
    Unknown { fingerprint: String },
    /// One or more entries exist for `(host, port)`, but none match the presented key.
    Mismatch {
        expected: String,
        actual: String,
        line: usize,
    },
    /// A `@revoked` entry matches `(host, port)` and the presented key; must never be accepted.
    Revoked { fingerprint: String, line: usize },
}

/// Structured view of a single key entry inside `~/.ssh/known_hosts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHostEntry {
    /// 1-based line number in the `known_hosts` file.
    pub line_number: usize,
    /// Raw OpenSSH host pattern (`host`, `[host]:port`, comma-list, or `|1|...` hashed entry).
    pub host_pattern: String,
    /// `true` when the host pattern uses OpenSSH HMAC-SHA1 hashing (`|1|...`).
    pub is_hashed: bool,
    /// Optional OpenSSH marker such as `@revoked` or `@cert-authority`.
    pub marker: Option<String>,
    /// Public key algorithm identifier (e.g. `ssh-ed25519`).
    pub algorithm: String,
    /// Canonical OpenSSH SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint: String,
    /// Optional trailing comment stored on the line.
    pub comment: Option<String>,
}

/// Computes the canonical OpenSSH SHA-256 fingerprint (`SHA256:...`) for `pubkey`.
pub fn pubkey_fingerprint(pubkey: &PublicKey) -> String {
    pubkey.fingerprint(HashAlg::Sha256).to_string()
}

/// Reads and parses all valid key entries in `path` for inspection in the `known_hosts` manager.
///
/// Missing files return an empty list without error. Comments, blank lines, and malformed lines
/// are skipped cleanly while preserving exact 1-based line numbers.
pub fn list_known_hosts(path: &Path) -> io::Result<Vec<KnownHostEntry>> {
    let contents = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };

    let mut entries = Vec::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_number = idx + 1;
        let Some((marker, hosts_field, key_field)) = split_known_hosts_line(raw_line) else {
            continue;
        };
        let Ok(pubkey) = PublicKey::from_openssh(key_field) else {
            continue;
        };
        let comment = {
            let raw = pubkey.comment().to_string();
            let c = raw.trim();
            if c.is_empty() {
                None
            } else {
                Some(c.to_owned())
            }
        };
        entries.push(KnownHostEntry {
            line_number,
            host_pattern: hosts_field.to_owned(),
            is_hashed: hosts_field.starts_with("|1|"),
            marker: marker.map(str::to_owned),
            algorithm: pubkey.algorithm().to_string(),
            fingerprint: pubkey_fingerprint(&pubkey),
            comment,
        });
    }
    Ok(entries)
}

/// Atomically deletes a single entry at 1-based `line_number` from `path` while preserving all
/// comments, blank lines, hashed entries, markers, other host entries, and file permissions.
///
/// When `expected_fingerprint` is supplied, the line is only removed if its parsed key fingerprint
/// still matches (preventing accidental deletion after concurrent external edits). Returns
/// `Ok(true)` if the line was removed, or `Ok(false)` if no matching entry existed.
pub fn delete_known_host_line(
    path: &Path,
    line_number: usize,
    expected_fingerprint: Option<&str>,
) -> io::Result<bool> {
    if line_number == 0 {
        return Ok(false);
    }
    let existing = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    let mut removed = false;
    let mut output = String::with_capacity(existing.len());
    for (idx, raw_line) in existing.lines().enumerate() {
        let current_line = idx + 1;
        if current_line == line_number {
            let Some((_, _, key_field)) = split_known_hosts_line(raw_line) else {
                return Ok(false);
            };
            let Ok(pubkey) = PublicKey::from_openssh(key_field) else {
                return Ok(false);
            };
            if let Some(expected_fp) = expected_fingerprint
                && pubkey_fingerprint(&pubkey) != expected_fp
            {
                return Ok(false);
            }
            removed = true;
            continue;
        }
        output.push_str(raw_line);
        output.push('\n');
    }

    if !removed {
        return Ok(false);
    }

    ensure_parent_dir(path)?;
    atomic_write_private(path, output.as_bytes())?;
    Ok(true)
}

/// Resolves the default user `~/.ssh/known_hosts` path without reading or writing `~/.ssh/config`.
pub fn default_known_hosts_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(home.join(".ssh").join("known_hosts"))
}

/// Formats the OpenSSH `known_hosts` host pattern (`host` for port 22, `[host]:port` otherwise).
pub fn format_host_pattern(host: &str, port: u16) -> Cow<'_, str> {
    if port == 22 {
        Cow::Borrowed(host)
    } else {
        Cow::Owned(format!("[{host}]:{port}"))
    }
}

/// Verifies `pubkey` for `(host, port)` against `path`.
pub fn check_known_host(
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    path: &Path,
) -> io::Result<KnownHostStatus> {
    let actual_fp = pubkey_fingerprint(pubkey);
    let contents = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(KnownHostStatus::Unknown {
                fingerprint: actual_fp,
            });
        }
        Err(err) => return Err(err),
    };

    let host_port = format_host_pattern(host, port);
    let mut matched = false;
    let mut first_mismatch: Option<(usize, String)> = None;

    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let Some((marker, hosts_field, key_field)) = split_known_hosts_line(raw_line) else {
            continue;
        };
        if !matches_host_list(&host_port, hosts_field) {
            continue;
        }
        let Ok(recorded) = PublicKey::from_openssh(key_field) else {
            continue;
        };
        match marker {
            Some("@revoked") => {
                if recorded.key_data() == pubkey.key_data() {
                    return Ok(KnownHostStatus::Revoked {
                        fingerprint: actual_fp,
                        line: line_no,
                    });
                }
            }
            Some(_) => {
                // Skip `@cert-authority` and unknown markers for plain host-key checks.
            }
            None => {
                if recorded.key_data() == pubkey.key_data() {
                    matched = true;
                } else if first_mismatch.is_none() {
                    first_mismatch = Some((line_no, pubkey_fingerprint(&recorded)));
                }
            }
        }
    }

    if matched {
        Ok(KnownHostStatus::Match)
    } else if let Some((line, expected)) = first_mismatch {
        Ok(KnownHostStatus::Mismatch {
            expected,
            actual: actual_fp,
            line,
        })
    } else {
        Ok(KnownHostStatus::Unknown {
            fingerprint: actual_fp,
        })
    }
}

/// Appends a newly trusted host key (TOFU) to `path`, creating parent directories if needed.
pub fn append_known_host(host: &str, port: u16, pubkey: &PublicKey, path: &Path) -> io::Result<()> {
    ensure_parent_dir(path)?;
    let entry = format_known_hosts_entry(host, port, pubkey)?;

    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)?;

    let mut needs_leading_newline = false;
    if file.seek(SeekFrom::End(-1)).is_ok() {
        let mut last = [0u8; 1];
        file.read_exact(&mut last)?;
        needs_leading_newline = last[0] != b'\n';
    }
    file.seek(SeekFrom::End(0))?;
    if needs_leading_newline {
        file.write_all(b"\n")?;
    }
    file.write_all(entry.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    set_private_file_permissions(path)?;
    Ok(())
}

/// Atomically replaces any conflicting host key entry for `(host, port)` in `path` while
/// preserving comments, blank lines, and unrelated host entries (including sibling hostnames
/// on comma-separated lines).
pub fn replace_known_host(
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    path: &Path,
) -> io::Result<()> {
    ensure_parent_dir(path)?;
    let existing = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };

    let host_port = format_host_pattern(host, port);
    let mut output = String::with_capacity(existing.len() + 128);

    for raw_line in existing.lines() {
        if let Some((marker, hosts_field, rest)) = split_known_hosts_line(raw_line)
            && marker.is_none()
            && matches_host_list(&host_port, hosts_field)
        {
            let remaining: Vec<&str> = hosts_field
                .split(',')
                .filter(|entry| !match_single_host_pattern(&host_port, entry))
                .collect();
            if !remaining.is_empty() {
                output.push_str(&remaining.join(","));
                output.push(' ');
                output.push_str(rest);
                output.push('\n');
            }
            continue;
        }
        output.push_str(raw_line);
        output.push('\n');
    }

    let entry = format_known_hosts_entry(host, port, pubkey)?;
    output.push_str(&entry);
    output.push('\n');

    atomic_write_private(path, output.as_bytes())
}

fn format_known_hosts_entry(host: &str, port: u16, pubkey: &PublicKey) -> io::Result<String> {
    let openssh = pubkey
        .to_openssh()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let host_pattern = format_host_pattern(host, port);
    Ok(format!("{host_pattern} {openssh}"))
}

/// Splits a non-comment `known_hosts` line into `(optional_marker, hosts_field, key_and_comment)`.
fn split_known_hosts_line(line: &str) -> Option<(Option<&str>, &str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let (marker, after_marker) = if trimmed.starts_with('@') {
        let (m, rest) = trimmed.split_once(char::is_whitespace)?;
        (Some(m), rest.trim_start())
    } else {
        (None, trimmed)
    };

    let (hosts, rest) = after_marker.split_once(char::is_whitespace)?;
    let rest = rest.trim_start();
    if hosts.is_empty() || rest.is_empty() {
        return None;
    }
    Some((marker, hosts, rest))
}

fn matches_host_list(host_port: &str, hosts_field: &str) -> bool {
    let mut matched = false;
    for pattern in hosts_field.split(',') {
        if let Some(negated) = pattern.strip_prefix('!') {
            if match_single_host_pattern(host_port, negated) {
                return false;
            }
        } else if match_single_host_pattern(host_port, pattern) {
            matched = true;
        }
    }
    matched
}

fn match_single_host_pattern(host_port: &str, pattern: &str) -> bool {
    if let Some(rest) = pattern.strip_prefix("|1|") {
        let Some((salt_b64, hash_b64)) = rest.split_once('|') else {
            return false;
        };
        let Ok(salt) = BASE64.decode(salt_b64.as_bytes()) else {
            return false;
        };
        let Ok(expected_hash) = BASE64.decode(hash_b64.as_bytes()) else {
            return false;
        };
        let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&salt) else {
            return false;
        };
        mac.update(host_port.as_bytes());
        mac.verify_slice(&expected_hash).is_ok()
    } else {
        host_port == pattern
    }
}

fn ensure_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("known_hosts");
    let suffix = TEMP_SUFFIX.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.vard-tmp-{}-{suffix}",
        std::process::id()
    ));

    {
        let mut tmp = File::create(&tmp_path)?;
        tmp.write_all(bytes)?;
        tmp.sync_all()?;
    }
    set_private_file_permissions(&tmp_path)?;

    // Rely on `fs::rename` atomic replace (including `ReplaceIfExists` on Windows) without
    // unlinking the existing `known_hosts` first so a failed rename always leaves the original intact.
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_file_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}
