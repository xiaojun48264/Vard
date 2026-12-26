//! Zero-dependency `active-release.json` reader, atomic writer, and path validation for
//! `vard-desktop-thin`.
//!
//! Keeps `vard-desktop-thin` free of external Cargo dependencies to preserve its minimal binary
//! footprint while staying 100% schema-compatible with `app_kernel::ActiveReleaseState`.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::loader::expected_library_filename;

/// Environment variable overriding the updates root directory (`~/.vard/updates` by default).
pub const UPDATES_DIR_ENV: &str = "VARD_UPDATES_DIR";

/// Filename of the A/B release pointer inside `<vard_updates_dir>`.
pub const ACTIVE_RELEASE_FILENAME: &str = "active-release.json";

/// Canonical `schema_version` supported by this thin launcher.
pub const ACTIVE_RELEASE_SCHEMA_VERSION: u32 = 1;

static TEMP_WRITE_NONCE: AtomicU64 = AtomicU64::new(1);

/// Canonical A/B activation state stored in `<vard_updates_dir>/active-release.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveReleaseState {
    pub schema_version: u32,
    pub active_version: Option<String>,
    pub previous_version: Option<String>,
    pub pending_health_check: bool,
    pub boot_attempts: u32,
    pub failed_versions: Vec<String>,
    pub updated_at_epoch_secs: u64,
}

impl Default for ActiveReleaseState {
    fn default() -> Self {
        Self {
            schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
            active_version: None,
            previous_version: None,
            pending_health_check: false,
            boot_attempts: 0,
            failed_versions: Vec::new(),
            updated_at_epoch_secs: 0,
        }
    }
}

impl ActiveReleaseState {
    /// Parses `active-release.json` produced by `vard-desktop` or `vard-desktop-thin`.
    pub fn parse_json(raw: &str) -> Result<Self, String> {
        let mut parser = JsonParser::new(raw);
        let state = parser.parse_active_release()?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err("unexpected trailing characters after JSON object".to_owned());
        }
        if state.schema_version != ACTIVE_RELEASE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported active-release schema_version {} (expected {ACTIVE_RELEASE_SCHEMA_VERSION})",
                state.schema_version
            ));
        }
        Ok(state)
    }

    /// Serializes this state into canonical pretty-printed JSON matching
    /// `app_kernel::ActiveReleaseState`.
    pub fn to_json_pretty(&self) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"schema_version\": {},\n", self.schema_version));
        if let Some(active) = &self.active_version {
            out.push_str("  \"active_version\": ");
            write_json_string(&mut out, active);
            out.push_str(",\n");
        }
        if let Some(previous) = &self.previous_version {
            out.push_str("  \"previous_version\": ");
            write_json_string(&mut out, previous);
            out.push_str(",\n");
        }
        out.push_str(&format!(
            "  \"pending_health_check\": {},\n",
            self.pending_health_check
        ));
        out.push_str(&format!("  \"boot_attempts\": {},\n", self.boot_attempts));
        out.push_str("  \"failed_versions\": [");
        if !self.failed_versions.is_empty() {
            out.push('\n');
            for (idx, version) in self.failed_versions.iter().enumerate() {
                out.push_str("    ");
                write_json_string(&mut out, version);
                if idx + 1 < self.failed_versions.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str("  ");
        }
        out.push_str("],\n");
        out.push_str(&format!(
            "  \"updated_at_epoch_secs\": {}\n",
            self.updated_at_epoch_secs
        ));
        out.push_str("}\n");
        out
    }

    /// Rolls back `active_version` to `previous_version` (when its staged library exists and is
    /// not in `failed_versions`) or `None` (bundled sibling fallback).
    ///
    /// Appends the failed version to `failed_versions` (deduplicated), resets
    /// `pending_health_check = false` and `boot_attempts = 0`, and returns the version that was
    /// rolled back from.
    pub fn roll_back_active(&mut self, updates_dir: &Path, now_epoch_secs: u64) -> Option<String> {
        let failed = self.active_version.take();
        if let Some(ref ver) = failed
            && is_safe_version_name(ver)
            && !self.failed_versions.iter().any(|existing| existing == ver)
        {
            self.failed_versions.push(ver.clone());
        }

        let prev = self.previous_version.take();
        let next_active = prev.filter(|candidate| {
            Some(candidate.as_str()) != failed.as_deref()
                && is_safe_version_name(candidate)
                && !self
                    .failed_versions
                    .iter()
                    .any(|existing| existing == candidate)
                && staged_library_path(updates_dir, candidate).is_some()
        });

        self.schema_version = ACTIVE_RELEASE_SCHEMA_VERSION;
        self.active_version = next_active;
        self.pending_health_check = false;
        self.boot_attempts = 0;
        self.updated_at_epoch_secs = now_epoch_secs;
        failed
    }
}

/// Validates a staged version directory name against path traversal and reserved path separators.
pub fn is_safe_version_name(version: &str) -> bool {
    !version.is_empty()
        && version.trim() == version
        && version != "."
        && !version.contains("..")
        && !version.contains('/')
        && !version.contains('\\')
        && !version.contains('\0')
        && !version.contains(':')
}

/// Resolves `<vard_updates_dir>` from an explicit override (`VARD_UPDATES_DIR`) or `<home>/.vard/updates`.
pub fn resolve_updates_dir(
    env_override: Option<&OsStr>,
    home_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(raw) = env_override
        && !raw.is_empty()
    {
        return Some(PathBuf::from(raw));
    }
    home_dir.map(|home| home.join(".vard").join("updates"))
}

/// Resolves `<vard_updates_dir>` from the current process environment (`VARD_UPDATES_DIR`, else
/// `HOME` / `USERPROFILE` + `.vard/updates`).
pub fn resolve_updates_dir_from_env() -> Option<PathBuf> {
    let env_override = std::env::var_os(UPDATES_DIR_ENV);
    let home_dir = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from);
    resolve_updates_dir(env_override.as_deref(), home_dir.as_deref())
}

/// Returns `<updates_dir>/versions/<version>/<lib_filename>` if `version` is safe and the library
/// file exists on disk.
pub fn staged_library_path(updates_dir: &Path, version: &str) -> Option<PathBuf> {
    if !is_safe_version_name(version) {
        return None;
    }
    let candidate = updates_dir
        .join("versions")
        .join(version)
        .join(expected_library_filename());
    candidate.is_file().then_some(candidate)
}

/// Reads and parses `<updates_dir>/active-release.json`, returning `None` if absent or invalid.
pub fn read_active_release(updates_dir: &Path) -> Option<ActiveReleaseState> {
    let path = updates_dir.join(ACTIVE_RELEASE_FILENAME);
    let raw = fs::read_to_string(path).ok()?;
    ActiveReleaseState::parse_json(&raw).ok()
}

/// Atomically writes `<updates_dir>/active-release.json` via a sibling temporary file + `sync_all`
/// + `rename` (never removing the target before renaming).
pub fn write_active_release_atomic(
    updates_dir: &Path,
    state: &ActiveReleaseState,
) -> io::Result<()> {
    fs::create_dir_all(updates_dir)?;
    let target = updates_dir.join(ACTIVE_RELEASE_FILENAME);
    let nonce = TEMP_WRITE_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_path = updates_dir.join(format!(
        ".active-release.{}.{nonce}.tmp",
        std::process::id()
    ));

    let payload = state.to_json_pretty();
    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = rename_with_retry(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn rename_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const MAX_ATTEMPTS: usize = 5;
        let mut delay_ms = 10u64;
        for attempt in 0..MAX_ATTEMPTS {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err)
                    if attempt + 1 < MAX_ATTEMPTS
                        && matches!(
                            err.raw_os_error(),
                            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
                        ) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    delay_ms = delay_ms.saturating_mul(2);
                }
                Err(err) => return Err(err),
            }
        }
        fs::rename(src, dst)
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

/// Returns the current Unix timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

const MAX_JSON_SKIP_DEPTH: usize = 32;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.bump() {
            Some(b) if b == expected => Ok(()),
            Some(other) => Err(format!(
                "expected `{}` at byte {}, found `{}`",
                expected as char, self.pos, other as char
            )),
            None => Err(format!("unexpected EOF waiting for `{}`", expected as char)),
        }
    }

    fn parse_active_release(&mut self) -> Result<ActiveReleaseState, String> {
        self.expect_byte(b'{')?;
        let mut state = ActiveReleaseState::default();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(state);
        }

        loop {
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            self.skip_ws();
            match key.as_str() {
                "schema_version" => {
                    let v = self.parse_u64()?;
                    state.schema_version = u32::try_from(v)
                        .map_err(|_| "schema_version out of u32 range".to_owned())?;
                }
                "active_version" => {
                    state.active_version = self.parse_optional_string()?;
                }
                "previous_version" => {
                    state.previous_version = self.parse_optional_string()?;
                }
                "pending_health_check" => {
                    state.pending_health_check = self.parse_bool()?;
                }
                "boot_attempts" => {
                    let v = self.parse_u64()?;
                    state.boot_attempts = u32::try_from(v)
                        .map_err(|_| "boot_attempts out of u32 range".to_owned())?;
                }
                "failed_versions" => {
                    state.failed_versions = self.parse_string_array()?;
                }
                "updated_at_epoch_secs" => {
                    state.updated_at_epoch_secs = self.parse_u64()?;
                }
                _ => {
                    self.skip_value(0)?;
                }
            }

            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => break,
                Some(other) => {
                    return Err(format!(
                        "expected `,` or `}}` at byte {}, found `{}`",
                        self.pos, other as char
                    ));
                }
                None => return Err("unexpected EOF inside JSON object".to_owned()),
            }
        }

        Ok(state)
    }

    fn parse_optional_string(&mut self) -> Result<Option<String>, String> {
        self.skip_ws();
        if self.peek() == Some(b'n') {
            self.expect_literal(b"null")?;
            Ok(None)
        } else {
            self.parse_string().map(Some)
        }
    }

    fn parse_string_array(&mut self) -> Result<Vec<String>, String> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(self.parse_string()?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => break,
                Some(other) => {
                    return Err(format!(
                        "expected `,` or `]` at byte {}, found `{}`",
                        self.pos, other as char
                    ));
                }
                None => return Err("unexpected EOF inside JSON array".to_owned()),
            }
        }
        Ok(items)
    }

    fn parse_bool(&mut self) -> Result<bool, String> {
        self.skip_ws();
        match self.peek() {
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(true)
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(false)
            }
            _ => Err(format!("expected boolean at byte {}", self.pos)),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected unsigned integer at byte {start}"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_owned())?;
        slice
            .parse::<u64>()
            .map_err(|_| format!("invalid u64 `{slice}`"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| "unexpected EOF in string escape".to_owned())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err("missing low surrogate in \\u escape".to_owned());
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate in \\u escape".to_owned());
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| "invalid Unicode scalar".to_owned())?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| "invalid \\u code point".to_owned())?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!("invalid JSON escape `\\{}`", other as char));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err("unescaped control character in JSON string".to_owned());
                }
                first => {
                    // Preserve valid multi-byte UTF-8 sequences directly.
                    let start = self.pos - 1;
                    let width = utf8_char_width(first)
                        .ok_or_else(|| "invalid UTF-8 leading byte".to_owned())?;
                    let end = start + width;
                    if end > self.bytes.len() {
                        return Err("truncated UTF-8 sequence in JSON string".to_owned());
                    }
                    let s = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".to_owned());
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_owned())?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| format!("invalid hex escape `{hex}`"))
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_SKIP_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    let _ = self.parse_string()?;
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.bump() {
                        Some(b',') => continue,
                        Some(b'}') => return Ok(()),
                        _ => return Err("malformed skipped JSON object".to_owned()),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.bump() {
                        Some(b',') => continue,
                        Some(b']') => return Ok(()),
                        _ => return Err("malformed skipped JSON array".to_owned()),
                    }
                }
            }
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => {
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                }
                let digits_start = self.pos;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
                if self.pos == digits_start {
                    return Err("invalid JSON number".to_owned());
                }
                if self.peek() == Some(b'.') {
                    self.pos += 1;
                    let frac_start = self.pos;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                    if self.pos == frac_start {
                        return Err("invalid JSON fraction".to_owned());
                    }
                }
                if matches!(self.peek(), Some(b'e' | b'E')) {
                    self.pos += 1;
                    if matches!(self.peek(), Some(b'+' | b'-')) {
                        self.pos += 1;
                    }
                    let exp_start = self.pos;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                    if self.pos == exp_start {
                        return Err("invalid JSON exponent".to_owned());
                    }
                }
                Ok(())
            }
            _ => Err(format!("unexpected token in JSON at byte {}", self.pos)),
        }
    }
}

const fn utf8_char_width(first: u8) -> Option<usize> {
    if first < 0x80 {
        Some(1)
    } else if (first & 0xE0) == 0xC0 {
        Some(2)
    } else if (first & 0xF0) == 0xE0 {
        Some(3)
    } else if (first & 0xF8) == 0xF0 {
        Some(4)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_release_json_roundtrip_and_unknown_field_skipping() {
        let state = ActiveReleaseState {
            schema_version: ACTIVE_RELEASE_SCHEMA_VERSION,
            active_version: Some("0.2.0".to_owned()),
            previous_version: Some("0.1.5".to_owned()),
            pending_health_check: true,
            boot_attempts: 1,
            failed_versions: vec!["0.1.9".to_owned(), "0.2.0-beta.1".to_owned()],
            updated_at_epoch_secs: 1_712_345_678,
        };
        let encoded = state.to_json_pretty();
        let decoded = ActiveReleaseState::parse_json(&encoded).expect("roundtrip parse");
        assert_eq!(decoded, state);

        // Forward-compatible with unknown fields and explicit nulls.
        let with_extra = r#"{
            "schema_version": 1,
            "active_version": null,
            "previous_version": "0.1.0",
            "pending_health_check": false,
            "boot_attempts": 0,
            "failed_versions": [],
            "updated_at_epoch_secs": 42,
            "future_meta": {"nested": [1, true, "ok", -3.14e2, null]}
        }"#;
        let parsed = ActiveReleaseState::parse_json(with_extra).expect("parse with extra fields");
        assert_eq!(parsed.active_version, None);
        assert_eq!(parsed.previous_version.as_deref(), Some("0.1.0"));
        assert_eq!(parsed.updated_at_epoch_secs, 42);

        // Reject unsupported schema_version.
        assert!(ActiveReleaseState::parse_json(r#"{"schema_version": 99}"#).is_err());
    }

    #[test]
    fn is_safe_version_name_blocks_path_traversal() {
        assert!(is_safe_version_name("0.2.0"));
        assert!(is_safe_version_name("0.2.0-beta.1"));
        assert!(!is_safe_version_name(""));
        assert!(!is_safe_version_name("   "));
        assert!(!is_safe_version_name("."));
        assert!(!is_safe_version_name(".."));
        assert!(!is_safe_version_name("../0.2.0"));
        assert!(!is_safe_version_name("0.2.0/evil"));
        assert!(!is_safe_version_name("0.2.0\\evil"));
        assert!(!is_safe_version_name("C:0.2.0"));
        assert!(!is_safe_version_name("0.2.0\0"));
    }
}
