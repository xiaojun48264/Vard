//! Content-based file type detection strictly from Magic Bytes / header inspection and text
//! content heuristics (never inferring from filename extensions).

/// Maximum number of leading bytes inspected to classify a file's real format.
///
/// `4096` bytes covers standard binary magic signatures (including TAR `ustar` at offset 257),
/// ISO BMFF `ftyp` boxes, EBML `DocType`, PE header validation, ZIP container inner entry names
/// (`DOCX`/`XLSX`/`PPTX`/`JAR`/`APK`/`EPUB`/`ODT`), shebangs, PEM headers, and structured text.
pub const FILE_TYPE_PROBE_MAX_BYTES: usize = 4096;

/// Classifies a regular file's concise format label strictly from its leading content bytes.
///
/// Returns `None` for empty buffers or unrecognized binary data (callers render `None` as
/// `"未知类型"`). Never inspects filenames or extensions.
pub fn detect_file_type_from_bytes(bytes: &[u8]) -> Option<&'static str> {
    if bytes.is_empty() {
        return None;
    }

    if let Some(kind) = detect_binary_magic(bytes) {
        return Some(kind);
    }

    detect_text_format(bytes)
}

fn detect_binary_magic(bytes: &[u8]) -> Option<&'static str> {
    // ---- Images ----
    if bytes.starts_with(b"\x89PNG\r\n\x1A\n") {
        return Some("PNG");
    }
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Some("JPEG");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("GIF");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" {
        match &bytes[8..12] {
            b"WEBP" => return Some("WEBP"),
            b"WAVE" => return Some("WAV"),
            b"AVI " => return Some("AVI"),
            _ => {}
        }
    }
    if is_bmp(bytes) {
        return Some("BMP");
    }
    if bytes.len() >= 6
        && &bytes[..4] == b"\x00\x00\x01\x00"
        && u16::from_le_bytes([bytes[4], bytes[5]]) > 0
    {
        return Some("ICO");
    }
    if bytes.len() >= 6
        && &bytes[..4] == b"\x00\x00\x02\x00"
        && u16::from_le_bytes([bytes[4], bytes[5]]) > 0
    {
        return Some("CUR");
    }
    if bytes.starts_with(b"II*\x00") || bytes.starts_with(b"MM\x00*") {
        return Some("TIFF");
    }
    if bytes.starts_with(b"8BPS\x00\x01") || bytes.starts_with(b"8BPS\x00\x02") {
        return Some("PSD");
    }
    if bytes.starts_with(b"\x00\x00\x00\x0CJXL \r\n\x87\n") || bytes.starts_with(b"\xFF\x0A") {
        return Some("JXL");
    }

    // ---- ISO BMFF (`ftyp` container: MP4 / MOV / AVIF / HEIC / M4A / M4V / 3GP) ----
    if let Some(bmff) = detect_iso_bmff(bytes) {
        return Some(bmff);
    }

    // ---- Documents & Compound Containers ----
    if bytes.starts_with(b"%PDF-") {
        return Some("PDF");
    }
    if bytes.starts_with(b"%!PS-Adobe-") {
        return Some("PS");
    }
    if bytes.starts_with(b"{\\rtf") {
        return Some("RTF");
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return Some(detect_zip_subtype(bytes));
    }
    if bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        return Some("OLE");
    }

    // ---- Archives & Compression ----
    if bytes.starts_with(b"\x1F\x8B") {
        return Some("GZ");
    }
    if is_bzip2(bytes) {
        return Some("BZ2");
    }
    if bytes.starts_with(b"\xFD7zXZ\x00") {
        return Some("XZ");
    }
    if bytes.starts_with(b"\x28\xB5\x2F\xFD") {
        return Some("ZSTD");
    }
    if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return Some("7Z");
    }
    if bytes.starts_with(b"Rar!\x1A\x07\x00") || bytes.starts_with(b"Rar!\x1A\x07\x01\x00") {
        return Some("RAR");
    }
    if bytes.starts_with(b"\x04\x22\x4D\x18") {
        return Some("LZ4");
    }
    if bytes.len() >= 263 && (&bytes[257..263] == b"ustar\x00" || &bytes[257..263] == b"ustar ") {
        return Some("TAR");
    }
    if bytes.starts_with(b"MSCF\x00\x00\x00\x00") {
        return Some("CAB");
    }
    if bytes.starts_with(b"\xED\xAB\xEE\xDB") {
        return Some("RPM");
    }
    if bytes.starts_with(b"!<arch>\n") {
        if bytes.len() >= 21 && &bytes[8..21] == b"debian-binary" {
            return Some("DEB");
        }
        return Some("AR");
    }

    // ---- Audio & Video ----
    if bytes.starts_with(b"fLaC") {
        return Some("FLAC");
    }
    if bytes.starts_with(b"OggS") {
        return Some("OGG");
    }
    if bytes.starts_with(b"MThd") {
        return Some("MIDI");
    }
    if is_mp3(bytes) {
        return Some("MP3");
    }
    if bytes.starts_with(b"FLV\x01") {
        return Some("FLV");
    }
    if bytes.starts_with(b"\x1A\x45\xDF\xA3") {
        if contains_subslice(&bytes[..bytes.len().min(64)], b"webm") {
            return Some("WEBM");
        }
        return Some("MKV");
    }
    if bytes.starts_with(b"\x00\x00\x01\xBA") || bytes.starts_with(b"\x00\x00\x01\xB3") {
        return Some("MPEG");
    }

    // ---- Executables, Bytecode, Databases & Fonts ----
    if bytes.starts_with(b"\x7FELF") {
        return Some("ELF");
    }
    if is_pe_executable(bytes) {
        return Some("PE");
    }
    if bytes.starts_with(b"\xFE\xED\xFA\xCE")
        || bytes.starts_with(b"\xCE\xFA\xED\xFE")
        || bytes.starts_with(b"\xFE\xED\xFA\xCF")
        || bytes.starts_with(b"\xCF\xFA\xED\xFE")
    {
        return Some("MACH-O");
    }
    if bytes.len() >= 8 && bytes.starts_with(b"\xCA\xFE\xBA\xBE") {
        let java_major = u16::from_be_bytes([bytes[6], bytes[7]]);
        let fat_count = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if java_major >= 45 {
            return Some("CLASS");
        }
        if (1..=32).contains(&fat_count) {
            return Some("MACH-O");
        }
    }
    if bytes.starts_with(b"\x00asm\x01\x00\x00\x00") {
        return Some("WASM");
    }
    if bytes.starts_with(b"SQLite format 3\x00") {
        return Some("SQLITE");
    }
    if bytes.starts_with(b"PAR1") {
        return Some("PARQUET");
    }
    if bytes.starts_with(b"wOF2") {
        return Some("WOFF2");
    }
    if bytes.starts_with(b"wOFF") {
        return Some("WOFF");
    }
    if bytes.starts_with(b"OTTO") {
        return Some("OTF");
    }
    if bytes.starts_with(b"\x00\x01\x00\x00\x00") {
        return Some("TTF");
    }

    None
}

fn is_bmp(bytes: &[u8]) -> bool {
    if bytes.len() < 18 || &bytes[..2] != b"BM" {
        return false;
    }
    // Reserved bytes 6..10 must be zero in standard BMP headers, and DIB header size at 14..18
    // must match a known BMP DIB header structure.
    let dib_size = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
    bytes[6..10] == [0, 0, 0, 0] && matches!(dib_size, 12 | 40 | 52 | 56 | 108 | 124)
}

fn is_bzip2(bytes: &[u8]) -> bool {
    if bytes.len() < 10 || &bytes[..3] != b"BZh" || !(b'1'..=b'9').contains(&bytes[3]) {
        return false;
    }
    &bytes[4..10] == b"\x31\x41\x59\x26\x53\x59" || &bytes[4..10] == b"\x17\x72\x45\x38\x50\x90"
}

fn is_mp3(bytes: &[u8]) -> bool {
    if bytes.len() >= 10 && &bytes[..3] == b"ID3" {
        let ver_major = bytes[3];
        let ver_rev = bytes[4];
        let syncsafe_ok = bytes[6..10].iter().all(|&b| b & 0x80 == 0);
        if ver_major <= 4 && ver_rev != 0xFF && syncsafe_ok {
            return true;
        }
    }
    bytes.len() >= 4
        && bytes[0] == 0xFF
        && matches!(bytes[1], 0xFB | 0xF3 | 0xF2 | 0xFA)
        && (bytes[2] & 0xF0) != 0xF0
        && (bytes[2] & 0x0C) != 0x0C
}

fn is_pe_executable(bytes: &[u8]) -> bool {
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return false;
    }
    let pe_offset = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
    if pe_offset >= 64 && pe_offset.saturating_add(4) <= bytes.len() {
        return &bytes[pe_offset..pe_offset + 4] == b"PE\x00\x00";
    }
    false
}

fn detect_iso_bmff(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 16 || &bytes[4..8] != b"ftyp" {
        return None;
    }
    let box_size = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if !(16..=256).contains(&box_size) {
        return None;
    }
    let major = &bytes[8..12];
    let mut saw_generic_mif = matches!(major, b"mif1" | b"msf1");
    if let Some(kind) = classify_specific_bmff_brand(major) {
        return Some(kind);
    }
    // Check compatible brands starting at offset 16 before falling back to generic `mif1`/`msf1`
    // so AVIF files (`major = "mif1"`, compatible `"avif"`) are never misclassified as HEIC.
    let end = box_size.min(bytes.len());
    let mut off = 16;
    while off + 4 <= end {
        let brand = &bytes[off..off + 4];
        if let Some(kind) = classify_specific_bmff_brand(brand) {
            return Some(kind);
        }
        if matches!(brand, b"mif1" | b"msf1") {
            saw_generic_mif = true;
        }
        off += 4;
    }
    if saw_generic_mif {
        return Some("HEIC");
    }
    None
}

fn classify_specific_bmff_brand(brand: &[u8]) -> Option<&'static str> {
    match brand {
        b"avif" | b"avis" => Some("AVIF"),
        b"heic" | b"heix" | b"hevc" | b"hevx" => Some("HEIC"),
        b"qt  " => Some("MOV"),
        b"M4A " => Some("M4A"),
        b"M4V " => Some("M4V"),
        b"jp2 " => Some("JP2"),
        b"isom" | b"iso2" | b"mp41" | b"mp42" | b"avc1" | b"dash" | b"MSNV" | b"mp71" | b"M4B "
        | b"M4P " => Some("MP4"),
        _ if brand.starts_with(b"3gp") || brand.starts_with(b"3g2") => Some("3GP"),
        _ => None,
    }
}

fn detect_zip_subtype(bytes: &[u8]) -> &'static str {
    // Parse local file headers inside the available probe buffer to distinguish OOXML, EPUB,
    // ODF, JAR, and APK containers without inspecting the filename.
    let mut saw_manifest = false;
    let mut saw_ooxml_content_types = false;
    let mut pos = 0usize;
    let mut entries_scanned = 0usize;

    while pos + 30 <= bytes.len() && entries_scanned < 32 {
        if &bytes[pos..pos + 4] != b"PK\x03\x04" {
            break;
        }
        entries_scanned += 1;
        let flags = u16::from_le_bytes([bytes[pos + 6], bytes[pos + 7]]);
        let method = u16::from_le_bytes([bytes[pos + 8], bytes[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            bytes[pos + 18],
            bytes[pos + 19],
            bytes[pos + 20],
            bytes[pos + 21],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
        let name_start = pos + 30;
        let name_end = name_start.saturating_add(name_len);
        if name_end > bytes.len() {
            break;
        }
        let name = &bytes[name_start..name_end];
        let data_start = name_end.saturating_add(extra_len);

        // Uncompressed `mimetype` entry at the start of EPUB / OpenDocument packages.
        if name == b"mimetype" && method == 0 && data_start < bytes.len() {
            let mime_end = data_start
                .saturating_add(comp_size.min(128))
                .min(bytes.len());
            let mime = &bytes[data_start..mime_end];
            if mime.starts_with(b"application/epub+zip") {
                return "EPUB";
            }
            if mime.starts_with(b"application/vnd.oasis.opendocument.text") {
                return "ODT";
            }
            if mime.starts_with(b"application/vnd.oasis.opendocument.spreadsheet") {
                return "ODS";
            }
            if mime.starts_with(b"application/vnd.oasis.opendocument.presentation") {
                return "ODP";
            }
        }

        if name == b"AndroidManifest.xml" || name == b"classes.dex" {
            return "APK";
        }
        if name.starts_with(b"word/") {
            return "DOCX";
        }
        if name.starts_with(b"xl/") {
            return "XLSX";
        }
        if name.starts_with(b"ppt/") {
            return "PPTX";
        }
        if name == b"[Content_Types].xml" {
            saw_ooxml_content_types = true;
        }
        if name == b"META-INF/MANIFEST.MF" || name == b"META-INF/" {
            saw_manifest = true;
        }

        // If data descriptor flag (bit 3) is set, compressed size in local header may be 0,
        // so scan forward for the next local file header signature within the buffer.
        if flags & 0x0008 != 0 {
            if let Some(next_rel) =
                find_subslice(&bytes[data_start.min(bytes.len())..], b"PK\x03\x04")
            {
                pos = data_start + next_rel;
            } else {
                break;
            }
        } else {
            let Some(next_pos) = data_start.checked_add(comp_size) else {
                break;
            };
            if next_pos <= pos || next_pos >= bytes.len() {
                break;
            }
            pos = next_pos;
        }
    }

    // Fallback scan for OOXML directory paths if `[Content_Types].xml` appeared first and data
    // descriptors prevented sequential offset jumps.
    if saw_ooxml_content_types {
        if contains_subslice(bytes, b"word/") {
            return "DOCX";
        }
        if contains_subslice(bytes, b"xl/") {
            return "XLSX";
        }
        if contains_subslice(bytes, b"ppt/") {
            return "PPTX";
        }
    }

    if saw_manifest {
        return "JAR";
    }
    "ZIP"
}

fn detect_text_format(bytes: &[u8]) -> Option<&'static str> {
    // Handle UTF-16 BOM text files explicitly before UTF-8 check.
    if let Some(utf16_text) = decode_utf16_bom_prefix(bytes) {
        return Some(classify_text_content(
            &utf16_text,
            bytes.len() < FILE_TYPE_PROBE_MAX_BYTES,
        ));
    }

    // NUL bytes indicate binary data (UTF-16 with BOM was already handled above).
    if bytes.contains(&0) {
        return None;
    }

    // Strip optional UTF-8 BOM.
    let raw = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if raw.is_empty() {
        return Some("TXT");
    }

    // Validate UTF-8 while tolerating a multi-byte UTF-8 sequence split ONLY at the end of a full
    // probe buffer (`bytes.len() == FILE_TYPE_PROBE_MAX_BYTES`).
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s,
        Err(err) => {
            if bytes.len() == FILE_TYPE_PROBE_MAX_BYTES
                && err.error_len().is_none()
                && raw.len() - err.valid_up_to() <= 3
            {
                // Incomplete trailing UTF-8 char at probe boundary.
                std::str::from_utf8(&raw[..err.valid_up_to()]).ok()?
            } else {
                return None;
            }
        }
    };

    // Reject binary streams that happen to be valid UTF-8 (e.g. heavy C0 control characters).
    if has_binary_control_bytes(text.as_bytes()) {
        return None;
    }

    Some(classify_text_content(
        text,
        bytes.len() < FILE_TYPE_PROBE_MAX_BYTES,
    ))
}

fn decode_utf16_bom_prefix(bytes: &[u8]) -> Option<String> {
    let (is_le, rest) = if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE") {
        // Exclude UTF-32 LE BOM (`FF FE 00 00`).
        if rest.starts_with(b"\x00\x00") {
            return None;
        }
        (true, rest)
    } else {
        let rest = bytes.strip_prefix(b"\xFE\xFF")?;
        (false, rest)
    };

    let (pairs, _) = rest.as_chunks::<2>();
    let mut units = Vec::with_capacity(pairs.len());
    for &[b0, b1] in pairs {
        let u = if is_le {
            u16::from_le_bytes([b0, b1])
        } else {
            u16::from_be_bytes([b0, b1])
        };
        units.push(u);
    }
    // If a surrogate pair was split across the 4 KiB probe boundary, drop the trailing high
    // surrogate before UTF-16 decoding so valid UTF-16 text is not rejected as binary.
    if bytes.len() == FILE_TYPE_PROBE_MAX_BYTES
        && units
            .last()
            .is_some_and(|&u| (0xD800..=0xDBFF).contains(&u))
    {
        units.pop();
    }
    let decoded = String::from_utf16(&units).ok()?;
    if decoded.bytes().any(|b| b == 0) || has_binary_control_bytes(decoded.as_bytes()) {
        return None;
    }
    Some(decoded)
}

fn has_binary_control_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B) || b == 0x7F)
}

fn classify_text_content(text: &str, is_complete_file: bool) -> &'static str {
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return "TXT";
    }

    let bytes = trimmed.as_bytes();
    match bytes[0] {
        b'-' if trimmed.starts_with("-----BEGIN ") => "PEM",
        b'#' if trimmed.starts_with("#!") => {
            if let Some(first_line) = trimmed[2..].lines().next()
                && let Some(script_kind) = classify_shebang(first_line)
            {
                return script_kind;
            }
            "TXT"
        }
        b'<' => {
            // ---- PHP / HTML / SVG / XML (zero heap allocation) ----
            if bytes.len() >= 5
                && bytes[..5].eq_ignore_ascii_case(b"<?php")
                && bytes.get(5).is_none_or(|b| b.is_ascii_whitespace())
            {
                return "PHP";
            }
            if bytes.len() >= 14 && bytes[..14].eq_ignore_ascii_case(b"<!doctype html")
                || bytes.len() >= 5
                    && bytes[..5].eq_ignore_ascii_case(b"<html")
                    && bytes
                        .get(5)
                        .is_none_or(|b| b.is_ascii_whitespace() || *b == b'>')
            {
                return "HTML";
            }
            if bytes.len() >= 4
                && bytes[..4].eq_ignore_ascii_case(b"<svg")
                && bytes
                    .get(4)
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b'>')
            {
                return "SVG";
            }
            if bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"<?xml") {
                let scan_end = bytes.len().min(512);
                if contains_ascii_icase(&bytes[..scan_end], b"<svg") {
                    return "SVG";
                }
                return "XML";
            }
            "TXT"
        }
        b'{' | b'[' => {
            if looks_like_json(trimmed, is_complete_file) {
                return "JSON";
            }
            "TXT"
        }
        _ => "TXT",
    }
}

fn contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn classify_shebang(first_line: &str) -> Option<&'static str> {
    let mut parts = first_line.split_whitespace();
    let first = parts.next()?;
    let bin = first.rsplit('/').next().unwrap_or(first);
    let interp = if bin == "env" {
        // Skip env flags like `-S` or `VAR=val`.
        let mut candidate = None;
        for part in parts {
            if part.starts_with('-') || part.contains('=') {
                continue;
            }
            candidate = Some(part.rsplit('/').next().unwrap_or(part));
            break;
        }
        candidate?
    } else {
        bin
    };

    let lower = interp.to_ascii_lowercase();
    match lower.as_str() {
        "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "fish" | "csh" | "tcsh" => Some("SH"),
        "python" | "python2" | "python3" => Some("PY"),
        "node" | "nodejs" | "deno" | "bun" => Some("JS"),
        "ruby" => Some("RB"),
        "perl" => Some("PL"),
        "php" => Some("PHP"),
        "lua" => Some("LUA"),
        "pwsh" | "powershell" => Some("PS1"),
        _ if lower.starts_with("python3.") => Some("PY"),
        _ => None,
    }
}

fn looks_like_json(trimmed: &str, is_complete_file: bool) -> bool {
    let bytes = trimmed.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if first != b'{' && first != b'[' {
        return false;
    }
    validate_json(trimmed, !is_complete_file)
}

fn validate_json(input: &str, allow_truncated: bool) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Status {
        Ok,
        Truncated,
        Err,
    }

    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
        allow_truncated: bool,
    }

    impl<'a> Parser<'a> {
        fn eof_status(&self) -> Status {
            if self.allow_truncated {
                Status::Truncated
            } else {
                Status::Err
            }
        }

        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
        }

        fn parse_value(&mut self) -> Status {
            self.skip_ws();
            if self.depth > 64 {
                return Status::Err;
            }
            if self.pos >= self.bytes.len() {
                return self.eof_status();
            }
            match self.bytes[self.pos] {
                b'{' => self.parse_object(),
                b'[' => self.parse_array(),
                b'"' => self.parse_string(),
                b't' => self.consume_literal(b"true"),
                b'f' => self.consume_literal(b"false"),
                b'n' => self.consume_literal(b"null"),
                b'-' | b'0'..=b'9' => self.parse_number(),
                _ => Status::Err,
            }
        }

        fn parse_object(&mut self) -> Status {
            self.pos += 1;
            self.depth += 1;
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return self.eof_status();
            }
            if self.bytes[self.pos] == b'}' {
                self.pos += 1;
                self.depth -= 1;
                return Status::Ok;
            }
            loop {
                self.skip_ws();
                if self.pos >= self.bytes.len() {
                    return self.eof_status();
                }
                match self.parse_string() {
                    Status::Ok => {}
                    other => return other,
                }
                self.skip_ws();
                if self.pos >= self.bytes.len() {
                    return self.eof_status();
                }
                if self.bytes[self.pos] != b':' {
                    return Status::Err;
                }
                self.pos += 1;
                match self.parse_value() {
                    Status::Ok => {}
                    other => return other,
                }
                self.skip_ws();
                if self.pos >= self.bytes.len() {
                    return self.eof_status();
                }
                match self.bytes[self.pos] {
                    b',' => self.pos += 1,
                    b'}' => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Status::Ok;
                    }
                    _ => return Status::Err,
                }
            }
        }

        fn parse_array(&mut self) -> Status {
            self.pos += 1;
            self.depth += 1;
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return self.eof_status();
            }
            if self.bytes[self.pos] == b']' {
                self.pos += 1;
                self.depth -= 1;
                return Status::Ok;
            }
            loop {
                match self.parse_value() {
                    Status::Ok => {}
                    other => return other,
                }
                self.skip_ws();
                if self.pos >= self.bytes.len() {
                    return self.eof_status();
                }
                match self.bytes[self.pos] {
                    b',' => self.pos += 1,
                    b']' => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Status::Ok;
                    }
                    _ => return Status::Err,
                }
            }
        }

        fn parse_string(&mut self) -> Status {
            if self.pos >= self.bytes.len() {
                return self.eof_status();
            }
            if self.bytes[self.pos] != b'"' {
                return Status::Err;
            }
            self.pos += 1;
            while self.pos < self.bytes.len() {
                match self.bytes[self.pos] {
                    b'"' => {
                        self.pos += 1;
                        return Status::Ok;
                    }
                    b'\\' => {
                        self.pos += 1;
                        if self.pos >= self.bytes.len() {
                            return self.eof_status();
                        }
                        match self.bytes[self.pos] {
                            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                                self.pos += 1;
                            }
                            b'u' => {
                                let rem = &self.bytes[self.pos + 1..];
                                if rem.len() < 4 {
                                    if self.allow_truncated
                                        && rem.iter().all(|b| b.is_ascii_hexdigit())
                                    {
                                        self.pos = self.bytes.len();
                                        return Status::Truncated;
                                    }
                                    return Status::Err;
                                }
                                if !rem[..4].iter().all(|b| b.is_ascii_hexdigit()) {
                                    return Status::Err;
                                }
                                self.pos += 5;
                            }
                            _ => return Status::Err,
                        }
                    }
                    b if b < 0x20 => return Status::Err,
                    _ => self.pos += 1,
                }
            }
            self.eof_status()
        }

        fn consume_literal(&mut self, lit: &[u8]) -> Status {
            let rem = &self.bytes[self.pos..];
            if rem.starts_with(lit) {
                self.pos += lit.len();
                Status::Ok
            } else if self.allow_truncated && rem.len() < lit.len() && lit.starts_with(rem) {
                self.pos = self.bytes.len();
                Status::Truncated
            } else {
                Status::Err
            }
        }

        fn parse_number(&mut self) -> Status {
            if self.bytes[self.pos] == b'-' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return self.eof_status();
                }
            }
            if self.bytes[self.pos] == b'0' {
                self.pos += 1;
            } else if self.bytes[self.pos].is_ascii_digit() {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            } else {
                return Status::Err;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return self.eof_status();
                }
                if !self.bytes[self.pos].is_ascii_digit() {
                    return Status::Err;
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return self.eof_status();
                }
                if matches!(self.bytes[self.pos], b'+' | b'-') {
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        return self.eof_status();
                    }
                }
                if !self.bytes[self.pos].is_ascii_digit() {
                    return Status::Err;
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            Status::Ok
        }
    }

    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
        allow_truncated,
    };
    match parser.parse_value() {
        Status::Ok => {
            parser.skip_ws();
            parser.pos == parser.bytes.len()
        }
        Status::Truncated => allow_truncated,
        Status::Err => false,
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_zip_entry(name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored (method 0)
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // comp size
        out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // uncomp size
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name);
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn detects_common_binary_magic_headers() {
        assert_eq!(
            detect_file_type_from_bytes(b"\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR"),
            Some("PNG")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\xFF\xD8\xFF\xE0\x00\x10JFIF"),
            Some("JPEG")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"GIF89a\x01\x00\x01\x00"),
            Some("GIF")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"RIFF\x24\x00\x00\x00WEBPVP8 "),
            Some("WEBP")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"RIFF\x24\x00\x00\x00WAVEfmt "),
            Some("WAV")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"RIFF\x24\x00\x00\x00AVI LIST"),
            Some("AVI")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3"),
            Some("PDF")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x1F\x8B\x08\x00\x00\x00\x00\x00"),
            Some("GZ")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\xFD7zXZ\x00\x00\x04"),
            Some("XZ")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x28\xB5\x2F\xFD\x00\x00"),
            Some("ZSTD")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"7z\xBC\xAF\x27\x1C\x00\x04"),
            Some("7Z")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"Rar!\x1A\x07\x01\x00\x00"),
            Some("RAR")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x7FELF\x02\x01\x01\x00"),
            Some("ELF")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x00asm\x01\x00\x00\x00"),
            Some("WASM")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"SQLite format 3\x00\x10\x00"),
            Some("SQLITE")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"fLaC\x00\x00\x00\x22"),
            Some("FLAC")
        );
        assert_eq!(detect_file_type_from_bytes(b"OggS\x00\x02"), Some("OGG"));
        assert_eq!(
            detect_file_type_from_bytes(b"ID3\x03\x00\x00\x00\x00\x00\x21"),
            Some("MP3")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x1A\x45\xDF\xA3\x9F\x42\x86\x81\x01webm"),
            Some("WEBM")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x1A\x45\xDF\xA3\x9F\x42\x86\x81\x01matroska"),
            Some("MKV")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"wOF2\x00\x01\x00\x00"),
            Some("WOFF2")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D"),
            Some("CLASS")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\xCA\xFE\xBA\xBE\x00\x00\x00\x02"),
            Some("MACH-O")
        );

        let mut tar = vec![0u8; 512];
        tar[257..263].copy_from_slice(b"ustar\x00");
        assert_eq!(detect_file_type_from_bytes(&tar), Some("TAR"));

        let mut pe = vec![0u8; 128];
        pe[..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\x00\x00");
        assert_eq!(detect_file_type_from_bytes(&pe), Some("PE"));
    }

    #[test]
    fn detects_iso_bmff_and_zip_container_subtypes() {
        assert_eq!(
            detect_file_type_from_bytes(b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41"),
            Some("MP4")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x00\x00\x00\x14ftypqt  \x00\x00\x02\x00qt  "),
            Some("MOV")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x00\x00\x00\x1Cftypavif\x00\x00\x00\x00avifmif1"),
            Some("AVIF")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00heic"),
            Some("HEIC")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A "),
            Some("M4A")
        );

        let mut docx = make_zip_entry(b"[Content_Types].xml", b"<Types/>");
        docx.extend_from_slice(&make_zip_entry(b"word/document.xml", b"<w:document/>"));
        assert_eq!(detect_file_type_from_bytes(&docx), Some("DOCX"));

        let xlsx = make_zip_entry(b"xl/workbook.xml", b"<workbook/>");
        assert_eq!(detect_file_type_from_bytes(&xlsx), Some("XLSX"));

        let pptx = make_zip_entry(b"ppt/presentation.xml", b"<p:presentation/>");
        assert_eq!(detect_file_type_from_bytes(&pptx), Some("PPTX"));

        let jar = make_zip_entry(b"META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n");
        assert_eq!(detect_file_type_from_bytes(&jar), Some("JAR"));

        let apk = make_zip_entry(b"AndroidManifest.xml", b"\x03\x00\x08\x00");
        assert_eq!(detect_file_type_from_bytes(&apk), Some("APK"));

        let epub = make_zip_entry(b"mimetype", b"application/epub+zip");
        assert_eq!(detect_file_type_from_bytes(&epub), Some("EPUB"));

        let plain_zip = make_zip_entry(b"hello.txt", b"hello");
        assert_eq!(detect_file_type_from_bytes(&plain_zip), Some("ZIP"));
    }

    #[test]
    fn detects_structured_and_plain_text_and_rejects_unknown_binary() {
        assert_eq!(
            detect_file_type_from_bytes(b"{\"host\": \"prod\", \"port\": 22}"),
            Some("JSON")
        );
        assert_eq!(detect_file_type_from_bytes(b"[1, 2, 3]"), Some("JSON"));
        assert_eq!(
            detect_file_type_from_bytes(b"[section]\nkey = value\n"),
            Some("TXT")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"<!DOCTYPE html><html><body>hi</body></html>"),
            Some("HTML")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"<?xml version=\"1.0\"?><root/>"),
            Some("XML")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"<?xml version=\"1.0\"?><svg viewBox=\"0 0 10 10\"/>"),
            Some("SVG")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"#!/usr/bin/env bash\necho ok\n"),
            Some("SH")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"#!/usr/bin/python3\nprint('ok')\n"),
            Some("PY")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"#!/usr/bin/env node\nconsole.log(1)\n"),
            Some("JS")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\n"),
            Some("PEM")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"server { listen 80; }\n"),
            Some("TXT")
        );
        assert_eq!(
            detect_file_type_from_bytes("你好，世界\n".as_bytes()),
            Some("TXT")
        );
        assert_eq!(detect_file_type_from_bytes(b"MZ is just text"), Some("TXT"));
        assert_eq!(
            detect_file_type_from_bytes(b"BM is also just text"),
            Some("TXT")
        );

        // Truncated large JSON buffer (exactly FILE_TYPE_PROBE_MAX_BYTES) still detects as JSON.
        let mut big_json = b"{\"items\": [\"hello\", \"".to_vec();
        big_json.resize(FILE_TYPE_PROBE_MAX_BYTES, b'a');
        assert_eq!(detect_file_type_from_bytes(&big_json), Some("JSON"));

        // >= 4 KiB log/text files starting with `[timestamp]` / `[pid]` / `{}\n...` MUST NOT be
        // misclassified as JSON.
        for non_json_prefix in [
            &b"[2026-04-01 12:00:00] INFO server started "[..],
            &b"[0.000000] Linux version 6.8.0 "[..],
            &b"[12345] worker started cleanly "[..],
            &b"[true_story] line 1\n"[..],
            &b"{}\nnot json trailing text\n"[..],
        ] {
            let mut buf = non_json_prefix.to_vec();
            buf.resize(FILE_TYPE_PROBE_MAX_BYTES, b'x');
            assert_eq!(
                detect_file_type_from_bytes(&buf),
                Some("TXT"),
                "prefix {:?} must classify as TXT, not JSON",
                std::str::from_utf8(non_json_prefix)
            );
        }

        // Truncated UTF-8 multi-byte character ONLY tolerated at full probe boundary.
        let mut truncated_utf8 = vec![b'a'; FILE_TYPE_PROBE_MAX_BYTES - 1];
        truncated_utf8.push(0xE4); // first byte of 3-byte UTF-8 char
        assert_eq!(detect_file_type_from_bytes(&truncated_utf8), Some("TXT"));
        assert_eq!(detect_file_type_from_bytes(b"\xC2"), None);
        assert_eq!(detect_file_type_from_bytes(b"\xE4\xB8"), None);
        assert_eq!(detect_file_type_from_bytes(b"abc\xF0\x9F"), None);

        // UTF-16 LE BOM text with surrogate pair split across the 4096-byte probe boundary.
        let mut utf16_split = vec![0xFF, 0xFE];
        while utf16_split.len() < FILE_TYPE_PROBE_MAX_BYTES - 2 {
            utf16_split.extend_from_slice(&[b'A', 0]);
        }
        // Trailing unpaired high surrogate `0xD83D` (LE: 0x3D, 0xD8) at bytes 4094..4096.
        utf16_split.extend_from_slice(&0xD83Du16.to_le_bytes());
        assert_eq!(utf16_split.len(), FILE_TYPE_PROBE_MAX_BYTES);
        assert_eq!(detect_file_type_from_bytes(&utf16_split), Some("TXT"));

        // AVIF with `major_brand = "mif1"` and compatible `"avif"` classifies as AVIF, not HEIC.
        assert_eq!(
            detect_file_type_from_bytes(b"\x00\x00\x00\x1Cftypmif1\x00\x00\x00\x00mif1avif"),
            Some("AVIF")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x00\x00\x00\x14ftypjp2 \x00\x00\x00\x00jp2 "),
            Some("JP2")
        );
        assert_eq!(
            detect_file_type_from_bytes(b"\x00\x00\x00\x14ftypXXXX\x00\x00\x00\x00YYYY"),
            None
        );

        // Empty and unrecognized binary -> None ("未知类型").
        assert_eq!(detect_file_type_from_bytes(b""), None);
        assert_eq!(
            detect_file_type_from_bytes(b"\x01\x02\x00\xFF\xFE\x99\xAA"),
            None
        );
    }
}
