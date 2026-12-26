//! Pure RFC 4648 Base32 validation and RFC 6238 SHA-1 6-digit TOTP preview helpers for
//! Tier-2 UI crates (zero extra dependencies, `#![forbid(unsafe_code)]`, zeroized key buffers).

#![forbid(unsafe_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

/// Standard RFC 6238 TOTP step period in seconds.
pub const TOTP_PERIOD_SECS: u64 = 30;

/// Validates a Base32-encoded TOTP secret (case-insensitive; ignores whitespace, `-`, and `=`).
pub fn validate_totp_base32(encoded: &str) -> Result<(), String> {
    let _ = decode_base32_totp_secret(encoded)?;
    Ok(())
}

/// Computes `(6-digit code, remaining_secs)` (`1..=30`) for `encoded` at `unix_secs`.
pub fn totp_preview_at(encoded: &str, unix_secs: u64) -> Result<(String, u64), String> {
    let key = decode_base32_totp_secret(encoded)?;
    let counter = unix_secs / TOTP_PERIOD_SECS;
    let digest = hmac_sha1(&key, &counter.to_be_bytes());
    let offset = usize::from(digest[19] & 0x0f);
    let binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let code = format!("{:06}", binary % 1_000_000);
    let remaining = TOTP_PERIOD_SECS - (unix_secs % TOTP_PERIOD_SECS);
    Ok((code, remaining))
}

/// Computes `(6-digit code, remaining_secs)` (`1..=30`) for `encoded` at the current system time.
pub fn totp_preview_now(encoded: &str) -> Result<(String, u64), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "系统时间异常，无法生成动态验证码".to_owned())?
        .as_secs();
    totp_preview_at(encoded, now)
}

/// Returns the remaining seconds (`1..=30`) in the current 30-second TOTP window.
pub fn totp_remaining_secs_now() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    TOTP_PERIOD_SECS - (now % TOTP_PERIOD_SECS)
}

fn decode_base32_totp_secret(encoded: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let normalized = Zeroizing::new(
        encoded
            .chars()
            .filter(|ch| !ch.is_whitespace() && *ch != '-' && *ch != '=')
            .map(|ch| ch.to_ascii_uppercase())
            .collect::<String>(),
    );

    if normalized.is_empty() {
        return Err("TOTP 密钥不能为空".to_owned());
    }

    // RFC 4648 unpadded Base32 valid lengths mod 8 are 0, 2, 4, 5, 7.
    if matches!(normalized.len() % 8, 1 | 3 | 6) {
        return Err("TOTP 密钥不是有效的 Base32 编码".to_owned());
    }

    let mut out = Zeroizing::new(Vec::with_capacity((normalized.len() * 5) / 8));
    let mut bit_buf: u32 = 0;
    let mut bits_in_buf: u8 = 0;

    for byte in normalized.bytes() {
        let val: u32 = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'2'..=b'7' => u32::from(byte - b'2' + 26),
            _ => return Err("TOTP 密钥包含无效字符，请使用 Base32 字符（A-Z、2-7）".to_owned()),
        };
        bit_buf = (bit_buf << 5) | val;
        bits_in_buf += 5;
        if bits_in_buf >= 8 {
            bits_in_buf -= 8;
            out.push(((bit_buf >> bits_in_buf) & 0xff) as u8);
        }
    }

    if bits_in_buf > 0 {
        let mask = (1u32 << bits_in_buf) - 1;
        if (bit_buf & mask) != 0 {
            return Err("TOTP 密钥不是有效的 Base32 编码".to_owned());
        }
    }

    if out.is_empty() {
        return Err("TOTP 密钥解码结果不能为空".to_owned());
    }

    Ok(out)
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let hashed = sha1_digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_LEN]);
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_input = Zeroizing::new(Vec::with_capacity(BLOCK_LEN + msg.len()));
    inner_input.extend_from_slice(&*ipad);
    inner_input.extend_from_slice(msg);
    let inner_hash = sha1_digest(&inner_input);

    let mut outer_input = Zeroizing::new([0u8; BLOCK_LEN + 20]);
    outer_input[..BLOCK_LEN].copy_from_slice(&*opad);
    outer_input[BLOCK_LEN..].copy_from_slice(&inner_hash);
    sha1_digest(&*outer_input)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Zeroizing::new(Vec::with_capacity(data.len() + 72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = Zeroizing::new([0u32; 80]);
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let base = i * 4;
            *word = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent RFC 6238 Appendix B SHA-1 test vectors (6-digit suffix of 8-digit vectors).
    #[test]
    fn totp_preview_matches_rfc6238_appendix_b_sha1_vectors_and_countdown() {
        // Base32("12345678901234567890") = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let secret = "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq====";
        let cases: &[(u64, &str, u64)] = &[
            (59, "287082", 1),
            (1_111_111_109, "081804", 1),
            (1_111_111_111, "050471", 29),
            (1_234_567_890, "005924", 30),
            (2_000_000_000, "279037", 10),
            (20_000_000_000, "353130", 10),
        ];

        for &(ts, expected_code, expected_rem) in cases {
            let (code, rem) = totp_preview_at(secret, ts).expect("valid base32 totp");
            assert_eq!(code, expected_code, "code mismatch at t={ts}");
            assert_eq!(rem, expected_rem, "remaining mismatch at t={ts}");
        }
    }

    #[test]
    fn validate_totp_base32_rejects_empty_invalid_chars_and_bad_lengths() {
        assert!(validate_totp_base32("JBSWY3DPEHPK3PXP").is_ok());
        assert!(validate_totp_base32("jbsw-y3dp ehpk 3pxp===").is_ok());
        assert!(validate_totp_base32("   ").is_err());
        assert!(validate_totp_base32("!!!bad!!!").is_err());
        assert!(validate_totp_base32("A").is_err());
        assert!(validate_totp_base32("ABC").is_err());
        assert!(validate_totp_base32("1890").is_err());
    }
}
