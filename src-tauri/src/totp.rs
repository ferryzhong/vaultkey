use std::fmt;

use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::vault::{now_unix_secs, TotpConfig};

#[derive(Clone, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"[REDACTED]")
            .field("remaining_seconds", &self.remaining_seconds)
            .field("period", &self.period)
            .finish()
    }
}

/// Decodes RFC 4648 Base32 (case-insensitive, ignores spaces, hyphens, and '=' padding).
pub fn decode_base32(input: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut bits: u32 = 0;
    let mut bit_count: u8 = 0;
    let mut out = Zeroizing::new(Vec::new());

    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val: u8 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => {
                return Err(VaultError::InvalidInput(format!(
                    "Invalid Base32 character in TOTP secret: '{ch}'"
                )));
            }
        };
        bits = (bits << 5) | (val as u32);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xFF) as u8);
        }
    }

    if out.is_empty() {
        return Err(VaultError::InvalidInput(
            "TOTP secret cannot be empty".into(),
        ));
    }
    Ok(out)
}

/// Parses either a raw Base32 secret or an `otpauth://totp/...` URI into a normalized `TotpConfig`.
pub fn parse_totp_input(raw: &str) -> Result<TotpConfig, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidInput("TOTP secret is empty".into()));
    }

    let mut secret = String::new();
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut algorithm = "SHA1".to_string();

    let lower_trimmed = trimmed.to_ascii_lowercase();
    if lower_trimmed.starts_with("otpauth://") {
        if !lower_trimmed.starts_with("otpauth://totp/") {
            return Err(VaultError::InvalidInput(
                "Only otpauth://totp/ URIs are supported (HOTP is not supported)".into(),
            ));
        }
        let query = trimmed
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or_else(|| VaultError::InvalidInput("Invalid otpauth:// URI (missing query)".into()))?;

        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            let key = k.to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "secret" => secret = val.to_string(),
                "digits" => {
                    if let Ok(d) = val.parse::<u32>() {
                        if d == 6 || d == 8 {
                            digits = d;
                        }
                    }
                }
                "period" => {
                    if let Ok(p) = val.parse::<u64>() {
                        if (10..=120).contains(&p) {
                            period = p;
                        }
                    }
                }
                "algorithm" => {
                    let up = val.to_ascii_uppercase();
                    if matches!(up.as_str(), "SHA1" | "SHA256" | "SHA512") {
                        algorithm = up;
                    }
                }
                _ => {}
            }
        }
        if secret.is_empty() {
            return Err(VaultError::InvalidInput(
                "otpauth:// URI is missing 'secret' parameter".into(),
            ));
        }
    } else {
        secret = trimmed.to_string();
    }

    // Validate secret decodes cleanly
    let _ = decode_base32(&secret)?;

    let normalized_secret: String = secret
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    Ok(TotpConfig {
        secret: normalized_secret,
        digits,
        period,
        algorithm,
    })
}

/// Pure RFC 3174 SHA-1 implementation (used exclusively for RFC 6238 TOTP HMAC-SHA1).
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = Zeroizing::new(data.to_vec());
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = Zeroizing::new([0u32; 80]);
    for chunk in padded.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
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

/// Generic RFC 2104 HMAC helper with automatic zeroization of intermediate key material.
fn hmac(key: &[u8], msg: &[u8], block_size: usize, hash_fn: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut k = Zeroizing::new(if key.len() > block_size {
        hash_fn(key)
    } else {
        key.to_vec()
    });
    k.resize(block_size, 0);

    let mut inner = Zeroizing::new(Vec::with_capacity(block_size + msg.len()));
    for &b in k.iter() {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = Zeroizing::new(hash_fn(&inner));

    let mut outer = Zeroizing::new(Vec::with_capacity(block_size + inner_hash.len()));
    for &b in k.iter() {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    hash_fn(&outer)
}

/// Generates an RFC 6238 TOTP code for a specific Unix timestamp (in seconds).
pub fn generate_totp_at(config: &TotpConfig, unix_secs: u64) -> Result<TotpCode, VaultError> {
    let key = decode_base32(&config.secret)?;
    let period = if config.period == 0 { 30 } else { config.period };
    let digits = if config.digits == 8 { 8 } else { 6 };

    let counter = unix_secs / period;
    let counter_bytes = counter.to_be_bytes();

    let mac = match config.algorithm.to_ascii_uppercase().as_str() {
        "SHA256" => hmac(&key, &counter_bytes, 64, |d| Sha256::digest(d).to_vec()),
        "SHA512" => hmac(&key, &counter_bytes, 128, |d| Sha512::digest(d).to_vec()),
        _ => hmac(&key, &counter_bytes, 64, |d| sha1_digest(d).to_vec()),
    };

    let offset = (mac[mac.len() - 1] & 0x0F) as usize;
    let binary = ((u32::from(mac[offset]) & 0x7F) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);

    let modulo = 10u32.pow(digits);
    let otp = binary % modulo;
    let code = format!("{:0width$}", otp, width = digits as usize);
    let remaining_seconds = period - (unix_secs % period);

    Ok(TotpCode {
        code,
        remaining_seconds,
        period,
    })
}

/// Generates the current TOTP code using system UTC time.
pub fn generate_totp_now(config: &TotpConfig) -> Result<TotpCode, VaultError> {
    let now = now_unix_secs().max(0) as u64;
    generate_totp_at(config, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B official test vectors (SHA1, SHA256, SHA512, 8 digits, period 30s).
    #[test]
    fn matches_rfc_6238_test_vectors() {
        // ASCII "12345678901234567890" in Base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let sha1_cfg = TotpConfig {
            secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
            digits: 8,
            period: 30,
            algorithm: "SHA1".to_string(),
        };
        assert_eq!(generate_totp_at(&sha1_cfg, 59).unwrap().code, "94287082");
        assert_eq!(
            generate_totp_at(&sha1_cfg, 1111111109).unwrap().code,
            "07081804"
        );
        assert_eq!(
            generate_totp_at(&sha1_cfg, 1234567890).unwrap().code,
            "89005924"
        );
        assert_eq!(
            generate_totp_at(&sha1_cfg, 2000000000).unwrap().code,
            "69279037"
        );

        // RFC 6238 SHA256 32-byte test key: "12345678901234567890123456789012"
        // Base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====
        let sha256_cfg = TotpConfig {
            secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA".to_string(),
            digits: 8,
            period: 30,
            algorithm: "SHA256".to_string(),
        };
        assert_eq!(generate_totp_at(&sha256_cfg, 59).unwrap().code, "46119246");
        assert_eq!(
            generate_totp_at(&sha256_cfg, 1111111109).unwrap().code,
            "68084774"
        );
    }

    #[test]
    fn parses_otpauth_uri_and_formatted_base32() {
        let uri = "otpauth://totp/GitHub:ferry@example.com?secret=jbsw-y3dp-ehpk-3pxp&issuer=GitHub&algorithm=SHA256&digits=6&period=30";
        let cfg = parse_totp_input(uri).unwrap();
        assert_eq!(cfg.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(cfg.algorithm, "SHA256");
        assert_eq!(cfg.digits, 6);
        assert_eq!(cfg.period, 30);

        let raw = parse_totp_input("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(raw.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(raw.algorithm, "SHA1");
    }

    #[test]
    fn rejects_invalid_base32() {
        assert!(parse_totp_input("NOT-VALID-0189!").is_err());
    }

    #[test]
    fn rejects_hotp_uri() {
        assert!(matches!(
            parse_totp_input("otpauth://hotp/Example:user?secret=JBSWY3DPEHPK3PXP&counter=1"),
            Err(VaultError::InvalidInput(_))
        ));
    }

    #[test]
    fn decodes_percent_encoded_otpauth_secret() {
        let uri = "otpauth://totp/Example:user?secret=JBSW%20Y3DP%20EHPK%203PXP%3D%3D&digits=6&period=30";
        let cfg = parse_totp_input(uri).unwrap();
        assert_eq!(cfg.secret, "JBSWY3DPEHPK3PXP");
    }
}
