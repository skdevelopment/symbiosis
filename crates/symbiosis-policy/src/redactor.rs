use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Zeroized secret string wrapper that never leaks its contents via `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Summary of secrets redacted from a text buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionReport {
    pub redacted_text: String,
    pub cards_redacted: usize,
    pub ibans_redacted: usize,
    pub tokens_redacted: usize,
    pub pem_blocks_redacted: usize,
}

impl RedactionReport {
    pub fn total_redactions(&self) -> usize {
        self.cards_redacted + self.ibans_redacted + self.tokens_redacted + self.pem_blocks_redacted
    }
}

/// Deterministic privacy redactor scrubbing Luhn credit cards, mod-97 IBANs,
/// common API keys, JWTs, and PEM private key blocks.
#[derive(Debug, Default, Clone)]
pub struct PrivacyRedactor;

const API_TOKEN_PREFIXES: &[&str] = &[
    "sk-ant-",
    "sk-proj-",
    "sk_live_",
    "rk_live_",
    "sk-",
    "ghp_",
    "gho_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "xoxp-",
    "glpat-",
];

impl PrivacyRedactor {
    pub fn new() -> Self {
        Self
    }

    pub fn redact(&self, input: &str) -> RedactionReport {
        let (after_pem, pem_blocks_redacted) = redact_pem_blocks(input);
        let (after_cards, cards_redacted) = redact_luhn_cards(&after_pem);
        let (after_ibans, ibans_redacted) = redact_ibans(&after_cards);
        let (redacted_text, tokens_redacted) = redact_tokens(&after_ibans);

        RedactionReport {
            redacted_text,
            cards_redacted,
            ibans_redacted,
            tokens_redacted,
            pem_blocks_redacted,
        }
    }
}

/// Validates a digit sequence using the Luhn checksum algorithm (ISO/IEC 7812).
pub fn is_valid_luhn(digits: &str) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

/// Validates an IBAN string (spaces stripped) using ISO 13616 mod-97 checksum.
pub fn is_valid_iban(candidate: &str) -> bool {
    let compact: String = candidate
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let bytes = compact.as_bytes();
    if !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }
    if !bytes[4..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }

    // Rearrange first 4 chars to end and compute mod 97 incrementally.
    let mut rem: u32 = 0;
    for &b in bytes[4..].iter().chain(&bytes[..4]) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else {
            let val = u32::from(b - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    rem == 1
}

fn redact_pem_blocks(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut count = 0;

    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        let after_begin = &rest[start..];
        let is_private_or_ssh = after_begin.starts_with("-----BEGIN PRIVATE KEY-----")
            || after_begin.starts_with("-----BEGIN RSA PRIVATE KEY-----")
            || after_begin.starts_with("-----BEGIN EC PRIVATE KEY-----")
            || after_begin.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----");

        if is_private_or_ssh {
            if let Some(end_marker) = after_begin.find("-----END ") {
                let tail = &after_begin[end_marker..];
                if let Some(close_rel) = tail.find("-----")
                    && let Some(end_dashes) = tail[close_rel + 5..].find("-----")
                {
                    let block_len = end_marker + close_rel + 5 + end_dashes + 5;
                    out.push_str("[REDACTED_PEM_KEY]");
                    count += 1;
                    rest = &after_begin[block_len..];
                    continue;
                }
            } else {
                // No closing PEM footer exists anywhere in the remainder; copy verbatim in O(n).
                out.push_str(after_begin);
                return (out, count);
            }
        }

        out.push_str("-----BEGIN ");
        rest = &after_begin["-----BEGIN ".len()..];
    }

    out.push_str(rest);
    (out, count)
}

fn redact_luhn_cards(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut count = 0;

    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut j = i;
            let mut digits = String::with_capacity(20);
            let mut last_digit_end = i;
            let mut exceeded_max_card_len = false;
            while j < bytes.len() {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    if digits.len() >= 19 {
                        exceeded_max_card_len = true;
                        break;
                    }
                    digits.push(char::from(b));
                    last_digit_end = j + 1;
                    j += 1;
                } else if (b == b' ' || b == b'-')
                    && j + 1 < bytes.len()
                    && bytes[j + 1].is_ascii_digit()
                {
                    j += 1;
                } else {
                    break;
                }
            }
            let boundary_ok = !exceeded_max_card_len
                && (last_digit_end == bytes.len()
                    || !bytes[last_digit_end].is_ascii_alphanumeric());
            if boundary_ok && is_valid_luhn(&digits) {
                out.push_str("[REDACTED_CARD]");
                count += 1;
                i = last_digit_end;
                continue;
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, count)
}

fn redact_ibans(input: &str) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut count = 0;

    while i < bytes.len() {
        if i + 4 <= bytes.len()
            && bytes[i].is_ascii_uppercase()
            && bytes[i + 1].is_ascii_uppercase()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i;
            let mut compact_len = 0;
            let mut last_alnum_end = i;
            while j < bytes.len() && compact_len <= 34 {
                let b = bytes[j];
                if b.is_ascii_uppercase() || b.is_ascii_digit() {
                    compact_len += 1;
                    last_alnum_end = j + 1;
                    j += 1;
                } else if b == b' '
                    && j + 1 < bytes.len()
                    && (bytes[j + 1].is_ascii_uppercase() || bytes[j + 1].is_ascii_digit())
                {
                    j += 1;
                } else {
                    break;
                }
            }
            let candidate = &input[i..last_alnum_end];
            if is_valid_iban(candidate) {
                out.push_str("[REDACTED_IBAN]");
                count += 1;
                i = last_alnum_end;
                continue;
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, count)
}

fn redact_tokens(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0;
    let mut idx = 0;

    while idx < input.len() {
        let slice = &input[idx..];
        let token_len = slice
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}' | '=' | ':')
            })
            .unwrap_or(slice.len());

        if token_len == 0 {
            let ch = slice.chars().next().expect("char");
            out.push(ch);
            idx += ch.len_utf8();
            continue;
        }

        let token = &slice[..token_len];
        let cleaned = token.trim_start_matches(['(', '{', '[']);
        let prefix_pad = token.len() - cleaned.len();

        if looks_like_secret_token(cleaned) {
            out.push_str(&token[..prefix_pad]);
            out.push_str("[REDACTED_TOKEN]");
            count += 1;
        } else {
            out.push_str(token);
        }
        idx += token_len;
    }

    (out, count)
}

fn looks_like_secret_token(token: &str) -> bool {
    if is_jwt(token) {
        return true;
    }
    for prefix in API_TOKEN_PREFIXES {
        if let Some(rest) = token.strip_prefix(prefix)
            && rest.len() >= 12
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return true;
        }
    }
    false
}

fn is_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    h.starts_with("eyJ")
        && p.starts_with("eyJ")
        && s.len() >= 8
        && [h, p, s].into_iter().all(|seg| {
            seg.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_and_display() {
        let s = SecretString::new("super-secret-api-key");
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        assert_eq!(s.expose(), "super-secret-api-key");
    }

    #[test]
    fn redacts_valid_luhn_card_but_ignores_invalid_digits() {
        let redactor = PrivacyRedactor::new();
        let report = redactor.redact("Pay with 4532-0151-1283-0366 or ref 1234-5678-9012-3456");
        assert_eq!(report.cards_redacted, 1);
        assert!(report.redacted_text.contains("[REDACTED_CARD]"));
        assert!(report.redacted_text.contains("1234-5678-9012-3456"));
    }

    #[test]
    fn redacts_iban_api_keys_jwt_and_pem() {
        let redactor = PrivacyRedactor::new();
        let text = concat!(
            "IBAN DE89 3704 0044 0532 0130 00 ",
            "key sk-proj-AbCdEfGhIjKlMnOpQrStUv1234 ",
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signature123456 ",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\n-----END PRIVATE KEY-----"
        );
        let report = redactor.redact(text);
        assert_eq!(report.ibans_redacted, 1);
        assert_eq!(report.tokens_redacted, 2);
        assert_eq!(report.pem_blocks_redacted, 1);
        assert!(!report.redacted_text.contains("DE89"));
        assert!(!report.redacted_text.contains("sk-proj-"));
        assert!(!report.redacted_text.contains("eyJhbGciOi"));
        assert!(!report.redacted_text.contains("MIIEvQIB"));
    }
}
