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
    "pk_live_",
    "sk-",
    "gsk_",
    "xai-",
    "hf_",
    "csk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "AKIA",
    "ASIA",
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

/// Validates an IBAN string (spaces/hyphens stripped, ASCII case-insensitive) using ISO 13616
/// mod-97 checksum.
pub fn is_valid_iban(candidate: &str) -> bool {
    let compact: String = candidate
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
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

fn find_complete_pem_end(after_begin: &str) -> Option<usize> {
    let end_start = after_begin.find("-----END ")?;
    let after_end_prefix = end_start + "-----END ".len();
    let close_dashes = after_begin[after_end_prefix..].find("-----")?;
    Some(after_end_prefix + close_dashes + 5)
}

fn redact_pem_blocks(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut count = 0;

    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        let after_begin = &rest[start..];
        let is_private_or_ssh = after_begin.starts_with("-----BEGIN PRIVATE KEY-----")
            || after_begin.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----")
            || after_begin.starts_with("-----BEGIN RSA PRIVATE KEY-----")
            || after_begin.starts_with("-----BEGIN DSA PRIVATE KEY-----")
            || after_begin.starts_with("-----BEGIN EC PRIVATE KEY-----")
            || after_begin.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
            || after_begin.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----");

        if is_private_or_ssh {
            if let Some(block_len) = find_complete_pem_end(after_begin) {
                out.push_str("[REDACTED_PEM_KEY]");
                count += 1;
                rest = &after_begin[block_len..];
                continue;
            }
            // No complete closing PEM footer exists anywhere in the remainder; copy verbatim in O(n).
            out.push_str(after_begin);
            return (out, count);
        }

        out.push_str("-----BEGIN ");
        rest = &after_begin["-----BEGIN ".len()..];
    }

    out.push_str(rest);
    (out, count)
}

fn ends_with_bounded_ascii_token(prefix: &[u8], token: &[u8]) -> bool {
    if prefix.len() < token.len() {
        return false;
    }
    let split = prefix.len() - token.len();
    if !prefix[split..].eq_ignore_ascii_case(token) {
        return false;
    }
    split == 0 || !prefix[split - 1].is_ascii_alphanumeric()
}

fn is_internal_call_id_prefix(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    ends_with_bounded_ascii_token(bytes, b"function-call-")
        || ends_with_bounded_ascii_token(bytes, b"function_call_")
        || ends_with_bounded_ascii_token(bytes, b"tool-call-")
        || ends_with_bounded_ascii_token(bytes, b"tool_call_")
        || ends_with_bounded_ascii_token(bytes, b"call_")
        || ends_with_bounded_ascii_token(bytes, b"call-")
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
            // Do not corrupt internal Gemini/tool-call identifiers like
            // `id=function-call-4532015112830366` when an unbroken numeric suffix happens to
            // satisfy the Luhn mod-10 checksum.
            let is_unbroken_call_id =
                (last_digit_end - i) == digits.len() && is_internal_call_id_prefix(&input[..i]);
            if boundary_ok && !is_unbroken_call_id && is_valid_luhn(&digits) {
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
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1].is_ascii_alphabetic()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i;
            let mut compact_len = 0;
            let mut best_valid_end: Option<usize> = None;
            while j < bytes.len() && compact_len <= 34 {
                let b = bytes[j];
                if b.is_ascii_alphanumeric() {
                    compact_len += 1;
                    let last_alnum_end = j + 1;
                    j += 1;
                    if compact_len >= 15
                        && (last_alnum_end == bytes.len()
                            || !bytes[last_alnum_end].is_ascii_alphanumeric())
                        && is_valid_iban(&input[i..last_alnum_end])
                    {
                        best_valid_end = Some(last_alnum_end);
                    }
                } else if (b == b' ' || b == b'-')
                    && j + 1 < bytes.len()
                    && bytes[j + 1].is_ascii_alphanumeric()
                {
                    j += 1;
                } else {
                    break;
                }
            }
            if let Some(valid_end) = best_valid_end {
                out.push_str("[REDACTED_IBAN]");
                count += 1;
                i = valid_end;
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
    let mut expect_bearer_token = false;

    while idx < input.len() {
        let slice = &input[idx..];
        let token_len = slice
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\''
                            | ','
                            | ';'
                            | ')'
                            | '}'
                            | ']'
                            | '>'
                            | '<'
                            | '='
                            | ':'
                            | '&'
                            | '@'
                            | '?'
                            | '#'
                    )
            })
            .unwrap_or(slice.len());

        if token_len == 0 {
            let ch = slice.chars().next().expect("char");
            if !ch.is_whitespace() {
                expect_bearer_token = false;
            }
            out.push(ch);
            idx += ch.len_utf8();
            continue;
        }

        let token = &slice[..token_len];
        let cleaned = token.trim_start_matches(['(', '{', '[']);
        let prefix_pad = token.len() - cleaned.len();

        let is_opaque_bearer = expect_bearer_token && looks_like_opaque_bearer(cleaned);
        if looks_like_secret_token(cleaned) || is_opaque_bearer {
            out.push_str(&token[..prefix_pad]);
            out.push_str("[REDACTED_TOKEN]");
            count += 1;
            expect_bearer_token = false;
        } else {
            out.push_str(token);
            expect_bearer_token = cleaned.eq_ignore_ascii_case("bearer");
        }
        idx += token_len;
    }

    (out, count)
}

fn looks_like_opaque_bearer(token: &str) -> bool {
    token.len() >= 16
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '~'))
        && token
            .chars()
            .any(|c| c.is_ascii_digit() || c == '_' || c == '-' || c == '.')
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
    fn preserves_function_call_ids_while_still_redacting_real_cards() {
        let redactor = PrivacyRedactor::new();
        // `4532015112830366` is a valid 16-digit Luhn number; when attached to `function-call-`
        // or Gemini 4 Live's `call_` prefix it must NOT trigger a false-positive `[REDACTED_CARD]`,
        // while standalone cards (and non-bounded prefixes like `recall_`) MUST still be redacted.
        let log_line = "id=function-call-4532015112830366 id2=call_4532015112830366 \
                        tool=open_url recall_4532015112830366 user_card=4532015112830366";
        let report = redactor.redact(log_line);
        assert_eq!(report.cards_redacted, 2);
        assert!(
            report
                .redacted_text
                .contains("id=function-call-4532015112830366"),
            "function-call ID must remain intact: {}",
            report.redacted_text
        );
        assert!(
            report.redacted_text.contains("id2=call_4532015112830366"),
            "Gemini 4 Live call_<digits> ID must remain intact: {}",
            report.redacted_text
        );
        assert!(
            report.redacted_text.contains("recall_[REDACTED_CARD]"),
            "non-bounded prefix before card must still be redacted: {}",
            report.redacted_text
        );
        assert!(
            report.redacted_text.contains("user_card=[REDACTED_CARD]"),
            "real card must still be redacted: {}",
            report.redacted_text
        );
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

    #[test]
    fn redacts_url_query_tokens_synced_prefixes_lowercase_ibans_extra_pems_and_avoids_quadratic_pem()
     {
        let redactor = PrivacyRedactor::new();

        // 1. URL query, userinfo, and bracket delimiters must not leak tokens.
        let url_text = "https://api.example/v1?key=AIzaSyAbCdEfGhIjKlMnOpQr&foo=1 \
                        https://user:ghp_AbCdEfGhIjKlMnOpQrStUv@github.com \
                        [gsk_1234567890abcdef] <xai-1234567890abcdef> #hf_1234567890abcdef \
                        Authorization: Bearer opaque_token_1234567890abcd";
        let report = redactor.redact(url_text);
        assert_eq!(report.tokens_redacted, 6);
        assert!(!report.redacted_text.contains("AIzaSy"));
        assert!(!report.redacted_text.contains("ghp_"));
        assert!(!report.redacted_text.contains("gsk_"));
        assert!(!report.redacted_text.contains("xai-"));
        assert!(!report.redacted_text.contains("hf_"));
        assert!(!report.redacted_text.contains("opaque_token_"));

        // 2. Synced prefixes (ghu_, ghs_, ASIA, pk_live_, csk-).
        let prefixes = "ghu_1234567890abcdef ghs_1234567890abcdef ASIA1234567890ABCDEF \
                        pk_live_1234567890abcdef csk-1234567890abcdef";
        let pref_report = redactor.redact(prefixes);
        assert_eq!(pref_report.tokens_redacted, 5);

        // 3. Lowercase & hyphenated IBANs.
        let iban_report = redactor.redact("Account de89-3704-0044-0532-0130-00 confirmed");
        assert_eq!(iban_report.ibans_redacted, 1);
        assert!(!iban_report.redacted_text.contains("de89"));

        // 4. ENCRYPTED PRIVATE KEY, DSA PRIVATE KEY, PGP PRIVATE KEY BLOCK.
        let pems = concat!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
            "-----BEGIN DSA PRIVATE KEY-----\nBBB\n-----END DSA PRIVATE KEY-----\n",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nCCC\n-----END PGP PRIVATE KEY BLOCK-----",
        );
        let pem_report = redactor.redact(pems);
        assert_eq!(pem_report.pem_blocks_redacted, 3);
        assert!(!pem_report.redacted_text.contains("AAA"));
        assert!(!pem_report.redacted_text.contains("BBB"));
        assert!(!pem_report.redacted_text.contains("CCC"));

        // 5. O(n) linear time on pathological repeated BEGIN + single malformed END (no closing dashes).
        let mut pathological = "-----BEGIN PRIVATE KEY-----\n".repeat(2_000);
        pathological.push_str("-----END PRIVATE KEY");
        let t0 = std::time::Instant::now();
        let path_report = redactor.redact(&pathological);
        assert_eq!(path_report.pem_blocks_redacted, 0);
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(250),
            "malformed PEM scan must remain linear O(n), took {:?}",
            t0.elapsed()
        );
    }
}
