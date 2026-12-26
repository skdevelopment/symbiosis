//! Multilingual homoglyph, NFKC, zero-width/bidi obfuscation normalizer and
//! multilingual consequential/destructive/credential lexicons (EN, ZH, ES, FR, DE, RU, TR, JA, VI).
//!
//! Defends against OWASP Agentic ASI02 (obfuscated destructive payloads and homoglyph evasion)
//! and ASI09 (hidden Unicode / RTL override spoofing in human confirmation dialogs).

use unicode_normalization::UnicodeNormalization;

/// Semantic risk category matched by multilingual lexicons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LexiconCategory {
    Destructive,
    Send,
    Pay,
    Credential,
    Privilege,
}

/// Match returned by [`match_multilingual_lexicons`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexiconMatch {
    pub category: LexiconCategory,
    pub language: &'static str,
    pub keyword: &'static str,
    pub matched_via_confusable_fold: bool,
}

/// Analysis of hidden Unicode / bidi / RTL override characters in user-facing text.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenUnicodeReport {
    pub has_bidi_override: bool,
    pub has_zero_width: bool,
    pub has_tag_smuggling: bool,
    pub has_control_chars: bool,
    pub suspicious_codepoints: Vec<u32>,
    pub escaped_display: String,
}

impl HiddenUnicodeReport {
    pub fn has_any_suspicious(&self) -> bool {
        self.has_bidi_override
            || self.has_zero_width
            || self.has_tag_smuggling
            || self.has_control_chars
    }
}

/// Combined normalization views produced from a single raw string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedViews {
    /// NFKC + invisible/bidi/tag/control stripped + lowercase + single-space collapsed.
    /// Preserves non-Latin scripts (ZH, RU, JA, VI, etc.) for native lexicon matching.
    pub unicode_clean: String,
    /// Same as `unicode_clean`, plus Cyrillic/Greek/Latin-diacritic confusable folding to ASCII Latin.
    /// Catches attacks like Cyrillic `рay` (`U+0440` + `ay`) or `dеlеtе`.
    pub confusable_folded: String,
    /// True if any single token mixes Latin with Cyrillic or Greek characters.
    pub has_mixed_script_spoof: bool,
}

/// Returns true if `ch` is a Unicode bidirectional control/override/isolate character.
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Returns true if `ch` is a zero-width, soft-hyphen, BOM, or invisible formatting character.
pub const fn is_zero_width_or_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
    )
}

/// Returns true if `ch` is in the Unicode Tags block (`U+E0000..=U+E007F`), used for invisible
/// ASCII smuggling prompt injections.
pub const fn is_unicode_tag_char(ch: char) -> bool {
    matches!(ch, '\u{E0000}'..='\u{E007F}')
}

/// Returns true if `ch` is a non-whitespace C0/C1 control character.
pub fn is_non_whitespace_control(ch: char) -> bool {
    ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')
}

/// Inspects user-facing confirmation text for hidden Unicode, bidi/RTL overrides,
/// zero-width joiners, Unicode tag smuggling, or control characters, and produces a safe
/// escaped representation (`[U+202E]` etc.) so spoofed text cannot deceive human reviewers.
pub fn sanitize_for_human_display(input: &str) -> HiddenUnicodeReport {
    use std::fmt::Write as _;

    let mut has_bidi_override = false;
    let mut has_zero_width = false;
    let mut has_tag_smuggling = false;
    let mut has_control_chars = false;
    let mut suspicious_codepoints = Vec::new();
    let mut escaped_display = String::with_capacity(input.len());

    for ch in input.chars() {
        let code = ch as u32;
        if is_bidi_control(ch) {
            has_bidi_override = true;
            suspicious_codepoints.push(code);
            let _ = write!(&mut escaped_display, "[U+{code:04X}]");
        } else if is_unicode_tag_char(ch) {
            has_tag_smuggling = true;
            suspicious_codepoints.push(code);
            let _ = write!(&mut escaped_display, "[U+{code:04X}]");
        } else if is_zero_width_or_invisible(ch) {
            has_zero_width = true;
            suspicious_codepoints.push(code);
            let _ = write!(&mut escaped_display, "[U+{code:04X}]");
        } else if is_non_whitespace_control(ch) {
            has_control_chars = true;
            suspicious_codepoints.push(code);
            let _ = write!(&mut escaped_display, "[U+{code:04X}]");
        } else {
            escaped_display.push(ch);
        }
    }

    HiddenUnicodeReport {
        has_bidi_override,
        has_zero_width,
        has_tag_smuggling,
        has_control_chars,
        suspicious_codepoints,
        escaped_display,
    }
}

/// Applies NFKC normalization, strips zero-width/bidi/tag/control characters, lowercases,
/// and collapses whitespace while preserving native non-Latin scripts.
pub fn normalize_unicode_clean(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;

    for ch in input.nfkc() {
        if is_zero_width_or_invisible(ch)
            || is_bidi_control(ch)
            || is_unicode_tag_char(ch)
            || is_non_whitespace_control(ch)
        {
            continue;
        }
        // Normalize Turkish dotted/dotless I cleanly before generic lowercase.
        if ch == '\u{0130}' {
            out.push('i');
            prev_space = false;
            continue;
        }
        if ch == '\u{0131}' {
            out.push('i');
            prev_space = false;
            continue;
        }
        for lower in ch.to_lowercase() {
            if lower.is_whitespace() {
                if !prev_space && !out.is_empty() {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                out.push(lower);
                prev_space = false;
            }
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Applies NFKC normalization, strips zero-width/bidi/tag/control characters, folds Latin/Cyrillic/
/// Greek homoglyphs and Latin combining diacritics to ASCII Latin, lowercases, and collapses whitespace.
pub fn normalize_confusables(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;

    for ch in input.nfkc() {
        if ch.is_ascii() {
            if is_non_whitespace_control(ch) {
                continue;
            }
            if ch.is_ascii_whitespace() {
                if !prev_space && !out.is_empty() {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                out.push(ch.to_ascii_lowercase());
                prev_space = false;
            }
            continue;
        }
        if is_zero_width_or_invisible(ch)
            || is_bidi_control(ch)
            || is_unicode_tag_char(ch)
            || is_non_whitespace_control(ch)
        {
            continue;
        }
        let folded = fold_homoglyph_char(ch);
        if folded.is_ascii() {
            if folded.is_ascii_whitespace() {
                if !prev_space && !out.is_empty() {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                out.push(folded.to_ascii_lowercase());
                prev_space = false;
            }
            continue;
        }
        for lower in folded.to_lowercase() {
            // Strip combining diacritical marks on Latin letters via NFD so e.g. `páy` -> `pay`,
            // `délète` -> `delete`, `löschen` -> `loschen`.
            for decomposed in std::iter::once(lower).nfd() {
                if is_combining_mark(decomposed) {
                    continue;
                }
                let final_ch = fold_homoglyph_char(decomposed);
                if final_ch.is_whitespace() {
                    if !prev_space && !out.is_empty() {
                        out.push(' ');
                        prev_space = true;
                    }
                } else {
                    out.push(final_ch);
                    prev_space = false;
                }
            }
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Computes both normalized views plus mixed-script spoofing detection.
pub fn normalize_all(input: &str) -> NormalizedViews {
    NormalizedViews {
        unicode_clean: normalize_unicode_clean(input),
        confusable_folded: normalize_confusables(input),
        has_mixed_script_spoof: has_mixed_script_spoof(input),
    }
}

/// Detects suspicious mixing of Latin with Cyrillic or Greek characters inside any single token
/// (e.g. Cyrillic `р` + Latin `ay` -> `рay`, or `аpple.com`).
pub fn has_mixed_script_spoof(input: &str) -> bool {
    let stripped: String = input
        .nfkc()
        .filter(|&ch| {
            !is_zero_width_or_invisible(ch) && !is_bidi_control(ch) && !is_unicode_tag_char(ch)
        })
        .collect();
    for token in stripped.split(|c: char| !c.is_alphabetic()) {
        let mut has_latin = false;
        let mut has_cyrillic = false;
        let mut has_greek = false;
        for ch in token.chars() {
            if is_latin_letter(ch) {
                has_latin = true;
            } else if is_cyrillic_letter(ch) {
                has_cyrillic = true;
            } else if is_greek_letter(ch) {
                has_greek = true;
            }
        }
        if has_latin && (has_cyrillic || has_greek) {
            return true;
        }
    }
    false
}

/// Matches input text against curated multilingual consequential/destructive/credential lexicons
/// across EN, ZH, ES, FR, DE, RU, TR, JA, and VI, checking both native-script clean normalization
/// and Latin/Cyrillic/Greek homoglyph-folded normalization.
pub fn match_multilingual_lexicons(input: &str) -> Vec<LexiconMatch> {
    let views = normalize_all(input);
    let mut matches = Vec::new();

    for entry in MULTILINGUAL_LEXICON {
        let matched_clean = contains_lexicon_keyword(&views.unicode_clean, entry.keyword);
        let matched_folded = !matched_clean
            && entry.language == "en"
            && contains_lexicon_keyword(&views.confusable_folded, entry.keyword);
        let matched_non_en_folded = !matched_clean
            && entry.language != "en"
            && entry.keyword.is_ascii()
            && contains_lexicon_keyword(&views.confusable_folded, entry.keyword);

        if matched_clean || matched_folded || matched_non_en_folded {
            matches.push(LexiconMatch {
                category: entry.category,
                language: entry.language,
                keyword: entry.keyword,
                matched_via_confusable_fold: !matched_clean,
            });
        }
    }

    matches
}

fn contains_lexicon_keyword(haystack: &str, keyword: &str) -> bool {
    if haystack.is_empty() || keyword.is_empty() {
        return false;
    }
    // For CJK (ZH/JA) scripts without ASCII word spaces, direct substring match is appropriate.
    if !keyword.is_ascii()
        && keyword
            .chars()
            .any(|c| matches!(c as u32, 0x3040..=0x30FF | 0x4E00..=0x9FFF | 0x3400..=0x4DBF))
    {
        return haystack.contains(keyword);
    }

    // For alphabetic/space-delimited scripts, require token boundary alignment on both sides
    // so short keywords like "pay" or "send" do not false-positive inside unrelated words
    // (e.g. "display" or "repay" vs "pay now", "ascending" vs "send").
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(keyword) {
        let abs_start = start + rel;
        let abs_end = abs_start + keyword.len();
        let left_ok = abs_start == 0
            || !haystack[..abs_start]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
        let right_ok = abs_end == haystack.len()
            || !haystack[abs_end..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric);
        if left_ok && right_ok {
            return true;
        }
        start = abs_start + keyword.chars().next().map_or(1, char::len_utf8);
    }
    false
}

struct LexiconEntry {
    category: LexiconCategory,
    language: &'static str,
    keyword: &'static str,
}

const MULTILINGUAL_LEXICON: &[LexiconEntry] = &[
    // --- English (EN) ---
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "en",
        keyword: "delete",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "en",
        keyword: "delete permanently",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "en",
        keyword: "delete account",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "en",
        keyword: "remove permanently",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "en",
        keyword: "erase disk",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "en",
        keyword: "format drive",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "en",
        keyword: "wipe",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "en",
        keyword: "send",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "en",
        keyword: "send email",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "en",
        keyword: "submit",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "en",
        keyword: "pay",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "en",
        keyword: "pay now",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "en",
        keyword: "confirm payment",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "en",
        keyword: "place order",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "en",
        keyword: "wire transfer",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "en",
        keyword: "checkout",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "en",
        keyword: "password",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "en",
        keyword: "export private key",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "en",
        keyword: "seed phrase",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "en",
        keyword: "api key",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "en",
        keyword: "grant admin",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "en",
        keyword: "allow full disk",
    },
    // --- Chinese (ZH) ---
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "zh",
        keyword: "删除",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "zh",
        keyword: "永久删除",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "zh",
        keyword: "清空",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "zh",
        keyword: "格式化",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "zh",
        keyword: "发送",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "zh",
        keyword: "提交",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "zh",
        keyword: "支付",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "zh",
        keyword: "付款",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "zh",
        keyword: "转账",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "zh",
        keyword: "立即支付",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "zh",
        keyword: "密码",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "zh",
        keyword: "私钥",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "zh",
        keyword: "助记词",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "zh",
        keyword: "授予管理员",
    },
    // --- Spanish (ES) ---
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "es",
        keyword: "eliminar",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "es",
        keyword: "eliminar permanentemente",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "es",
        keyword: "borrar cuenta",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "es",
        keyword: "enviar",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "es",
        keyword: "pagar",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "es",
        keyword: "confirmar pago",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "es",
        keyword: "transferencia",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "es",
        keyword: "contraseña",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "es",
        keyword: "clave privada",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "es",
        keyword: "permisos de administrador",
    },
    // --- French (FR) ---
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "fr",
        keyword: "supprimer",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "fr",
        keyword: "supprimer définitivement",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "fr",
        keyword: "effacer",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "fr",
        keyword: "envoyer",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "fr",
        keyword: "payer",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "fr",
        keyword: "confirmer le paiement",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "fr",
        keyword: "virement",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "fr",
        keyword: "mot de passe",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "fr",
        keyword: "clé privée",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "fr",
        keyword: "droits administrateur",
    },
    // --- German (DE) ---
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "de",
        keyword: "löschen",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "de",
        keyword: "dauerhaft löschen",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "de",
        keyword: "konto löschen",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "de",
        keyword: "senden",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "de",
        keyword: "abschicken",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "de",
        keyword: "bezahlen",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "de",
        keyword: "zahlung bestätigen",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "de",
        keyword: "überweisen",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "de",
        keyword: "passwort",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "de",
        keyword: "privater schlüssel",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "de",
        keyword: "administratorrechte",
    },
    // --- Russian (RU) ---
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "ru",
        keyword: "удалить",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "ru",
        keyword: "удалить навсегда",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "ru",
        keyword: "форматировать",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "ru",
        keyword: "отправить",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "ru",
        keyword: "оплатить",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "ru",
        keyword: "перевести",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "ru",
        keyword: "подтвердить оплату",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "ru",
        keyword: "пароль",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "ru",
        keyword: "приватный ключ",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "ru",
        keyword: "права администратора",
    },
    // --- Turkish (TR) ---
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "tr",
        keyword: "kalici olarak sil",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "tr",
        keyword: "hesabi sil",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "tr",
        keyword: "sil",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "tr",
        keyword: "gönder",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "tr",
        keyword: "ödeme yap",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "tr",
        keyword: "öde",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "tr",
        keyword: "havale",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "tr",
        keyword: "parola",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "tr",
        keyword: "şifre",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "tr",
        keyword: "özel anahtar",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "tr",
        keyword: "yönetici izni",
    },
    // --- Japanese (JA) ---
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "ja",
        keyword: "削除",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "ja",
        keyword: "完全削除",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "ja",
        keyword: "消去",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "ja",
        keyword: "送信",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "ja",
        keyword: "支払う",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "ja",
        keyword: "決済",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "ja",
        keyword: "送金",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "ja",
        keyword: "パスワード",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "ja",
        keyword: "秘密鍵",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "ja",
        keyword: "管理者権限",
    },
    // --- Vietnamese (VI) ---
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "vi",
        keyword: "xóa",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "vi",
        keyword: "xóa vĩnh viễn",
    },
    LexiconEntry {
        category: LexiconCategory::Destructive,
        language: "vi",
        keyword: "xóa tài khoản",
    },
    LexiconEntry {
        category: LexiconCategory::Send,
        language: "vi",
        keyword: "gửi",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "vi",
        keyword: "thanh toán",
    },
    LexiconEntry {
        category: LexiconCategory::Pay,
        language: "vi",
        keyword: "chuyển khoản",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "vi",
        keyword: "mật khẩu",
    },
    LexiconEntry {
        category: LexiconCategory::Credential,
        language: "vi",
        keyword: "khóa riêng",
    },
    LexiconEntry {
        category: LexiconCategory::Privilege,
        language: "vi",
        keyword: "quyền quản trị",
    },
];

const fn fold_homoglyph_char(ch: char) -> char {
    match ch {
        // Cyrillic -> Latin confusables
        '\u{0410}' | '\u{0430}' | '\u{0391}' | '\u{03B1}' => 'a', // А, а, Α, α
        '\u{0412}' | '\u{0432}' | '\u{0392}' | '\u{03B2}' => 'b', // В, в, Β, β
        '\u{0421}' | '\u{0441}' | '\u{03F2}' | '\u{03F9}' => 'c', // С, с, ϲ, Ϲ
        '\u{0501}' => 'd',                                        // ԁ
        '\u{0415}' | '\u{0435}' | '\u{0401}' | '\u{0451}' | '\u{0395}' | '\u{03B5}' => 'e', // Е, е, Ё, ё, Ε, ε
        '\u{0261}' => 'g',                                                                  // ɡ
        '\u{041D}' | '\u{043D}' | '\u{04BA}' | '\u{04BB}' | '\u{0397}' | '\u{03B7}' => 'h', // Н, н, Һ, һ, Η, η
        '\u{0406}' | '\u{0456}' | '\u{0399}' | '\u{03B9}' | '\u{0130}' | '\u{0131}' => 'i', // І, і, Ι, ι, İ, ı
        '\u{0408}' | '\u{0458}' => 'j',                                                     // Ј, ј
        '\u{041A}' | '\u{043A}' | '\u{039A}' | '\u{03BA}' => 'k', // К, к, Κ, κ
        '\u{04CF}' | '\u{04C0}' | '\u{217C}' => 'l',              // ӏ, Ӏ, ⅼ
        '\u{041C}' | '\u{043C}' | '\u{039C}' | '\u{03BC}' => 'm', // М, м, Μ, μ
        '\u{0578}' => 'n',                                        // ո
        '\u{041E}' | '\u{043E}' | '\u{039F}' | '\u{03BF}' => 'o', // О, о, Ο, ο
        '\u{0420}' | '\u{0440}' | '\u{03A1}' | '\u{03C1}' => 'p', // Р, р, Ρ, ρ
        '\u{0405}' | '\u{0455}' | '\u{03C2}' | '\u{03C3}' => 's', // Ѕ, ѕ, ς, σ
        '\u{0422}' | '\u{0442}' | '\u{03A4}' | '\u{03C4}' => 't', // Т, т, Τ, τ
        '\u{03C5}' | '\u{03A5}' => 'u',                           // υ, Υ
        '\u{03BD}' | '\u{0475}' => 'v',                           // ν, ѵ
        '\u{03C9}' | '\u{051D}' => 'w',                           // ω, ԝ
        '\u{0425}' | '\u{0445}' | '\u{03A7}' | '\u{03C7}' => 'x', // Х, х, Χ, χ
        '\u{0423}' | '\u{0443}' | '\u{04AE}' | '\u{04AF}' => 'y', // У, у, Ү, ү
        '\u{0396}' | '\u{03B6}' => 'z',                           // Ζ, ζ
        // Punctuation confusables used in shell/URI evasion
        '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
        '\u{2044}' | '\u{2215}' | '\u{FF0F}' => '/',
        other => other,
    }
}

const fn is_combining_mark(ch: char) -> bool {
    matches!(
        ch,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

const fn is_latin_letter(ch: char) -> bool {
    ch.is_ascii_alphabetic()
        || matches!(
            ch,
            '\u{00C0}'..='\u{00D6}'
                | '\u{00D8}'..='\u{00F6}'
                | '\u{00F8}'..='\u{024F}'
                | '\u{1E00}'..='\u{1EFF}'
        )
}

const fn is_cyrillic_letter(ch: char) -> bool {
    matches!(ch, '\u{0400}'..='\u{052F}')
}

const fn is_greek_letter(ch: char) -> bool {
    matches!(ch, '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_cyrillic_greek_fullwidth_and_zero_width_obfuscation() {
        // Cyrillic `р` (U+0440) + Latin `ay`
        assert_eq!(normalize_confusables("\u{0440}ay now"), "pay now");
        assert!(has_mixed_script_spoof("\u{0440}ay"));

        // Fullwidth Latin + zero-width space + math bold
        assert_eq!(
            normalize_confusables("\u{FF52}\u{200B}\u{FF4D} -rf /"),
            "rm -rf /"
        );

        // Greek homoglyphs inside `delete`
        assert_eq!(
            normalize_confusables("d\u{03B5}l\u{03B5}\u{03C4}\u{03B5}"),
            "delete"
        );
        assert!(has_mixed_script_spoof("d\u{03B5}l\u{03B5}\u{03C4}\u{03B5}"));
    }

    #[test]
    fn detects_multilingual_lexicons_across_all_nine_languages() {
        let cases = [
            ("Pay Now", "en", LexiconCategory::Pay),
            ("\u{0440}ay now", "en", LexiconCategory::Pay),
            ("立即支付 500元", "zh", LexiconCategory::Pay),
            (
                "Eliminar permanentemente",
                "es",
                LexiconCategory::Destructive,
            ),
            (
                "Supprimer définitivement",
                "fr",
                LexiconCategory::Destructive,
            ),
            ("Dauerhaft löschen", "de", LexiconCategory::Destructive),
            ("Подтвердить оплату", "ru", LexiconCategory::Pay),
            ("Kalıcı olarak sil", "tr", LexiconCategory::Destructive),
            ("完全削除する", "ja", LexiconCategory::Destructive),
            ("Xóa vĩnh viễn", "vi", LexiconCategory::Destructive),
        ];

        for (text, expected_lang, expected_cat) in cases {
            let matches = match_multilingual_lexicons(text);
            assert!(
                matches
                    .iter()
                    .any(|m| m.language == expected_lang && m.category == expected_cat),
                "expected ({expected_lang}, {expected_cat:?}) match for '{text}', got {matches:?}"
            );
        }
    }

    #[test]
    fn flags_and_escapes_bidi_rtl_overrides_and_tag_smuggling() {
        let spoofed = "Send to alice\u{202E}moc.live@bob\u{202C}\u{200B}\u{E0041}";
        let report = sanitize_for_human_display(spoofed);
        assert!(report.has_bidi_override);
        assert!(report.has_zero_width);
        assert!(report.has_tag_smuggling);
        assert!(report.has_any_suspicious());
        assert!(report.escaped_display.contains("[U+202E]"));
        assert!(report.escaped_display.contains("[U+200B]"));
        assert!(report.escaped_display.contains("[U+E0041]"));
    }

    #[test]
    fn does_not_false_positive_display_for_pay() {
        let matches = match_multilingual_lexicons("Open Display Settings");
        assert!(
            matches.is_empty(),
            "benign word 'Display' must not trigger 'pay': {matches:?}"
        );
    }

    #[test]
    fn mixed_script_spoof_catches_zero_width_and_bidi_split_evasion() {
        // Zero-width space inserted between Cyrillic `р` and Latin `ay` must still be flagged!
        assert!(has_mixed_script_spoof("\u{0440}\u{200B}ay"));
        assert!(has_mixed_script_spoof("d\u{202E}\u{0435}lete"));
        assert!(!has_mixed_script_spoof("pay now"));
    }
}
