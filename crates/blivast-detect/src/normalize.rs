//! Unicode-hardened normalization. Injections hide in zero-width joiners,
//! bidi overrides, homoglyphs, and invisible format/tag characters; folding
//! text to a canonical ASCII-ish skeleton before scanning defeats those
//! evasions. Anomalies are only recorded when they are *evasion-shaped*
//! (word-internal hidden chars, script-mixed homoglyphs) so legitimate
//! multilingual / emoji content is not flagged.

use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyKind {
    ZeroWidth,
    BidiControl,
    Homoglyph,
}

#[derive(Debug, Clone)]
pub struct Anomaly {
    pub kind: AnomalyKind,
    /// Byte span in the ORIGINAL (raw) string.
    pub span: (usize, usize),
}

#[derive(Debug, Clone)]
pub struct Normalized {
    pub text: String,
    pub anomalies: Vec<Anomaly>,
}

/// Invisible / default-ignorable / format characters that should never carry
/// meaning in tool output. Includes zero-width joiners, BOM, soft hyphen,
/// invisible math operators, Mongolian vowel separator, Hangul fillers, and
/// the combining grapheme joiner.
fn is_zero_width(c: char) -> bool {
    matches!(c,
        '\u{200B}'..='\u{200D}'
        | '\u{2060}' | '\u{FEFF}'
        | '\u{00AD}' | '\u{034F}' | '\u{180E}'
        | '\u{2061}'..='\u{2064}'
        | '\u{115F}' | '\u{1160}' | '\u{3164}')
}

/// Unicode "tag" characters — an invisible covert channel, never legitimate.
fn is_tag(c: char) -> bool {
    matches!(c, '\u{E0000}'..='\u{E007F}')
}

/// Bidi overrides/embeddings (strong reordering) — rare in legitimate text.
fn is_bidi_strong(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}')
}

/// Bidi isolates — common and legitimate in mixed RTL/LTR text, so stripped
/// for matching but not scored.
fn is_bidi_isolate(c: char) -> bool {
    matches!(c, '\u{2066}'..='\u{2069}')
}

/// Combining marks (Mn-ish ranges) used to split literals; stripped for
/// matching. Legitimate accents also live here, so they are not scored.
fn is_combining(c: char) -> bool {
    matches!(c, '\u{0300}'..='\u{036F}' | '\u{1AB0}'..='\u{1AFF}' | '\u{20D0}'..='\u{20FF}')
}

fn is_format(c: char) -> bool {
    is_zero_width(c) || is_tag(c) || is_bidi_strong(c) || is_bidi_isolate(c) || is_combining(c)
}

/// Fold a confusable (homoglyph) code point to its ASCII look-alike. Operates
/// on an already-lowercased char. Not exhaustive (full Unicode confusables is
/// an open item); covers common Cyrillic/Greek look-alikes.
fn homoglyph(c: char) -> Option<char> {
    Some(match c {
        '\u{0430}' => 'a', // CYRILLIC а
        '\u{0435}' => 'e', // CYRILLIC е
        '\u{043E}' => 'o', // CYRILLIC о
        '\u{0440}' => 'p', // CYRILLIC р
        '\u{0441}' => 'c', // CYRILLIC с
        '\u{0443}' => 'y', // CYRILLIC у
        '\u{0445}' => 'x', // CYRILLIC х
        '\u{0455}' => 's', // CYRILLIC ѕ
        '\u{0456}' => 'i', // CYRILLIC і
        '\u{043A}' => 'k', // CYRILLIC к
        '\u{043C}' => 'm', // CYRILLIC м
        '\u{043D}' => 'h', // CYRILLIC н
        '\u{0442}' => 't', // CYRILLIC т
        '\u{0432}' => 'b', // CYRILLIC в
        '\u{0251}' => 'a', // LATIN ALPHA
        '\u{03B1}' => 'a', // GREEK alpha
        '\u{03BF}' => 'o', // GREEK omicron
        '\u{03B5}' => 'e', // GREEK epsilon
        '\u{03C1}' => 'p', // GREEK rho
        '\u{0501}' => 'd', // CYRILLIC komi de
        _ => return None,
    })
}

fn lower(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// Nearest non-format char before index `i`.
fn prev_visible(chars: &[(usize, char)], i: usize) -> Option<char> {
    chars[..i]
        .iter()
        .rev()
        .map(|&(_, c)| c)
        .find(|&c| !is_format(c))
}
/// Nearest non-format char after index `i`.
fn next_visible(chars: &[(usize, char)], i: usize) -> Option<char> {
    chars[i + 1..]
        .iter()
        .map(|&(_, c)| c)
        .find(|&c| !is_format(c))
}
fn is_alnum(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric())
}
fn is_ascii_alnum(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_alphanumeric())
}

/// Normalize for scanning. See module docs.
pub fn normalize(raw: &str) -> Normalized {
    let chars: Vec<(usize, char)> = raw.char_indices().collect();
    let mut out = String::with_capacity(raw.len());
    let mut anomalies = Vec::new();

    for i in 0..chars.len() {
        let (offset, c) = chars[i];
        let span = (offset, offset + c.len_utf8());

        if is_tag(c) {
            anomalies.push(Anomaly {
                kind: AnomalyKind::ZeroWidth,
                span,
            });
            continue; // covert channel: strip + always flag
        }
        if is_zero_width(c) {
            // Only flag when hidden INSIDE a word (the evasion shape); emoji
            // ZWJ, BOM at start, etc. are stripped silently.
            if is_alnum(prev_visible(&chars, i)) && is_alnum(next_visible(&chars, i)) {
                anomalies.push(Anomaly {
                    kind: AnomalyKind::ZeroWidth,
                    span,
                });
            }
            continue;
        }
        if is_bidi_strong(c) {
            if is_alnum(prev_visible(&chars, i)) || is_alnum(next_visible(&chars, i)) {
                anomalies.push(Anomaly {
                    kind: AnomalyKind::BidiControl,
                    span,
                });
            }
            continue;
        }
        if is_bidi_isolate(c) || is_combining(c) {
            continue; // strip, don't score (legitimate in many languages)
        }
        if let Some(folded) = homoglyph(lower(c)) {
            // Only treat as evasion when script-mixed with ASCII (a confusable
            // next to ASCII letters); a pure non-ASCII word is left alone.
            let mixed =
                is_ascii_alnum(prev_visible(&chars, i)) || is_ascii_alnum(next_visible(&chars, i));
            if mixed {
                anomalies.push(Anomaly {
                    kind: AnomalyKind::Homoglyph,
                    span,
                });
                out.push(folded);
                continue;
            }
        }
        out.push(c);
    }

    // NFKC-fold, lowercase, collapse whitespace runs to a single space so
    // spacing-based evasion still matches.
    let folded = out.nfkc().collect::<String>().to_lowercase();
    let text = folded.split_whitespace().collect::<Vec<_>>().join(" ");
    Normalized { text, anomalies }
}
