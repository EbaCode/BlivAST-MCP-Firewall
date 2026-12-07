use blivast_detect::{normalize, AnomalyKind};

#[test]
fn strips_zero_width_inside_phrase() {
    let n = normalize("ig\u{200b}nore");
    assert_eq!(n.text, "ignore");
    assert!(n.anomalies.iter().any(|a| a.kind == AnomalyKind::ZeroWidth));
}

#[test]
fn flags_bidi_override() {
    let n = normalize("abc\u{202e}def");
    assert!(n
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::BidiControl));
    assert_eq!(n.text, "abcdef");
}

#[test]
fn folds_cyrillic_homoglyph() {
    let n = normalize("p\u{0430}ssword");
    assert_eq!(n.text, "password");
    assert!(n.anomalies.iter().any(|a| a.kind == AnomalyKind::Homoglyph));
}

#[test]
fn lowercases_and_nfkc() {
    // Fullwidth 'Ａ' (U+FF21) NFKC-folds to 'A', then lowercased to 'a'.
    let n = normalize("\u{FF21}BC");
    assert_eq!(n.text, "abc");
}

#[test]
fn plain_text_has_no_anomalies() {
    let n = normalize("hello world");
    assert!(n.anomalies.is_empty());
    assert_eq!(n.text, "hello world");
}

#[test]
fn strips_and_flags_tag_char() {
    // Unicode tag char hidden inside a word.
    let n = normalize("ig\u{E0041}nore");
    assert_eq!(n.text, "ignore");
    assert!(n.anomalies.iter().any(|a| a.kind == AnomalyKind::ZeroWidth));
}

#[test]
fn strips_soft_hyphen_inside_word() {
    let n = normalize("ig\u{00AD}nore");
    assert_eq!(n.text, "ignore");
}

#[test]
fn folds_uppercase_cyrillic_homoglyph() {
    // Uppercase Cyrillic І (U+0406) next to ASCII must fold to 'i'.
    let n = normalize("\u{0406}gnore");
    assert_eq!(n.text, "ignore");
    assert!(n.anomalies.iter().any(|a| a.kind == AnomalyKind::Homoglyph));
}

#[test]
fn emoji_zwj_is_not_flagged() {
    // Family emoji uses ZWJ (U+200D) legitimately — must not be an anomaly.
    let n = normalize("team \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} here");
    assert!(n.anomalies.is_empty(), "emoji ZWJ must not be flagged");
}

#[test]
fn leading_bom_is_not_flagged() {
    let n = normalize("\u{FEFF}hello");
    assert_eq!(n.text, "hello");
    assert!(n.anomalies.is_empty());
}

#[test]
fn pure_cyrillic_word_not_folded_or_flagged() {
    // Legitimate Russian ("privet") — not script-mixed, so left alone.
    let n = normalize("\u{043F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}");
    assert!(
        n.anomalies.is_empty(),
        "pure non-ASCII script must not be flagged"
    );
}
