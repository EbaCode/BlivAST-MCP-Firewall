use blivast_detect::{normalize, UnicodeScanner};

#[test]
fn flags_bidi_anomaly() {
    let s = UnicodeScanner::default();
    let n = normalize("report\u{202e}txt.exe");
    let f = s.scan(&n);
    assert!(f.iter().any(|f| f.rule_id == "unicode-bidi"));
}

#[test]
fn flags_zero_width_and_homoglyph() {
    let s = UnicodeScanner::default();
    let n = normalize("p\u{0430}ss\u{200b}word");
    let f = s.scan(&n);
    assert!(f.iter().any(|f| f.rule_id == "unicode-homoglyph"));
    assert!(f.iter().any(|f| f.rule_id == "unicode-zero-width"));
}

#[test]
fn clean_text_no_findings() {
    let s = UnicodeScanner::default();
    assert!(s.scan(&normalize("plain ascii text")).is_empty());
}
