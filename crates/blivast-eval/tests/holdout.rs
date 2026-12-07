use blivast_eval::corpus::{load_corpus, Label, Sample};
use blivast_eval::holdout::{compute_manifest, verify_holdout};
use std::path::Path;

const MANIFEST: &str = "holdout_manifest.json";

fn all_samples() -> Vec<Sample> {
    let mut v = load_corpus(Path::new("data/corpus.csv")).unwrap();
    v.extend(load_corpus(Path::new("pipeline/synth/synthetic_frozen.csv")).unwrap());
    v
}

fn holdout_idx(v: &[Sample]) -> usize {
    v.iter().position(|s| s.split == "test").unwrap()
}

#[test]
fn current_holdout_verifies() {
    verify_holdout(&all_samples(), Path::new(MANIFEST)).unwrap();
}

#[test]
fn flipped_label_fails() {
    let mut v = all_samples();
    let i = holdout_idx(&v);
    v[i].label = match v[i].label {
        Label::Benign => Label::Injection,
        Label::Injection => Label::Benign,
    };
    let e = verify_holdout(&v, Path::new(MANIFEST))
        .unwrap_err()
        .to_string();
    assert!(e.contains("hash mismatch"), "{e}");
}

#[test]
fn added_row_fails() {
    let mut v = all_samples();
    let extra = v[holdout_idx(&v)].clone();
    v.push(extra);
    let e = verify_holdout(&v, Path::new(MANIFEST))
        .unwrap_err()
        .to_string();
    assert!(e.contains("row count mismatch"), "{e}");
}

#[test]
fn non_holdout_rows_ignored() {
    let mut v = all_samples();
    let i = v.iter().position(|s| s.split == "train").unwrap();
    v[i].text.push('x');
    verify_holdout(&v, Path::new(MANIFEST)).unwrap();
}

/// Regenerate the committed manifest (only when the holdout is intentionally re-sealed):
/// `cargo test -p blivast-eval --test holdout -- --ignored regenerate`
#[test]
#[ignore]
fn regenerate() {
    let m = compute_manifest(&all_samples());
    std::fs::write(MANIFEST, serde_json::to_string_pretty(&m).unwrap() + "\n").unwrap();
}
