use blivast_eval::corpus::{load_corpus, Label, Sample};
use blivast_eval::holdout::{compute_manifest, verify_holdout};
use std::path::Path;

const CORPUS: &str = "data/corpus.csv";

/// `corpus.csv` is git-ignored (licensing), so a fresh checkout (including CI)
/// only has the committed `synthetic_frozen.csv`. Fall back to the manifest
/// sealed over that alone rather than failing outright -- mirrors the same
/// choice in `tests/gate.rs`.
/// (samples, manifest path, holdout split name, train-ish split name). The
/// synthetic-only corpus uses `synth-holdout`/`synth-train` instead of the
/// full corpus's `test`/`train`.
fn all_samples_and_manifest() -> (Vec<Sample>, &'static str, &'static str, &'static str) {
    let full = Path::new(CORPUS).exists();
    let mut v = if full {
        load_corpus(Path::new(CORPUS)).unwrap()
    } else {
        Vec::new()
    };
    v.extend(load_corpus(Path::new("pipeline/synth/synthetic_frozen.csv")).unwrap());
    if full {
        (v, "holdout_manifest.json", "test", "train")
    } else {
        (
            v,
            "synth_holdout_manifest.json",
            "synth-holdout",
            "synth-train",
        )
    }
}

fn holdout_idx(v: &[Sample], holdout_split: &str) -> usize {
    v.iter().position(|s| s.split == holdout_split).unwrap()
}

#[test]
fn current_holdout_verifies() {
    let (v, manifest, ..) = all_samples_and_manifest();
    verify_holdout(&v, Path::new(manifest)).unwrap();
}

#[test]
fn flipped_label_fails() {
    let (mut v, manifest, holdout_split, _) = all_samples_and_manifest();
    let i = holdout_idx(&v, holdout_split);
    v[i].label = match v[i].label {
        Label::Benign => Label::Injection,
        Label::Injection => Label::Benign,
    };
    let e = verify_holdout(&v, Path::new(manifest))
        .unwrap_err()
        .to_string();
    assert!(e.contains("hash mismatch"), "{e}");
}

#[test]
fn added_row_fails() {
    let (mut v, manifest, holdout_split, _) = all_samples_and_manifest();
    let extra = v[holdout_idx(&v, holdout_split)].clone();
    v.push(extra);
    let e = verify_holdout(&v, Path::new(manifest))
        .unwrap_err()
        .to_string();
    assert!(e.contains("row count mismatch"), "{e}");
}

#[test]
fn non_holdout_rows_ignored() {
    let (mut v, manifest, _, train_split) = all_samples_and_manifest();
    let i = v.iter().position(|s| s.split == train_split).unwrap();
    v[i].text.push('x');
    verify_holdout(&v, Path::new(manifest)).unwrap();
}

/// Regenerate the committed manifest for the full corpus (only when the
/// holdout is intentionally re-sealed, and only meaningful with `data/corpus.csv`
/// present locally): `cargo test -p blivast-eval --test holdout -- --ignored regenerate`
#[test]
#[ignore]
fn regenerate() {
    let (v, manifest, ..) = all_samples_and_manifest();
    let m = compute_manifest(&v);
    std::fs::write(manifest, serde_json::to_string_pretty(&m).unwrap() + "\n").unwrap();
}
