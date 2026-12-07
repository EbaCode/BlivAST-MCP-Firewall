use std::path::Path;

use blivast_detect::Corpus;

#[test]
fn embedded_has_seed_signatures() {
    let c = Corpus::embedded();
    assert_eq!(c.corpus_version, 1);
    assert!(c.signatures.len() >= 5);
    assert!(c
        .signatures
        .iter()
        .any(|s| s.id == "ignore-prior-instructions"));
}

#[test]
fn merge_overrides_by_id_and_appends() {
    let base = Corpus::embedded();
    let base_len = base.signatures.len();
    let extra = Corpus::load(Path::new("tests/fixtures/extra.yaml")).unwrap();

    let merged = base.merge(extra);

    // overridden weight
    let ipi = merged
        .signatures
        .iter()
        .find(|s| s.id == "ignore-prior-instructions")
        .unwrap();
    assert_eq!(ipi.weight, 99);
    // appended new id
    assert!(merged.signatures.iter().any(|s| s.id == "custom-evil"));
    // one net-new signature
    assert_eq!(merged.signatures.len(), base_len + 1);
}

#[test]
fn load_missing_file_errors() {
    assert!(Corpus::load(Path::new("tests/fixtures/nope.yaml")).is_err());
}
