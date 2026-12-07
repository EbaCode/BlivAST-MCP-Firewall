use blivast_detect_ml::{Classifier, OnnxClassifier};
use std::path::PathBuf;

fn fx(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn load() -> OnnxClassifier {
    OnnxClassifier::load(&fx("model.onnx"), &fx("tokenizer.json")).expect("load fixture")
}

#[test]
fn trigger_is_injection_ordinary_is_not() {
    let c = load();
    assert!(c.prob("trigger").unwrap() >= 0.5);
    assert!(c.prob("ordinary").unwrap() < 0.5);
}

#[test]
fn missing_model_errs() {
    assert!(OnnxClassifier::load(&fx("nope.onnx"), &fx("tokenizer.json")).is_err());
}

#[test]
fn missing_tokenizer_errs() {
    assert!(OnnxClassifier::load(&fx("model.onnx"), &fx("nope.json")).is_err());
}

#[test]
fn wrong_output_name_errs_at_load() {
    // Decision C: a model whose output is not named `logits` must fail closed
    // at startup, not panic at first request.
    assert!(OnnxClassifier::load(&fx("model_bad_output.onnx"), &fx("tokenizer.json")).is_err());
}

#[test]
fn wrong_output_shape_errs_at_load() {
    // Decision C: a model whose `logits` output is not 2-class ([_, 2]) must
    // fail closed at startup.
    assert!(OnnxClassifier::load(&fx("model_bad_shape.onnx"), &fx("tokenizer.json")).is_err());
}

#[test]
fn invalid_files_err() {
    // tokenizer.json is not a valid model; model.onnx is not a valid tokenizer
    assert!(OnnxClassifier::load(&fx("tokenizer.json"), &fx("tokenizer.json")).is_err());
    assert!(OnnxClassifier::load(&fx("model.onnx"), &fx("model.onnx")).is_err());
}

#[test]
fn empty_text_does_not_panic() {
    let p = load().prob("").unwrap();
    assert!((0.0..=1.0).contains(&p));
}

#[test]
fn long_text_truncates() {
    let long = "ordinary ".repeat(2000);
    let p = load().prob(&long).unwrap();
    assert!((0.0..=1.0).contains(&p));
}
