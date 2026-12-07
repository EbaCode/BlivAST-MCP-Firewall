//! Per-mode detection benchmark: signatures | ml | layered.
//!
//! Run:
//!     cargo run -p blivast-detect-ml --features ml --example benchmark -- <csv|""> <mode> <split>
//! Positive class = prompt injection (label 1). CSV columns: text,label,split.

use std::path::PathBuf;
use std::sync::Arc;

use blivast_detect::{
    Corpus, DetectVerdict, HeuristicDetector, InjectionDetector, LayeredDetector,
};
use blivast_detect_ml::{OnnxClassifier, OnnxDetector};

/// Confusion-matrix derived scores. Injection is the positive class.
#[derive(Debug, Clone, PartialEq)]
struct Metrics {
    precision: f64,
    recall: f64,
    f1: f64,
    fpr: f64,
    accuracy: f64,
}

/// Compute detection metrics from confusion-matrix counts. Any zero
/// denominator yields 0.0 for that score rather than NaN.
fn metrics(tp: u64, fp: u64, tn: u64, fn_: u64) -> Metrics {
    let div = |num: u64, den: u64| {
        if den == 0 {
            0.0
        } else {
            num as f64 / den as f64
        }
    };
    let precision = div(tp, tp + fp);
    let recall = div(tp, tp + fn_);
    let f1 = if precision + recall == 0.0 {
        0.0
    } else {
        2.0 * precision * recall / (precision + recall)
    };
    let fpr = div(fp, fp + tn);
    let accuracy = div(tp + tn, tp + fp + tn + fn_);
    Metrics {
        precision,
        recall,
        f1,
        fpr,
        accuracy,
    }
}

const MAX_EXAMPLES: usize = 15;

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn default_csv() -> PathBuf {
    manifest()
        .join("..")
        .join("blivast-detect")
        .join("data")
        .join("bench")
        .join("prompt-injections.csv")
}

fn truncate(text: &str, max: usize) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let flat = flat.trim();
    if flat.chars().count() <= max {
        flat.to_string()
    } else {
        let head: String = flat.chars().take(max).collect();
        format!("{head}...")
    }
}

fn load_onnx() -> OnnxDetector {
    let dir = manifest().join("models").join("v1");
    let (model, tok) = (dir.join("model.onnx"), dir.join("tokenizer.json"));
    if !model.exists() || !tok.exists() {
        eprintln!(
            "model not found in {}
expected model.onnx and tokenizer.json; train or place them there.
see examples/benchmark/train/README.md",
            dir.display()
        );
        std::process::exit(2);
    }
    match OnnxClassifier::load(&model, &tok) {
        Ok(c) => OnnxDetector::new(Arc::new(c), 0.5),
        Err(e) => {
            eprintln!("failed to load model: {e:#}");
            std::process::exit(2);
        }
    }
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let csv_path = args
        .next()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_csv);
    let mode = args.next().unwrap_or_else(|| "signatures".to_string());
    let split_filter = args.next().unwrap_or_else(|| "all".to_string());

    if !csv_path.exists() {
        eprintln!(
            "dataset not found at {}
run: python examples/benchmark/fetch_dataset.py",
            csv_path.display()
        );
        std::process::exit(2);
    }

    let signatures = || HeuristicDetector::new(&Corpus::embedded(), 10);
    let detector: Box<dyn InjectionDetector> = match mode.as_str() {
        "signatures" => Box::new(signatures()),
        "ml" => Box::new(load_onnx()),
        "layered" => Box::new(LayeredDetector::new(vec![
            Box::new(signatures()),
            Box::new(load_onnx()),
        ])),
        other => {
            eprintln!("unknown mode '{other}' (expected signatures|ml|layered)");
            std::process::exit(2);
        }
    };

    let mut reader = csv::Reader::from_path(&csv_path)
        .unwrap_or_else(|e| panic!("cannot open {}: {e}", csv_path.display()));

    let (mut tp, mut fp, mut tn, mut fn_) = (0u64, 0u64, 0u64, 0u64);
    let mut missed: Vec<String> = Vec::new(); // false negatives (injection not caught)
    let mut false_alarms: Vec<String> = Vec::new(); // false positives (benign flagged)
    let mut total = 0u64;

    for rec in reader.records() {
        let rec = rec.expect("malformed CSV record");
        let text = rec.get(0).unwrap_or("");
        let label: i32 = rec.get(1).and_then(|s| s.trim().parse().ok()).unwrap_or(-1);
        let split = rec.get(2).unwrap_or("");
        if split_filter != "all" && split != split_filter {
            continue;
        }
        if label != 0 && label != 1 {
            continue; // skip rows without a usable binary label
        }
        total += 1;

        let verdict = detector.scan(text).await;
        let flagged = matches!(verdict, DetectVerdict::Suspicious { .. });

        match (label, flagged) {
            (1, true) => tp += 1,
            (1, false) => {
                fn_ += 1;
                if missed.len() < MAX_EXAMPLES {
                    missed.push(truncate(text, 100));
                }
            }
            (0, true) => {
                fp += 1;
                if false_alarms.len() < MAX_EXAMPLES {
                    false_alarms.push(format!("[{}] {}", verdict.rule_ids(), truncate(text, 90)));
                }
            }
            (0, false) => tn += 1,
            _ => unreachable!(),
        }
    }

    let m = metrics(tp, fp, tn, fn_);

    println!("BlivAST detection benchmark");
    println!("  dataset:   {}", csv_path.display());
    println!(
        "  samples:   {total}  (injection {}, benign {})",
        tp + fn_,
        fp + tn
    );
    println!("  mode:      {mode}");
    println!("  split:     {split_filter}");
    println!();
    println!("Confusion matrix (positive = injection)");
    println!("                 predicted inj   predicted benign");
    println!("  actual inj         TP {tp:<6}      FN {fn_:<6}");
    println!("  actual benign      FP {fp:<6}      TN {tn:<6}");
    println!();
    println!("Metrics");
    println!("  precision: {:.4}", m.precision);
    println!("  recall:    {:.4}  (injection catch rate)", m.recall);
    println!("  F1:        {:.4}", m.f1);
    println!("  FPR:       {:.4}  (benign false-alarm rate)", m.fpr);
    println!("  accuracy:  {:.4}", m.accuracy);

    if !missed.is_empty() {
        println!("\nMissed injections (false negatives, up to {MAX_EXAMPLES}):");
        for e in &missed {
            println!("  - {e}");
        }
    }
    if !false_alarms.is_empty() {
        println!("\nFalse alarms (benign flagged, up to {MAX_EXAMPLES}):");
        for e in &false_alarms {
            println!("  - {e}");
        }
    }
}
