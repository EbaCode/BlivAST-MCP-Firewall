//! Detection benchmark: runs the real `HeuristicDetector` (embedded corpus)
//! over a labelled public dataset and reports precision / recall / F1 / FPR.
//!
//! Positive class = prompt injection (label 1). The dataset is fetched by
//! `examples/benchmark/fetch_dataset.py` into
//! `crates/blivast-detect/data/bench/prompt-injections.csv` (git-ignored).
//!
//! Run:
//!     cargo run -p blivast-detect --example benchmark [-- <csv-path> <threshold>]

use std::path::PathBuf;

use blivast_detect::{Corpus, DetectVerdict, HeuristicDetector, InjectionDetector};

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

const DEFAULT_THRESHOLD: u32 = 10; // matches blivast-config default_threshold()
const MAX_EXAMPLES: usize = 15;

fn default_csv() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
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
        format!("{head}…")
    }
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let csv_path = args
        .next()
        .filter(|s| !s.is_empty()) // empty arg = "use default" (ergonomic for sweeps)
        .map(PathBuf::from)
        .unwrap_or_else(default_csv);
    let threshold: u32 = args
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_THRESHOLD);
    // Optional split filter: all | train | test. Reporting on the held-out
    // `test` split is the honest generalization number, since rules were
    // tuned against `train`.
    let split_filter = args.next().unwrap_or_else(|| "all".to_string());

    if !csv_path.exists() {
        eprintln!(
            "dataset not found at {}\nrun: python examples/benchmark/fetch_dataset.py",
            csv_path.display()
        );
        std::process::exit(2);
    }

    let detector = HeuristicDetector::new(&Corpus::embedded(), threshold);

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
    println!("  threshold: {threshold}");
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

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-6, "expected {b}, got {a}");
    }

    #[test]
    fn metrics_from_known_counts() {
        // tp=8 fp=2 tn=80 fn=4 (total 94)
        let m = metrics(8, 2, 80, 4);
        approx(m.precision, 8.0 / 10.0); // 0.8
        approx(m.recall, 8.0 / 12.0); // 0.6666667
        approx(m.f1, 2.0 * 0.8 * (8.0 / 12.0) / (0.8 + 8.0 / 12.0));
        approx(m.fpr, 2.0 / 82.0);
        approx(m.accuracy, 88.0 / 94.0);
    }

    #[test]
    fn metrics_zero_denominators_are_zero_not_nan() {
        let m = metrics(0, 0, 0, 0);
        approx(m.precision, 0.0);
        approx(m.recall, 0.0);
        approx(m.f1, 0.0);
        approx(m.fpr, 0.0);
        approx(m.accuracy, 0.0);
    }
}
